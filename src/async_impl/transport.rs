//! Select a transport for each hop below shared redirect, cookie, and retry middleware.
//!
//! Preparing QUIC must not consume the body: failures before dispatch may use
//! the origin route, preserving the selected proxy. After dispatch, only the
//! retry policy may authorize replay, including after a 421 response.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use super::body::ResponseBody;
use sync_wrapper::SyncWrapper;

pub(super) struct ResponseFuture {
    inner: SyncWrapper<
        Pin<Box<dyn Future<Output = crate::Result<http::Response<ResponseBody>>> + Send>>,
    >,
}

impl ResponseFuture {
    pub(super) fn new(
        future: impl Future<Output = crate::Result<http::Response<ResponseBody>>> + Send + 'static,
    ) -> Self {
        Self {
            inner: SyncWrapper::new(Box::pin(future)),
        }
    }
}

impl Future for ResponseFuture {
    type Output = crate::Result<http::Response<ResponseBody>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.inner.get_mut().as_mut().poll(cx)
    }
}

#[cfg(feature = "http3")]
pub(super) use http3::Http3Transport;

#[cfg(feature = "http3")]
mod http3 {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use http::{Request, Response, StatusCode, Uri, Version};

    use super::super::body::{boxed, ResponseBody};
    use super::super::client::HyperClient;
    use super::super::h3_client::{H3Client, PoolClient, Route, RouteInvalidated};
    use crate::alt_svc::AltSvcCache;
    use crate::error::{self, BoxError};
    use crate::http3::{RecoveryReason, TransportInfo, TransportSelection};
    use crate::logging::{classify_error, sanitize_origin, ClientLogger, LogLevel};
    use crate::proxy::Matcher;
    use crate::Body;

    const LOG_TARGET: &str = "htrio::transport";
    const MAX_NETWORK_RECOMPUTATIONS: usize = 2;

    #[derive(Clone)]
    pub(crate) struct Http3Transport {
        pub(crate) client: Option<H3Client>,
        pub(crate) cache: Arc<AltSvcCache>,
        pub(crate) tcp_preconnect: crate::connect::TcpPreconnect,
        pub(crate) discover: bool,
        pub(crate) prior_knowledge: bool,
        pub(crate) proxies: Arc<Vec<Matcher>>,
        pub(crate) connect_timeout: Option<Duration>,
        pub(crate) alternative_timeout: Duration,
        pub(crate) logger: ClientLogger,
    }

    struct CandidateSnapshot {
        generation: u64,
        alternatives: Vec<crate::alt_svc::Alternative>,
        requires_ech: bool,
        race_delay: Duration,
    }

    enum CandidateOutcome {
        Connected(PoolClient, crate::alt_svc::Alternative),
        Failed(BoxError),
        Invalidated,
    }

    enum Prepared {
        Http3(PoolClient, crate::alt_svc::Alternative),
        Tcp(crate::connect::sealed::Conn, TransportSelection),
        Invalidated,
    }

    fn is_route_invalidated(error: &(dyn std::error::Error + 'static)) -> bool {
        let mut current = Some(error);
        while let Some(err) = current {
            if err.is::<RouteInvalidated>() {
                return true;
            }
            current = err.source();
        }
        false
    }

    impl Http3Transport {
        fn sync_generation(&mut self) -> u64 {
            let generation = self.cache.generation();
            if let Some(client) = self.client.as_mut() {
                if client.network_generation(generation) {
                    self.tcp_preconnect.ready.clear();
                }
            }
            generation
        }

        pub(crate) fn network_changed(&mut self) {
            let generation = self.cache.generation();
            if let Some(client) = self.client.as_mut() {
                client.network_generation(generation);
            }
            self.tcp_preconnect.ready.clear();
            if self.logger.is_enabled(LogLevel::Debug, LOG_TARGET) {
                let gen_str = generation.to_string();
                self.logger.emit(
                    LogLevel::Debug,
                    LOG_TARGET,
                    "network_changed",
                    &[("generation", gen_str.as_str())],
                    format_args!("invalidated HTTP/3 pool and routes after network change"),
                );
            }
        }

        pub(crate) fn rebind(&self, socket: std::net::UdpSocket) -> crate::Result<()> {
            self.client
                .as_ref()
                .ok_or_else(|| error::request("HTTP/3 is not configured"))?
                .rebind(socket)
                .map_err(error::request)
        }

        async fn candidates(
            &mut self,
            origin: &Uri,
            proxy: Option<&crate::proxy::Intercepted>,
        ) -> crate::Result<CandidateSnapshot> {
            for _ in 0..=MAX_NETWORK_RECOMPUTATIONS {
                let generation = self.sync_generation();
                let Some(client) = self.client.as_ref() else {
                    return Ok(CandidateSnapshot {
                        generation,
                        alternatives: Vec::new(),
                        requires_ech: false,
                        race_delay: Duration::from_millis(250),
                    });
                };
                let (cached, race_delay) = self.cache.candidates_with_race_delay(origin);
                let mut alternatives = cached
                    .into_iter()
                    .filter(|alternative| !client.is_broken(origin, &alternative.authority, proxy))
                    .collect::<Vec<_>>();
                let services = client.discover(origin, proxy).await;
                if self.cache.generation() != generation {
                    continue;
                }
                let requires_ech = services.iter().any(|service| service.requires_ech);
                if requires_ech {
                    alternatives.clear();
                }
                for service in services {
                    if (!requires_ech || service.requires_ech)
                        && !alternatives
                            .iter()
                            .any(|alternative| alternative.authority == service.authority)
                        && !client.is_broken(origin, &service.authority, proxy)
                    {
                        alternatives.push(service);
                    }
                }
                if self.cache.generation() != generation {
                    continue;
                }
                if requires_ech && alternatives.is_empty() {
                    return Err(error::request("all ECH service routes are unavailable"));
                }
                return Ok(CandidateSnapshot {
                    generation,
                    alternatives,
                    requires_ech,
                    race_delay,
                });
            }
            Err(error::request(RouteInvalidated))
        }

        pub(crate) async fn preconnect(&mut self, origin: Uri) -> crate::Result<()> {
            let mut generation = self.sync_generation();
            let proxy = self
                .proxies
                .iter()
                .find_map(|proxy| proxy.intercept(&origin));
            if self.prior_knowledge {
                self.prepare_with_early(&origin, None, proxy.as_ref(), false, false, None)
                    .await?;
            } else if self.discover
                && self.client.is_some()
                && origin.scheme_str() == Some("https")
                && proxy.as_ref().is_none_or(|proxy| {
                    cfg!(feature = "socks")
                        && matches!(proxy.uri().scheme_str(), Some("socks5" | "socks5h"))
                })
            {
                for attempt in 0..=MAX_NETWORK_RECOMPUTATIONS {
                    let snapshot = self.candidates(&origin, proxy.as_ref()).await?;
                    generation = snapshot.generation;
                    if snapshot.alternatives.is_empty() {
                        break;
                    }
                    let mut failed = Vec::new();
                    match self
                        .prepare_candidates(
                            &origin,
                            snapshot.generation,
                            snapshot.alternatives,
                            proxy.as_ref(),
                            &mut failed,
                            false,
                        )
                        .await
                    {
                        CandidateOutcome::Connected(_, _) => return Ok(()),
                        CandidateOutcome::Invalidated => {
                            if attempt == MAX_NETWORK_RECOMPUTATIONS {
                                return Err(error::request(RouteInvalidated));
                            }
                            continue;
                        }
                        CandidateOutcome::Failed(error) if snapshot.requires_ech => {
                            return Err(error::request(error));
                        }
                        CandidateOutcome::Failed(_) => {
                            if self.cache.generation() != snapshot.generation {
                                if attempt == MAX_NETWORK_RECOMPUTATIONS {
                                    return Err(error::request(RouteInvalidated));
                                }
                                continue;
                            }
                            break;
                        }
                    }
                }
                let connection = self
                    .tcp_preconnect
                    .connect(origin.clone())
                    .await
                    .map_err(error::request)?;
                if self.cache.generation() == generation {
                    self.tcp_preconnect.ready.insert(&origin, connection);
                }
            } else {
                let connection = self
                    .tcp_preconnect
                    .connect(origin.clone())
                    .await
                    .map_err(error::request)?;
                if self.cache.generation() == generation {
                    self.tcp_preconnect.ready.insert(&origin, connection);
                }
            }
            Ok(())
        }

        pub(crate) async fn send(
            mut self,
            tcp: HyperClient,
            mut request: Request<Body>,
        ) -> crate::Result<Response<ResponseBody>> {
            let origin = request.uri().clone();
            let origin_retry = request
                .extensions_mut()
                .remove::<crate::retry::MisdirectedRetry>();
            let started = origin_retry.map_or_else(Instant::now, |retry| retry.started);
            let tcp_selection = if origin_retry.is_some() {
                TransportSelection::MisdirectedFallback
            } else {
                TransportSelection::Origin
            };
            let proxy = self
                .proxies
                .iter()
                .find_map(|proxy| proxy.intercept(&origin));
            let mut generation = self.sync_generation();
            let forced = self.prior_knowledge || request.version() == Version::HTTP_3;
            let supports_http3 = proxy.as_ref().is_none_or(|proxy| {
                cfg!(feature = "socks")
                    && matches!(proxy.uri().scheme_str(), Some("socks5" | "socks5h"))
            });
            // Alt-Used describes this particular transport hop. In particular,
            // it must not leak through redirects or through a TCP fallback.
            request.headers_mut().remove("alt-used");
            // SOCKS authenticates during tunnel setup. HTTP forward proxies
            // still need their authorization header on the TCP request.
            if proxy.is_some() && supports_http3 {
                request
                    .headers_mut()
                    .remove(http::header::PROXY_AUTHORIZATION);
            }

            if forced && !supports_http3 {
                return Err(error::request("HTTP/3 proxying requires SOCKS5 UDP"));
            }

            let allow_early = super::super::h3_client::can_send_early(&request);

            if self.discover
                && origin_retry.is_none()
                && supports_http3
                && self.client.is_some()
                && request.version() == Version::HTTP_11
                && !forced
            {
                for attempt in 0..=MAX_NETWORK_RECOMPUTATIONS {
                    let snapshot = self.candidates(&origin, proxy.as_ref()).await?;
                    generation = snapshot.generation;
                    if snapshot.alternatives.is_empty() {
                        break;
                    }
                    let mut failed = Vec::new();
                    let tcp_prepare = self.tcp_preconnect.clone();
                    let probe_candidates = snapshot
                        .alternatives
                        .iter()
                        .map(|alternative| alternative.authority.clone())
                        .collect::<Vec<_>>();
                    let prepared = {
                        let cache = Arc::clone(&self.cache);
                        let h3 = self.prepare_candidates(
                            &origin,
                            snapshot.generation,
                            snapshot.alternatives,
                            proxy.as_ref(),
                            &mut failed,
                            allow_early,
                        );
                        let tcp_connect = async {
                            tokio::time::sleep(snapshot.race_delay).await;
                            tcp_prepare.connect(origin.clone()).await
                        };
                        tokio::pin!(h3, tcp_connect);
                        if snapshot.requires_ech {
                            match h3.await {
                                CandidateOutcome::Connected(connection, alternative) => {
                                    Prepared::Http3(connection, alternative)
                                }
                                CandidateOutcome::Invalidated => Prepared::Invalidated,
                                CandidateOutcome::Failed(error) => {
                                    return Err(error::request(error));
                                }
                            }
                        } else {
                            tokio::select! {
                                result = &mut h3 => match result {
                                    CandidateOutcome::Connected(connection, alternative) => {
                                        Prepared::Http3(connection, alternative)
                                    }
                                    CandidateOutcome::Invalidated => Prepared::Invalidated,
                                    CandidateOutcome::Failed(_) => {
                                        if cache.generation() != snapshot.generation {
                                            Prepared::Invalidated
                                        } else {
                                            match tcp_connect.await {
                                                Ok(connection)
                                                    if cache.generation() == snapshot.generation =>
                                                {
                                                    Prepared::Tcp(
                                                        connection,
                                                        TransportSelection::ConnectionFallback,
                                                    )
                                                }
                                                Ok(_) => Prepared::Invalidated,
                                                Err(tcp_error) => {
                                                    if cache.generation() != snapshot.generation {
                                                        Prepared::Invalidated
                                                    } else {
                                                        return Err(error::request(tcp_error));
                                                    }
                                                }
                                            }
                                        }
                                    }
                                },
                                result = &mut tcp_connect => match result {
                                    Ok(connection) => {
                                        if cache.generation() != snapshot.generation {
                                            Prepared::Invalidated
                                        } else {
                                            Prepared::Tcp(connection, TransportSelection::TcpRace)
                                        }
                                    }
                                    Err(tcp_error) => match h3.await {
                                        CandidateOutcome::Connected(connection, alternative) => {
                                            Prepared::Http3(connection, alternative)
                                        }
                                        CandidateOutcome::Invalidated => Prepared::Invalidated,
                                        CandidateOutcome::Failed(_) => {
                                            if cache.generation() != snapshot.generation {
                                                Prepared::Invalidated
                                            } else {
                                                return Err(error::request(tcp_error));
                                            }
                                        }
                                    },
                                },
                            }
                        }
                    };
                    match prepared {
                        Prepared::Invalidated => {
                            if attempt == MAX_NETWORK_RECOMPUTATIONS {
                                return Err(error::request(RouteInvalidated));
                            }
                            continue;
                        }
                        Prepared::Http3(connection, alternative) => {
                            *request.version_mut() = Version::HTTP_3;
                            if !alternative.from_dns {
                                request.headers_mut().insert(
                                    "alt-used",
                                    alternative
                                        .authority
                                        .as_str()
                                        .parse()
                                        .expect("valid authority"),
                                );
                            }
                            match self
                                .dispatch(connection, request, &origin, proxy.as_ref(), true)
                                .await
                            {
                                Ok(mut response)
                                    if response.status() == StatusCode::MISDIRECTED_REQUEST =>
                                {
                                    self.annotate(
                                        &mut response,
                                        started,
                                        if alternative.from_dns {
                                            TransportSelection::HttpsRecord
                                        } else {
                                            TransportSelection::AltSvc
                                        },
                                    );
                                    self.cache.remove(&origin, &alternative);
                                    if self.logger.is_enabled(LogLevel::Warn, LOG_TARGET) {
                                        let origin_str = sanitize_origin(&origin);
                                        let alt_str = alternative.authority.as_str();
                                        self.logger.emit(
                                            LogLevel::Warn,
                                            LOG_TARGET,
                                            "h3_misdirected",
                                            &[
                                                ("origin", origin_str.as_str()),
                                                ("alternative", alt_str),
                                            ],
                                            format_args!(
                                                "HTTP/3 returned 421 Misdirected Request; evicted alternative"
                                            ),
                                        );
                                    }
                                    if let Some(client) = self.client.as_ref() {
                                        client.reject(
                                            &origin,
                                            alternative.authority,
                                            proxy.as_ref(),
                                        );
                                    }
                                    // Evict the route even when replay is forbidden. The
                                    // shared policy owns cloning, scope, limits and budget.
                                    // ECH-required routes must never fall back to clear SNI.
                                    if !alternative.requires_ech {
                                        response
                                            .extensions_mut()
                                            .insert(crate::retry::MisdirectedRetry { started });
                                    }
                                    return Ok(response);
                                }
                                Ok(mut response) => {
                                    let selection = if alternative.from_dns {
                                        TransportSelection::HttpsRecord
                                    } else {
                                        TransportSelection::AltSvc
                                    };
                                    self.annotate(&mut response, started, selection);
                                    self.log_transport_selected(
                                        &origin,
                                        &response,
                                        started,
                                        selection,
                                    );
                                    self.observe(&origin, &response, started, generation);
                                    return Ok(response);
                                }
                                Err(error) => return Err(error::request(error)),
                            }
                        }
                        Prepared::Tcp(connection, selection) => {
                            self.tcp_preconnect.ready.insert(&origin, connection);
                            let mut response = tcp
                                .request(request)
                                .await
                                .map_err(error::request)?
                                .map(boxed);
                            self.annotate(&mut response, started, selection);
                            if selection == TransportSelection::TcpRace
                                && generation == self.cache.generation()
                            {
                                if let Some(alternative) = probe_candidates.get(failed.len()) {
                                    self.probe_after_tcp(
                                        &origin,
                                        alternative.clone(),
                                        proxy.as_ref(),
                                        generation,
                                    );
                                }
                            }
                            if generation == self.cache.generation() {
                                for alternative in failed {
                                    if self.logger.is_enabled(LogLevel::Warn, LOG_TARGET) {
                                        let origin_str = sanitize_origin(&origin);
                                        let alt_str = alternative.as_str();
                                        self.logger.emit(
                                            LogLevel::Warn,
                                            LOG_TARGET,
                                            "h3_route_broken",
                                            &[
                                                ("origin", origin_str.as_str()),
                                                ("alternative", alt_str),
                                            ],
                                            format_args!(
                                                "confirmed HTTP/3 alternative broken after TCP fallback succeeded"
                                            ),
                                        );
                                    }
                                    if let Some(client) = self.client.as_ref() {
                                        client.confirm_broken(&origin, alternative, proxy.as_ref());
                                    }
                                }
                            }
                            self.log_transport_selected(&origin, &response, started, selection);
                            self.observe(&origin, &response, started, generation);
                            return Ok(response);
                        }
                    }
                }
            }

            if forced {
                let connection = self
                    .prepare_with_early(&origin, None, proxy.as_ref(), false, allow_early, None)
                    .await?;
                *request.version_mut() = Version::HTTP_3;
                let mut response = self
                    .dispatch(connection, request, &origin, proxy.as_ref(), false)
                    .await
                    .map_err(error::request)?;
                self.annotate(&mut response, started, TransportSelection::ExplicitHttp3);
                self.log_transport_selected(
                    &origin,
                    &response,
                    started,
                    TransportSelection::ExplicitHttp3,
                );
                self.observe(&origin, &response, started, generation);
                return Ok(response);
            }

            let mut response = tcp
                .request(request)
                .await
                .map_err(error::request)?
                .map(boxed);
            self.annotate(&mut response, started, tcp_selection);
            self.log_transport_selected(&origin, &response, started, tcp_selection);
            self.observe(&origin, &response, started, generation);
            Ok(response)
        }

        async fn prepare_candidates(
            &mut self,
            origin: &Uri,
            generation: u64,
            alternatives: Vec<crate::alt_svc::Alternative>,
            proxy: Option<&crate::proxy::Intercepted>,
            failed: &mut Vec<http::uri::Authority>,
            allow_early: bool,
        ) -> CandidateOutcome {
            let mut last: BoxError = "no available HTTP/3 alternative".into();
            for alternative in alternatives {
                if self.cache.generation() != generation {
                    return CandidateOutcome::Invalidated;
                }
                match self
                    .prepare_with_early(
                        origin,
                        Some(Route::from(&alternative)),
                        proxy,
                        true,
                        allow_early,
                        Some(generation),
                    )
                    .await
                {
                    Ok(connection) => {
                        if self.cache.generation() != generation {
                            return CandidateOutcome::Invalidated;
                        }
                        return CandidateOutcome::Connected(connection, alternative);
                    }
                    Err(error) => {
                        if self.cache.generation() != generation || is_route_invalidated(&error) {
                            return CandidateOutcome::Invalidated;
                        }
                        if self.logger.is_enabled(LogLevel::Debug, LOG_TARGET) {
                            let origin_str = sanitize_origin(origin);
                            let alt_str = alternative.authority.as_str();
                            let reason = classify_error(&error);
                            self.logger.emit(
                                LogLevel::Debug,
                                LOG_TARGET,
                                "h3_prepare_failed",
                                &[
                                    ("origin", origin_str.as_str()),
                                    ("alternative", alt_str),
                                    ("reason", reason),
                                ],
                                format_args!("HTTP/3 candidate preparation failed"),
                            );
                        }
                        failed.push(alternative.authority);
                        last = error.into();
                    }
                }
            }
            if self.cache.generation() != generation {
                return CandidateOutcome::Invalidated;
            }
            CandidateOutcome::Failed(last)
        }

        async fn dispatch(
            &mut self,
            mut connection: PoolClient,
            request: Request<Body>,
            origin: &Uri,
            proxy: Option<&crate::proxy::Intercepted>,
            automatic: bool,
        ) -> Result<Response<ResponseBody>, BoxError> {
            // Retain this hop's privacy requirement across confirmed retries.
            // A record expiring between attempts cannot authorize clear SNI.
            let alternative = connection.route();
            let mut pending = Some(request);
            let mut recovery = None;
            for attempt in 0..2 {
                let mut result = connection.send_request(&mut pending).await;
                if let (Some(reason), Ok(response)) = (recovery, result.as_mut()) {
                    response.extensions_mut().insert(reason);
                }
                if result
                    .as_ref()
                    .is_ok_and(|response| response.status() == StatusCode::MISDIRECTED_REQUEST)
                {
                    if let Some(client) = self.client.as_ref() {
                        client.reject_connection(&connection);
                    }
                }
                if result.is_ok() || pending.is_none() || attempt == 1 {
                    return result;
                }
                let reason = if result.as_ref().err().is_some_and(|error| {
                    error.is::<super::super::h3_client::session::EarlyDataRejected>()
                }) {
                    RecoveryReason::EarlyDataRejected
                } else {
                    RecoveryReason::ConnectionRetired
                };
                let (level, event) = match reason {
                    RecoveryReason::EarlyDataRejected => (LogLevel::Warn, "h3_early_data_rejected"),
                    _ => (LogLevel::Debug, "h3_connection_retired"),
                };
                if self.logger.is_enabled(level, LOG_TARGET) {
                    let origin_str = sanitize_origin(origin);
                    self.logger.emit(
                        level,
                        LOG_TARGET,
                        event,
                        &[("origin", origin_str.as_str())],
                        format_args!("reconnecting HTTP/3 route after {reason:?}"),
                    );
                }
                recovery = Some(reason);
                if let Some(client) = self.client.as_ref() {
                    client.retire_connection(&connection);
                }
                connection = self
                    .prepare_with_early(
                        origin,
                        Some(alternative.clone()),
                        proxy,
                        automatic,
                        false,
                        None,
                    )
                    .await
                    .map_err(|error| Box::new(error) as BoxError)?;
            }
            unreachable!("bounded reconnect returns a result")
        }

        async fn prepare_with_early(
            &mut self,
            origin: &Uri,
            alternative: Option<Route>,
            proxy: Option<&crate::proxy::Intercepted>,
            automatic: bool,
            allow_early: bool,
            expected_generation: Option<u64>,
        ) -> crate::Result<PoolClient> {
            let client = self.client.as_mut().ok_or_else(|| {
                error::request("HTTP/3 requires a rustls configuration with TLS 1.3 support")
            })?;
            let timeout = if automatic {
                Some(
                    self.connect_timeout
                        .map_or(self.alternative_timeout, |timeout| {
                            timeout.min(self.alternative_timeout)
                        }),
                )
            } else {
                self.connect_timeout
            };
            let deadline =
                timeout.and_then(|timeout| tokio::time::Instant::now().checked_add(timeout));
            let connect = client.prepare(
                origin,
                alternative,
                proxy,
                allow_early,
                deadline,
                expected_generation,
            );
            let result = match timeout {
                Some(timeout) => tokio::time::timeout(timeout, connect)
                    .await
                    .map_err(|_| error::request(error::TimedOut))?,
                None => connect.await,
            };
            result.map_err(|error: BoxError| error::request(error))
        }

        fn probe_after_tcp(
            &self,
            origin: &Uri,
            alternative: http::uri::Authority,
            proxy: Option<&crate::proxy::Intercepted>,
            generation: u64,
        ) {
            let Some(client) = self.client.as_ref() else {
                return;
            };
            let Some(guard) = client.probe(origin, alternative.clone(), proxy, generation) else {
                return;
            };
            let mut transport = self.clone();
            let origin = origin.clone();
            let proxy = proxy.cloned();
            tokio::spawn(async move {
                let _guard = guard;
                let result = transport
                    .prepare_with_early(
                        &origin,
                        Some(Route {
                            authority: alternative.clone(),
                            requires_ech: false,
                        }),
                        proxy.as_ref(),
                        true,
                        false,
                        Some(generation),
                    )
                    .await;
                if result.is_err() && transport.cache.generation() == generation {
                    if transport.logger.is_enabled(LogLevel::Warn, LOG_TARGET) {
                        let origin_str = sanitize_origin(&origin);
                        let alt_str = alternative.as_str();
                        transport.logger.emit(
                            LogLevel::Warn,
                            LOG_TARGET,
                            "h3_route_broken",
                            &[("origin", origin_str.as_str()), ("alternative", alt_str)],
                            format_args!("background HTTP/3 probe failed; marking route broken"),
                        );
                    }
                    if let Some(client) = transport.client.as_ref() {
                        client.confirm_broken(&origin, alternative, proxy.as_ref());
                    }
                } else if transport.logger.is_enabled(LogLevel::Debug, LOG_TARGET) {
                    let origin_str = sanitize_origin(&origin);
                    let alt_str = alternative.as_str();
                    let outcome = if result.is_ok() { "healthy" } else { "stale" };
                    transport.logger.emit(
                        LogLevel::Debug,
                        LOG_TARGET,
                        "h3_probe_done",
                        &[
                            ("origin", origin_str.as_str()),
                            ("alternative", alt_str),
                            ("outcome", outcome),
                        ],
                        format_args!("background HTTP/3 probe finished"),
                    );
                }
            });
        }

        fn log_transport_selected(
            &self,
            origin: &Uri,
            response: &Response<ResponseBody>,
            started: Instant,
            selection: TransportSelection,
        ) {
            if !self.logger.is_enabled(LogLevel::Debug, LOG_TARGET) {
                return;
            }
            let origin_str = sanitize_origin(origin);
            let protocol = match response.version() {
                Version::HTTP_3 => "h3",
                Version::HTTP_2 => "h2",
                Version::HTTP_11 => "http/1.1",
                Version::HTTP_10 => "http/1.0",
                _ => "other",
            };
            let selection_str = match selection {
                TransportSelection::AltSvc => "alt_svc",
                TransportSelection::HttpsRecord => "https_record",
                TransportSelection::ExplicitHttp3 => "explicit_h3",
                TransportSelection::TcpRace => "tcp_race",
                TransportSelection::ConnectionFallback => "connection_fallback",
                TransportSelection::Origin => "origin",
                TransportSelection::MisdirectedFallback => "misdirected_fallback",
            };
            let elapsed_ms = started.elapsed().as_millis().to_string();
            self.logger.emit(
                LogLevel::Debug,
                LOG_TARGET,
                "transport_selected",
                &[
                    ("origin", origin_str.as_str()),
                    ("protocol", protocol),
                    ("selection", selection_str),
                    ("elapsed_ms", elapsed_ms.as_str()),
                ],
                format_args!("request completed transport selection"),
            );
        }

        fn annotate(
            &self,
            response: &mut Response<ResponseBody>,
            started: Instant,
            selection: TransportSelection,
        ) {
            let info = TransportInfo {
                protocol: response.version(),
                time_to_headers: started.elapsed(),
                selection,
                recovery: response.extensions().get::<RecoveryReason>().copied(),
            };
            response.extensions_mut().insert(info);
        }

        fn observe(
            &self,
            origin: &Uri,
            response: &Response<ResponseBody>,
            started: Instant,
            generation: u64,
        ) {
            if self.discover {
                self.cache.observe(
                    origin,
                    response.status(),
                    response.headers(),
                    started.elapsed(),
                );
                // Record route setup time (DNS + proxy negotiation + QUIC setup) only for
                // connections without early data (whose connect_time can finish before TLS
                // confirmation) and only when the response belongs to the current network
                // generation.
                if let Some(info) = response.extensions().get::<crate::http3::ConnectionInfo>() {
                    if !info.used_early_data()
                        && info.early_data_status() == crate::http3::EarlyDataStatus::NotAttempted
                    {
                        self.cache
                            .observe_connect_time(origin, info.connect_time(), generation);
                    }
                }
            }
        }
    }
}
