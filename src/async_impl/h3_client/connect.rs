//! Establish QUIC and HTTP/3 without sending an origin request body.
//!
//! The destination authority controls routing; the origin controls SNI and
//! certificate verification. Connection budgets are applied by the transport
//! to include DNS, SOCKS negotiation, and the QUIC/TLS handshake.

use crate::async_impl::h3_client::dns::resolve_host;
use crate::dns::DynResolver;
use crate::error::BoxError;
use bytes::Bytes;
use h3::client::SendRequest;
use h3_quinn::{Connection, OpenStreams};
use http::Uri;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint, TransportConfig};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(super) struct H3Connection {
    pub(super) driver: h3::client::Connection<Connection, Bytes>,
    pub(super) sender: SendRequest<OpenStreams, Bytes>,
    pub(super) endpoint: Endpoint,
    pub(super) connection: quinn::Connection,
    pub(super) early: super::session::EarlyData,
    pub(super) ech: bool,
}

const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(75);

#[derive(Default)]
struct DirectEndpoint {
    active: Option<(Endpoint, tokio::runtime::Handle)>,
    pending_socket: Option<std::net::UdpSocket>,
}

/// HTTP/3 settings applied to direct and tunneled connections.
#[derive(Clone)]
pub(crate) struct H3ClientConfig {
    /// Maximum uncompressed field section size advertised in HTTP/3 SETTINGS.
    ///
    /// See [header size constraints] section of the specification for details.
    ///
    /// [header size constraints]: https://www.rfc-editor.org/rfc/rfc9114.html#name-header-size-constraints
    ///
    pub(crate) max_field_section_size: Option<u64>,
    pub(crate) max_frame_size: Option<u64>,
    pub(crate) tls_info: bool,
    pub(crate) verifier: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>,

    /// Send reserved protocol values to exercise peers' extension handling.
    pub(crate) send_grease: Option<bool>,
    pub(crate) qpack: (u64, u64),
    pub(crate) coalescing: bool,
    pub(crate) partition_sessions: bool,
}

impl Default for H3ClientConfig {
    fn default() -> Self {
        Self {
            max_field_section_size: None,
            max_frame_size: None,
            tls_info: false,
            verifier: None,
            send_grease: None,
            qpack: (4096, 16),
            coalescing: false,
            partition_sessions: true,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ServiceOriginKey {
    host: String,
    port: u16,
}

trait ServiceOriginLookup {
    fn key_parts(&self) -> (&str, u16);
}

impl std::hash::Hash for ServiceOriginKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
}

impl<'a> std::borrow::Borrow<dyn ServiceOriginLookup + 'a> for ServiceOriginKey {
    fn borrow(&self) -> &(dyn ServiceOriginLookup + 'a) {
        self
    }
}

impl PartialEq for dyn ServiceOriginLookup + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for dyn ServiceOriginLookup + '_ {}

impl std::hash::Hash for dyn ServiceOriginLookup + '_ {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
}

impl ServiceOriginLookup for ServiceOriginKey {
    fn key_parts(&self) -> (&str, u16) {
        (self.host.as_str(), self.port)
    }
}

impl ServiceOriginLookup for (&str, u16) {
    fn key_parts(&self) -> (&str, u16) {
        *self
    }
}

pub(super) struct CachedAlternative {
    pub(super) authority: http::uri::Authority,
    pub(super) ttl: Duration,
    pub(super) requires_ech: bool,
}

struct CachedServices {
    expiry: std::time::Instant,
    endpoints: Arc<[crate::dns::ServiceEndpoint]>,
    alternatives: Arc<[CachedAlternative]>,
}

#[derive(Clone)]
pub(crate) struct H3Connector {
    resolver: DynResolver,
    endpoint: Arc<Mutex<DirectEndpoint>>,
    quic_config: ClientConfig,
    tls: Arc<rustls::ClientConfig>,
    transport: Arc<TransportConfig>,
    client_config: H3ClientConfig,
    local_addr: Option<IpAddr>,
    happy_eyeballs_delay: Duration,
    logger: crate::logging::ClientLogger,
    network_epoch: Arc<std::sync::atomic::AtomicU64>,
    routes:
        Arc<Mutex<std::collections::HashMap<super::pool::Key, Arc<super::session::RouteState>>>>,
    services: Arc<Mutex<std::collections::HashMap<ServiceOriginKey, CachedServices>>>,
}

impl H3Connector {
    pub fn new(
        resolver: DynResolver,
        tls: rustls::ClientConfig,
        local_addr: Option<IpAddr>,
        transport_config: TransportConfig,
        client_config: H3ClientConfig,
    ) -> Result<H3Connector, BoxError> {
        let tls = Arc::new(tls);
        let quic_client_config = Arc::new(QuicClientConfig::try_from(tls.clone())?);
        let transport = Arc::new(transport_config);
        let mut config = ClientConfig::new(quic_client_config);
        config.transport_config(transport.clone());

        Ok(Self {
            resolver,
            endpoint: Default::default(),
            quic_config: config,
            tls,
            transport,
            client_config,
            local_addr,
            happy_eyeballs_delay: HAPPY_EYEBALLS_DELAY,
            logger: crate::logging::ClientLogger::default(),
            services: Default::default(),
            routes: Default::default(),
            network_epoch: Default::default(),
        })
    }

    pub(crate) fn with_logger(mut self, logger: crate::logging::ClientLogger) -> Self {
        self.logger = logger;
        self
    }

    pub(super) fn logger(&self) -> &crate::logging::ClientLogger {
        &self.logger
    }

    fn origin_parts(origin: &Uri) -> (&str, u16) {
        (
            origin.host().unwrap_or(""),
            origin.port_u16().unwrap_or(443),
        )
    }

    pub(super) async fn discover(
        &self,
        origin: &Uri,
    ) -> Result<Arc<[CachedAlternative]>, BoxError> {
        let lookup = Self::origin_parts(origin);
        if let Some(entry) = self
            .services
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&lookup as &dyn ServiceOriginLookup)
            .filter(|entry| entry.expiry > std::time::Instant::now())
        {
            return Ok(Arc::clone(&entry.alternatives));
        }
        let host = origin.host().ok_or("HTTPS origin has no host")?;
        if host.parse::<IpAddr>().is_ok() || host.starts_with('[') {
            return Ok(Arc::from([]));
        }
        let epoch = self
            .network_epoch
            .load(std::sync::atomic::Ordering::Relaxed);
        let mut endpoints = self
            .resolver
            .resolve_service(host, origin.port_u16().unwrap_or(443))
            .await?;
        if epoch
            != self
                .network_epoch
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Ok(Arc::from([]));
        }
        endpoints.truncate(16);
        for endpoint in &mut endpoints {
            endpoint.addresses.truncate(16);
            // Keep ECH present on unusable records so selection fails closed.
            if endpoint
                .ech_config_list
                .as_ref()
                .is_some_and(|ech| ech.len() > 16 * 1024)
            {
                endpoint.ech_config_list = Some(Vec::new());
            }
        }
        endpoints.retain(|endpoint| {
            endpoint.priority != 0
                && endpoint.port != 0
                && !endpoint.ttl.is_zero()
                && endpoint.alpn.iter().any(|alpn| alpn == b"h3")
                && !endpoint.target.contains('@')
                && format!("{}:{}", endpoint.target, endpoint.port)
                    .parse::<http::uri::Authority>()
                    .is_ok()
        });
        if endpoints
            .iter()
            .any(|endpoint| endpoint.ech_config_list.is_some())
        {
            endpoints.retain(|endpoint| endpoint.ech_config_list.is_some());
        }
        endpoints.sort_by_key(|endpoint| endpoint.priority);
        endpoints.truncate(8);
        let ttl = endpoints
            .iter()
            .map(|endpoint| endpoint.ttl)
            .min()
            .unwrap_or(Duration::from_secs(60))
            .min(Duration::from_secs(86_400));
        let alternatives: Arc<[CachedAlternative]> = endpoints
            .iter()
            .filter_map(|endpoint| {
                format!("{}:{}", endpoint.target, endpoint.port)
                    .parse()
                    .ok()
                    .map(|authority| CachedAlternative {
                        authority,
                        ttl: endpoint.ttl,
                        requires_ech: endpoint.ech_config_list.is_some(),
                    })
            })
            .collect();
        let endpoints: Arc<[crate::dns::ServiceEndpoint]> = endpoints.into();
        let mut cache = self.services.lock().unwrap_or_else(|e| e.into_inner());
        if epoch
            != self
                .network_epoch
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Ok(Arc::from([]));
        }
        let now = std::time::Instant::now();
        cache.retain(|_, entry| entry.expiry > now);
        if cache.len() >= 256
            && let Some(oldest) = cache.keys().next().cloned()
        {
            cache.remove(&oldest);
        }
        let key = ServiceOriginKey {
            host: lookup.0.to_owned(),
            port: lookup.1,
        };
        cache.insert(
            key,
            CachedServices {
                expiry: now + ttl,
                endpoints,
                alternatives: Arc::clone(&alternatives),
            },
        );
        Ok(alternatives)
    }

    fn service(
        &self,
        origin: &Uri,
        alternative: &http::uri::Authority,
    ) -> Option<crate::dns::ServiceEndpoint> {
        let lookup = Self::origin_parts(origin);
        self.services
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&lookup as &dyn ServiceOriginLookup)
            .filter(|entry| entry.expiry > std::time::Instant::now())?
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.target.eq_ignore_ascii_case(alternative.host())
                    && endpoint.port == alternative.port_u16().unwrap_or(443)
            })
            .cloned()
    }

    pub(super) fn coalescing_enabled(&self) -> bool {
        self.client_config.coalescing
    }

    pub(crate) fn can_coalesce(
        &self,
        origin: &Uri,
        destination: &http::uri::Authority,
        info: &crate::http3::ConnectionInfo,
    ) -> bool {
        let connection = &info.connection;
        if connection.is_handshaking()
            || info.uses_ech()
            || !self.coalescing_enabled()
            || self.tls.client_auth_cert_resolver.has_certs()
            || self
                .service(origin, destination)
                .is_some_and(|service| service.ech_config_list.is_some())
        {
            return false;
        }
        let Some(verifier) = self.client_config.verifier.as_ref() else {
            return false;
        };
        let Some(host) = origin.host() else {
            return false;
        };
        let Ok(name) =
            rustls::pki_types::ServerName::try_from(host.trim_matches(['[', ']']).to_owned())
        else {
            return false;
        };
        let Some(identity) = connection.peer_identity() else {
            return false;
        };
        let Ok(chain) = identity.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        else {
            return false;
        };
        let Some(leaf) = chain.first() else {
            return false;
        };
        verifier
            .verify_server_cert(
                leaf,
                &chain[1..],
                &name,
                &[],
                rustls::pki_types::UnixTime::now(),
            )
            .is_ok()
    }

    fn route(
        &self,
        origin: &Uri,
        alternative: &http::uri::Authority,
        proxy: Option<&crate::proxy::Intercepted>,
    ) -> Result<Arc<super::session::RouteState>, BoxError> {
        let mut key = super::pool::extract_domain(origin)?;
        key.2 = alternative.clone();
        key.3 = proxy.map(super::pool::ProxyKey::new);
        let mut routes = self.routes.lock().unwrap();
        if let Some(route) = routes.get(&key) {
            return Ok(route.clone());
        }
        if routes.len() >= 256
            && let Some(oldest) = routes.keys().next().cloned()
        {
            routes.remove(&oldest);
        }
        let route = Arc::new(super::session::RouteState::new(
            &self.tls,
            self.client_config.partition_sessions,
        ));
        routes.insert(key, route.clone());
        Ok(route)
    }

    fn route_tls(
        &self,
        service: Option<&crate::dns::ServiceEndpoint>,
        route: &super::session::RouteState,
    ) -> Result<Arc<rustls::ClientConfig>, BoxError> {
        let Some(ech) = service.and_then(|service| service.ech_config_list.as_ref()) else {
            return Ok(route.tls.clone());
        };
        let verifier = self
            .client_config
            .verifier
            .clone()
            .ok_or("DNS ECH requires the certificate verifier used by the TLS configuration")?;
        let ech = rustls::client::EchConfig::new(
            rustls::pki_types::EchConfigListBytes::from(ech.as_slice()),
            rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
        )?;
        let mut tls =
            rustls::ClientConfig::builder_with_provider(self.tls.crypto_provider().clone())
                .with_ech(ech.into())?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_client_cert_resolver(self.tls.client_auth_cert_resolver.clone());
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.resumption = route.tls.resumption.clone();
        tls.key_log = self.tls.key_log.clone();
        tls.enable_early_data = self.tls.enable_early_data;
        tls.max_fragment_size = self.tls.max_fragment_size;
        Ok(Arc::new(tls))
    }

    fn route_config(
        &self,
        service: Option<&crate::dns::ServiceEndpoint>,
        route: &super::session::RouteState,
    ) -> Result<ClientConfig, BoxError> {
        let key = service.and_then(|service| service.ech_config_list.clone());
        let mut cached = route.quic.lock().unwrap();
        if let Some((_, config)) = cached.as_ref().filter(|(previous, _)| previous == &key) {
            return Ok(config.clone());
        }
        let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(
            self.route_tls(service, route)?,
        )?));
        config.transport_config(self.transport.clone());
        *cached = Some((key, config.clone()));
        Ok(config)
    }

    pub(super) async fn connect(
        &mut self,
        origin: Uri,
        route: super::Route,
        proxy: Option<&crate::proxy::Intercepted>,
        allow_early: bool,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<H3Connection, BoxError> {
        let super::Route {
            authority: alternative,
            requires_ech,
        } = route;
        let server_name = origin
            .host()
            .ok_or("origin must have a host")?
            .trim_start_matches('[')
            .trim_end_matches(']');
        let host = alternative
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let service = self.service(&origin, &alternative);
        let ech = service
            .as_ref()
            .is_some_and(|service| service.ech_config_list.is_some());
        if requires_ech && !ech {
            return Err("selected ECH route no longer has usable service metadata".into());
        }
        let route = self.route(&origin, &alternative, proxy)?;
        let quic_config = self.route_config(service.as_ref(), &route)?;
        if let Some(proxy) = proxy {
            #[cfg(feature = "socks")]
            return self
                .connect_socks(
                    proxy,
                    host,
                    alternative.port_u16(),
                    server_name,
                    quic_config,
                    route,
                    allow_early,
                    deadline,
                )
                .await
                .map(|mut established| {
                    established.ech = ech;
                    established
                });
            #[cfg(not(feature = "socks"))]
            {
                let _ = proxy;
                return Err("HTTP/3 SOCKS5 proxying requires the socks Cargo feature".into());
            }
        }
        let addrs = match resolve_host(&mut self.resolver, host, alternative.port_u16(), 443).await
        {
            Ok(addresses) if !addresses.is_empty() => addresses,
            result => match service {
                Some(service) if !service.addresses.is_empty() => service
                    .addresses
                    .into_iter()
                    .take(16)
                    .map(|mut address| {
                        address.set_port(service.port);
                        address
                    })
                    .collect(),
                _ => result?,
            },
        };

        // The destination comes from Alt-Svc; TLS still authenticates the origin.
        self.remote_connect(
            addrs,
            server_name,
            quic_config,
            route,
            allow_early,
            deadline,
        )
        .await
        .map(|mut established| {
            established.ech = ech;
            established
        })
    }

    pub(crate) fn tls_info(&self) -> bool {
        self.client_config.tls_info
    }

    pub(crate) fn network_changed(&mut self) {
        // Existing streams retain their endpoint and tunnel. Future connections
        // bind on the new network without migrating a SOCKS association.
        self.network_epoch
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *self.endpoint.lock().unwrap_or_else(|e| e.into_inner()) = DirectEndpoint::default();
        self.services
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        for route in self
            .routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
        {
            route.quic.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
    }

    pub(super) fn clear_dns_cache(&self) {
        self.resolver.clear_cache();
    }

    fn endpoint(&self) -> Result<Endpoint, BoxError> {
        let mut shared = self.endpoint.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((endpoint, _)) = shared.active.as_ref() {
            return Ok(endpoint.clone());
        }
        // Bind lazily inside the request's runtime, so Client::new() also works
        // before entering Tokio or on the blocking client's worker thread.
        let socket_addr = match self.local_addr {
            Some(ip) => SocketAddr::new(ip, 0),
            None => "[::]:0".parse::<SocketAddr>().unwrap(),
        };
        let runtime = tokio::runtime::Handle::try_current()?;
        let mut endpoint = match shared.pending_socket.take() {
            Some(socket) => Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                socket,
                Arc::new(quinn::TokioRuntime),
            )?,
            None => Endpoint::client(socket_addr)?,
        };
        endpoint.set_default_client_config(self.quic_config.clone());
        shared.active = Some((endpoint.clone(), runtime));
        Ok(endpoint)
    }

    pub(crate) fn rebind(&self, socket: std::net::UdpSocket) -> Result<(), BoxError> {
        socket.set_nonblocking(true)?;
        let mut shared = self.endpoint.lock().unwrap();
        if let Some((endpoint, runtime)) = shared.active.as_ref() {
            // Register with the endpoint's runtime even when the caller is on
            // an application thread, or currently inside a different runtime.
            let _enter = runtime.enter();
            endpoint.rebind(socket)?;
        } else {
            shared.pending_socket = Some(socket);
        }
        Ok(())
    }

    #[cfg(feature = "socks")]
    async fn connect_socks(
        &mut self,
        proxy: &crate::proxy::Intercepted,
        host: &str,
        port: Option<u16>,
        server_name: &str,
        quic_config: ClientConfig,
        route: Arc<super::session::RouteState>,
        allow_early: bool,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<H3Connection, BoxError> {
        use super::socks::Target;
        let targets =
            if proxy.uri().scheme_str() == Some("socks5h") && host.parse::<IpAddr>().is_err() {
                vec![Target::Domain(host.to_owned(), port.unwrap_or(443))]
            } else {
                resolve_host(&mut self.resolver, host, port, 443)
                    .await?
                    .into_iter()
                    .map(Target::Ip)
                    .collect()
            };
        let targets = targets.into_iter().take(16);
        let connector = self.clone();
        let proxy = proxy.clone();
        let server_name = server_name.to_owned();
        race_candidates(
            targets,
            self.happy_eyeballs_delay,
            "HTTP/3 target resolved no addresses",
            move |target| {
                let connector = connector.clone();
                let proxy = proxy.clone();
                let quic_config = quic_config.clone();
                let route = route.clone();
                let server_name = server_name.clone();
                async move {
                    connector
                        .connect_socks_target(
                            &proxy,
                            target,
                            &server_name,
                            quic_config,
                            route,
                            allow_early,
                            deadline,
                        )
                        .await
                }
            },
        )
        .await
    }

    #[cfg(feature = "socks")]
    async fn connect_socks_target(
        &self,
        proxy: &crate::proxy::Intercepted,
        target: super::socks::Target,
        server_name: &str,
        quic_config: ClientConfig,
        route: Arc<super::session::RouteState>,
        allow_early: bool,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<H3Connection, BoxError> {
        let (socket, peer) = match super::socks::SocksSocket::connect(
            proxy,
            target,
            &mut self.resolver.clone(),
            self.local_addr,
        )
        .await
        {
            Ok(pair) => pair,
            Err(error) => {
                if self
                    .logger
                    .is_enabled(crate::logging::LogLevel::Warn, "htrio::h3::socks")
                {
                    let reason = crate::logging::classify_error(error.as_ref());
                    self.logger.emit(
                        crate::logging::LogLevel::Warn,
                        "htrio::h3::socks",
                        "h3_socks_failed",
                        &[("server", server_name), ("reason", reason)],
                        format_args!("SOCKS5 UDP association failed"),
                    );
                }
                return Err(error);
            }
        };
        let mut endpoint = Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )?;
        endpoint.set_default_client_config(quic_config);
        let (connection, early) = tokio::select! {
            result = super::session::EarlyData::connect(endpoint.connect(peer, server_name)?, route, allow_early, deadline) => result?,
            _ = socket.closed() => return Err("SOCKS5 UDP association closed during handshake".into()),
        };
        let monitored = connection.clone();
        let result = Self::build_h3(&endpoint, connection, &self.client_config, early).await;
        if result.is_err() {
            monitored.close(0_u32.into(), b"HTTP/3 setup failed");
            return result;
        }
        tokio::spawn(async move {
            tokio::select! {
                _ = monitored.closed() => {},
                _ = socket.closed() => monitored.close(0_u32.into(), b"SOCKS5 association closed"),
            }
        });
        result
    }

    async fn remote_connect(
        &mut self,
        addrs: Vec<SocketAddr>,
        server_name: &str,
        quic_config: ClientConfig,
        route: Arc<super::session::RouteState>,
        allow_early: bool,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<H3Connection, BoxError> {
        let endpoint = self.endpoint()?;
        let last_peer = *route.last_peer.lock().unwrap_or_else(|e| e.into_inner());
        let ordered = order_addresses(&addrs, last_peer);
        let targets = ordered
            .into_iter()
            .filter(|addr| {
                self.local_addr
                    .is_none_or(|ip| ip.is_ipv4() == addr.is_ipv4())
            })
            .take(16);
        let config = self.client_config.clone();
        let logger = self.logger.clone();
        let server_name = server_name.to_owned();
        race_candidates(
            targets,
            self.happy_eyeballs_delay,
            "no compatible addresses to connect to",
            move |address| {
                let endpoint = endpoint.clone();
                let config = config.clone();
                let quic_config = quic_config.clone();
                let route = route.clone();
                let logger = logger.clone();
                let server_name = server_name.clone();
                async move {
                    let result = async {
                        let connecting =
                            endpoint.connect_with(quic_config, address, &server_name)?;
                        let (connection, early) = super::session::EarlyData::connect(
                            connecting,
                            route,
                            allow_early,
                            deadline,
                        )
                        .await?;
                        Self::build_h3(&endpoint, connection, &config, early).await
                    }
                    .await;
                    if let Err(ref error) = result
                        && logger.is_enabled(crate::logging::LogLevel::Debug, "htrio::h3::connect")
                    {
                        let peer = address.to_string();
                        let reason = crate::logging::classify_error(error.as_ref());
                        logger.emit(
                            crate::logging::LogLevel::Debug,
                            "htrio::h3::connect",
                            "h3_candidate_failed",
                            &[
                                ("server", server_name.as_str()),
                                ("peer", peer.as_str()),
                                ("reason", reason),
                            ],
                            format_args!("HTTP/3 candidate attempt failed"),
                        );
                    }
                    result
                }
            },
        )
        .await
    }

    async fn build_h3(
        endpoint: &Endpoint,
        connection: quinn::Connection,
        config: &H3ClientConfig,
        early: super::session::EarlyData,
    ) -> Result<H3Connection, BoxError> {
        let mut builder = h3::client::builder();
        builder.enable_extended_connect(true);
        if early.attempted {
            let remembered = *early.route.settings.lock().unwrap();
            if let Some(settings) = remembered {
                builder.remembered_settings(settings);
            }
        }
        builder.qpack(config.qpack.0, config.qpack.1);
        if let Some(size) = config.max_field_section_size {
            builder.max_field_section_size(size);
        }
        if let Some(size) = config.max_frame_size {
            builder.max_frame_size(size);
        }
        if let Some(grease) = config.send_grease {
            builder.send_grease(grease);
        }
        let (driver, sender) = builder.build(Connection::new(connection.clone())).await?;
        Ok(H3Connection {
            driver,
            sender,
            endpoint: endpoint.clone(),
            connection,
            early,
            ech: false,
        })
    }
}

fn order_addresses(addrs: &[SocketAddr], last_peer: Option<SocketAddr>) -> Vec<SocketAddr> {
    let mut ipv6 = addrs.iter().copied().filter(|addr| addr.is_ipv6());
    let mut ipv4 = addrs.iter().copied().filter(|addr| addr.is_ipv4());
    let prefer_v6 = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let mut ordered = Vec::with_capacity(addrs.len());
    loop {
        let (first, second) = if prefer_v6 {
            (ipv6.next(), ipv4.next())
        } else {
            (ipv4.next(), ipv6.next())
        };
        if first.is_none() && second.is_none() {
            break;
        }
        ordered.extend(first);
        ordered.extend(second);
    }
    if let Some(last) = last_peer
        && let Some(pos) = ordered.iter().position(|addr| *addr == last)
    {
        let preferred = ordered.remove(pos);
        ordered.insert(0, preferred);
    }
    ordered
}

/// Fail-fast Happy Eyeballs candidate scheduler shared by direct and SOCKS5 HTTP/3 connects.
///
/// Starts the first candidate immediately, arms a stagger timer while more candidates remain,
/// and immediately starts the next candidate on any attempt failure without waiting for the
/// stagger timer to elapse.
async fn race_candidates<T, R, Fut, F>(
    targets: impl IntoIterator<Item = T>,
    stagger: Duration,
    empty_error: &'static str,
    start: F,
) -> Result<R, BoxError>
where
    R: Send + 'static,
    Fut: std::future::Future<Output = Result<R, BoxError>> + Send + 'static,
    F: FnMut(T) -> Fut,
{
    race_candidates_with_timer(targets, empty_error, start, || {
        Box::pin(tokio::time::sleep(stagger))
    })
    .await
}

async fn race_candidates_with_timer<T, R, Fut, F, TimerFut, TimerFn>(
    targets: impl IntoIterator<Item = T>,
    empty_error: &'static str,
    mut start: F,
    mut next_stagger: TimerFn,
) -> Result<R, BoxError>
where
    R: Send + 'static,
    Fut: std::future::Future<Output = Result<R, BoxError>> + Send + 'static,
    F: FnMut(T) -> Fut,
    TimerFut: std::future::Future<Output = ()> + Unpin,
    TimerFn: FnMut() -> TimerFut,
{
    let mut remaining = targets.into_iter().peekable();
    let mut attempts = tokio::task::JoinSet::new();
    if let Some(first) = remaining.next() {
        attempts.spawn(start(first));
    }
    let mut next_timer = remaining.peek().is_some().then(&mut next_stagger);
    let mut last: BoxError = empty_error.into();
    while !attempts.is_empty() {
        let finished = if let Some(timer) = next_timer.as_mut() {
            tokio::select! {
                result = attempts.join_next() => result,
                () = timer => {
                    match remaining.next() { Some(target) => {
                        attempts.spawn(start(target));
                        next_timer = remaining.peek().is_some().then(&mut next_stagger);
                    } _ => {
                        next_timer = None;
                    }}
                    continue;
                }
            }
        } else {
            attempts.join_next().await
        };
        match finished {
            Some(Ok(Ok(value))) => return Ok(value),
            Some(Ok(Err(error))) => {
                last = error;
                match remaining.next() {
                    Some(target) => {
                        attempts.spawn(start(target));
                        next_timer = remaining.peek().is_some().then(&mut next_stagger);
                    }
                    _ => {
                        next_timer = None;
                    }
                }
            }
            Some(Err(error)) => last = error.into(),
            None => break,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_addresses_promotes_last_peer_and_interleaves_families() {
        let v6_a: SocketAddr = "[::1]:443".parse().unwrap();
        let v6_b: SocketAddr = "[::2]:443".parse().unwrap();
        let v4_a: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let v4_b: SocketAddr = "127.0.0.2:443".parse().unwrap();

        assert_eq!(
            order_addresses(&[v6_a, v6_b, v4_a, v4_b], None),
            vec![v6_a, v4_a, v6_b, v4_b]
        );
        assert_eq!(
            order_addresses(&[v6_a, v6_b, v4_a, v4_b], Some(v4_b)),
            vec![v4_b, v6_a, v4_a, v6_b]
        );
    }
    #[test]
    fn discovered_ech_encrypts_the_origin_name_in_the_quic_client_hello() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let identity =
            rcgen::generate_simple_self_signed(vec!["private-origin.test".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(identity.cert.der().clone()).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        let config = H3ClientConfig {
            verifier: Some(verifier),
            ..Default::default()
        };
        let connector = H3Connector::new(
            DynResolver::new(Arc::new(crate::dns::gai::GaiResolver::new())),
            tls,
            None,
            TransportConfig::default(),
            config,
        )
        .unwrap();
        let route = super::super::session::RouteState::new(&connector.tls, true);
        let mut contents = vec![0, 0, 0x20, 0, 32];
        contents.extend_from_slice(&[9]);
        contents.extend_from_slice(&[0; 31]);
        contents.extend_from_slice(&[0, 4, 0, 1, 0, 1, 0, 11]);
        contents.extend_from_slice(b"public.test");
        contents.extend_from_slice(&[0, 0]);
        let mut config = vec![0xfe, 0x0d];
        config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        config.extend_from_slice(&contents);
        let mut list = (config.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&config);
        let mut endpoint = crate::dns::ServiceEndpoint::http3("service.test", 443);
        endpoint.ech_config_list = Some(list);
        let tls = connector.route_tls(Some(&endpoint), &route).unwrap();
        let name = rustls::pki_types::ServerName::try_from("private-origin.test").unwrap();
        let mut session =
            rustls::quic::ClientConnection::new(tls, rustls::quic::Version::V1, name, Vec::new())
                .unwrap();
        let mut hello = Vec::new();
        session.write_hs(&mut hello);
        assert!(
            hello
                .windows(b"public.test".len())
                .any(|bytes| bytes == b"public.test")
        );
        assert!(
            !hello
                .windows(b"private-origin.test".len())
                .any(|bytes| bytes == b"private-origin.test")
        );
    }

    #[tokio::test]
    async fn race_candidates_starts_next_before_stagger_timer_fires() {
        let (fail_tx, fail_rx) = tokio::sync::oneshot::channel::<()>();
        let (second_started_tx, mut second_started_rx) = tokio::sync::oneshot::channel::<()>();
        let fail_rx = Arc::new(Mutex::new(Some(fail_rx)));
        let second_started_tx = Arc::new(Mutex::new(Some(second_started_tx)));
        // A stagger timer that is NEVER resolved proves the second attempt cannot have
        // waited on the stagger timer.
        let race = tokio::spawn(race_candidates_with_timer(
            [0usize, 1usize],
            "empty",
            move |idx| {
                let fail_rx = fail_rx.clone();
                let second_started_tx = second_started_tx.clone();
                async move {
                    if idx == 0 {
                        let rx = fail_rx.lock().unwrap().take().unwrap();
                        let _ = rx.await;
                        Err::<usize, BoxError>("refused".into())
                    } else {
                        let tx = second_started_tx.lock().unwrap().take().unwrap();
                        let _ = tx.send(());
                        Ok(1)
                    }
                }
            },
            || Box::pin(std::future::pending::<()>()),
        ));

        tokio::task::yield_now().await;
        assert!(
            second_started_rx.try_recv().is_err(),
            "second candidate must not start before first candidate fails"
        );

        fail_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), &mut second_started_rx)
            .await
            .expect("second candidate must start immediately without stagger timer firing")
            .unwrap();
        assert_eq!(race.await.unwrap().unwrap(), 1);
    }

    #[tokio::test]
    async fn race_candidates_staggers_when_first_candidate_is_silent() {
        let (stagger_tx, stagger_rx) = tokio::sync::oneshot::channel::<()>();
        let stagger_rx = Arc::new(Mutex::new(Some(stagger_rx)));
        let (second_started_tx, mut second_started_rx) = tokio::sync::oneshot::channel::<()>();
        let second_started_tx = Arc::new(Mutex::new(Some(second_started_tx)));

        let race = tokio::spawn(race_candidates_with_timer(
            [0usize, 1usize],
            "empty",
            move |idx| {
                let second_started_tx = second_started_tx.clone();
                async move {
                    if idx == 0 {
                        std::future::pending::<Result<usize, BoxError>>().await
                    } else {
                        let tx = second_started_tx.lock().unwrap().take().unwrap();
                        let _ = tx.send(());
                        Ok(1)
                    }
                }
            },
            move || {
                let rx = stagger_rx.lock().unwrap().take();
                Box::pin(async move {
                    if let Some(rx) = rx {
                        let _ = rx.await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                })
            },
        ));

        tokio::task::yield_now().await;
        assert!(
            second_started_rx.try_recv().is_err(),
            "second candidate must wait while first candidate is silent and stagger has not fired"
        );

        stagger_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), &mut second_started_rx)
            .await
            .expect("second candidate must start once stagger timer fires")
            .unwrap();
        assert_eq!(race.await.unwrap().unwrap(), 1);
    }

    fn make_test_quic_server(
        host: &str,
        refuse: bool,
    ) -> (
        SocketAddr,
        rustls::pki_types::CertificateDer<'static>,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let identity = rcgen::generate_simple_self_signed(vec![host.to_string()]).unwrap();
        let cert = identity.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::from(
            rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()),
        );
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ));
        let endpoint = quinn::Endpoint::server(quic, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_clone = hits.clone();
        let task = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                hits_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if refuse {
                    incoming.refuse();
                } else {
                    tokio::spawn(async move {
                        if let Ok(conn) = incoming.await {
                            let _ = conn.closed().await;
                        }
                    });
                }
            }
        });
        (addr, cert, hits, task)
    }

    fn make_test_connector(
        addrs: Vec<SocketAddr>,
        cert: rustls::pki_types::CertificateDer<'static>,
        stagger: Duration,
    ) -> H3Connector {
        struct StaticResolver(Vec<SocketAddr>);
        impl crate::dns::Resolve for StaticResolver {
            fn resolve(&self, _name: crate::dns::Name) -> crate::dns::Resolving {
                let addrs = self.0.clone();
                Box::pin(async move {
                    Ok(Box::new(addrs.into_iter()) as Box<dyn Iterator<Item = SocketAddr> + Send>)
                })
            }
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut connector = H3Connector::new(
            DynResolver::new(Arc::new(StaticResolver(addrs))),
            tls,
            None,
            TransportConfig::default(),
            H3ClientConfig {
                verifier: Some(verifier),
                ..Default::default()
            },
        )
        .unwrap();
        connector.happy_eyeballs_delay = stagger;
        connector
    }

    #[tokio::test]
    async fn direct_happy_eyeballs_fails_fast_before_long_stagger_timer() {
        let (bad_addr, _, bad_hits, bad_task) = make_test_quic_server("origin.test", true);
        let (good_addr, good_cert, good_hits, good_task) =
            make_test_quic_server("origin.test", false);
        // 30-second stagger ensures this test can ONLY pass via fail-fast on refusal.
        let mut connector = make_test_connector(
            vec![bad_addr, good_addr],
            good_cert,
            Duration::from_secs(30),
        );
        // Omit explicit port so StaticResolver's distinct candidate ports are preserved.
        let origin: Uri = "https://origin.test/".parse().unwrap();
        let route = super::super::Route {
            authority: origin.authority().unwrap().clone(),
            requires_ech: false,
        };
        let established = tokio::time::timeout(
            Duration::from_secs(2),
            connector.connect(origin, route, None, false, None),
        )
        .await
        .expect("direct connect must advance immediately after refusal, not wait 30s stagger")
        .expect("second candidate should connect");
        assert_eq!(
            established.connection.remote_address().port(),
            good_addr.port()
        );
        assert_eq!(
            bad_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "first candidate must have been attempted and refused"
        );
        assert_eq!(
            good_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "second candidate must have accepted the connection"
        );
        bad_task.abort();
        good_task.abort();
    }

    #[cfg(feature = "socks")]
    #[tokio::test]
    async fn socks_happy_eyeballs_fails_fast_before_long_stagger_timer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UdpSocket};

        let (bad_addr, _, bad_hits, bad_task) = make_test_quic_server("origin.test", true);
        let (good_addr, good_cert, good_hits, good_task) =
            make_test_quic_server("origin.test", false);

        // Minimal SOCKS5 UDP ASSOCIATE relay for the test.
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = tcp.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = tcp.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut greeting = [0u8; 2];
                    if stream.read_exact(&mut greeting).await.is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; greeting[1] as usize];
                    if stream.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    if stream.write_all(&[5, 0]).await.is_err() {
                        return;
                    }
                    let mut req = [0u8; 4];
                    if stream.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    match req[3] {
                        1 => {
                            let mut buf = [0u8; 6];
                            let _ = stream.read_exact(&mut buf).await;
                        }
                        4 => {
                            let mut buf = [0u8; 18];
                            let _ = stream.read_exact(&mut buf).await;
                        }
                        _ => return,
                    }
                    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let relay_addr = relay.local_addr().unwrap();
                    let IpAddr::V4(ip) = relay_addr.ip() else {
                        return;
                    };
                    let mut reply = vec![5, 0, 0, 1];
                    reply.extend_from_slice(&ip.octets());
                    reply.extend_from_slice(&relay_addr.port().to_be_bytes());
                    if stream.write_all(&reply).await.is_err() {
                        return;
                    }
                    let udp_task = tokio::spawn(async move {
                        let mut client_peer = None;
                        let mut buf = [0u8; 65535];
                        while let Ok((len, from)) = relay.recv_from(&mut buf).await {
                            if client_peer.is_none() || client_peer == Some(from) {
                                client_peer = Some(from);
                                if len < 10 || buf[3] != 1 {
                                    continue;
                                }
                                let dst = SocketAddr::from((
                                    [buf[4], buf[5], buf[6], buf[7]],
                                    u16::from_be_bytes([buf[8], buf[9]]),
                                ));
                                let _ = relay.send_to(&buf[10..len], dst).await;
                            } else if let Some(client) = client_peer
                                && let SocketAddr::V4(src) = from
                            {
                                let mut packet = Vec::with_capacity(10 + len);
                                packet.extend_from_slice(&[0, 0, 0, 1]);
                                packet.extend_from_slice(&src.ip().octets());
                                packet.extend_from_slice(&src.port().to_be_bytes());
                                packet.extend_from_slice(&buf[..len]);
                                let _ = relay.send_to(&packet, client).await;
                            }
                        }
                    });
                    let mut hold = [0u8; 1];
                    let _ = stream.read(&mut hold).await;
                    udp_task.abort();
                });
            }
        });

        // 30-second stagger ensures the SOCKS path can ONLY pass via fail-fast on refusal.
        let mut connector = make_test_connector(
            vec![bad_addr, good_addr],
            good_cert,
            Duration::from_secs(30),
        );
        // Omit explicit port so StaticResolver's distinct candidate ports are preserved.
        let origin: Uri = "https://origin.test/".parse().unwrap();
        let route = super::super::Route {
            authority: origin.authority().unwrap().clone(),
            requires_ech: false,
        };
        let proxy = crate::Proxy::all(format!("socks5://{proxy_addr}")).unwrap();
        let intercepted = proxy
            .into_matcher()
            .intercept(&origin)
            .expect("socks5 proxy intercepts");

        let established = tokio::time::timeout(
            Duration::from_secs(2),
            connector.connect(origin, route, Some(&intercepted), false, None),
        )
        .await
        .expect("SOCKS connect must advance immediately after refusal, not wait 30s stagger")
        .expect("second candidate should connect through SOCKS");
        assert_eq!(
            established.connection.remote_address().port(),
            good_addr.port()
        );
        assert_eq!(
            bad_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "first candidate must have been attempted and refused through SOCKS"
        );
        assert_eq!(
            good_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "second candidate must have accepted the connection through SOCKS"
        );
        proxy_task.abort();
        bad_task.abort();
        good_task.abort();
    }
}
