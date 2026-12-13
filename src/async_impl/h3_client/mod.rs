#![cfg(feature = "http3")]
//! HTTP/3 connection preparation and pooled request streams.
//!
//! The connector chooses direct UDP or SOCKS5 UDP without changing the
//! origin used for TLS and HTTP authority. Pools distinguish origins, network
//! destinations, and proxy credentials. Drivers retain their Quinn endpoints
//! and proxy tunnels for the lifetime of the connection.

pub(crate) mod connect;
pub(crate) mod dns;
mod pool;
pub(crate) mod session;
#[cfg(feature = "socks")]
mod socks;

use crate::error::BoxError;
use connect::H3Connector;
use http::Uri;
use http::uri::Authority;
use log::trace;
use pool::Pool;
use std::time::Duration;

pub(crate) use pool::{PoolClient, can_send_early};

/// Returned when a caller-supplied route snapshot or in-flight attempt is invalidated by a
/// network change and the selection/race owner must discard or recompute candidates.
#[derive(Debug)]
pub(crate) struct RouteInvalidated;

impl std::fmt::Display for RouteInvalidated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HTTP/3 route invalidated by network change")
    }
}

impl std::error::Error for RouteInvalidated {}

/// Destination and handshake policy retained for one request hop and its retries.
#[derive(Clone)]
pub(crate) struct Route {
    pub(crate) authority: Authority,
    pub(crate) requires_ech: bool,
}
impl From<&crate::alt_svc::Alternative> for Route {
    fn from(alternative: &crate::alt_svc::Alternative) -> Self {
        Self {
            authority: alternative.authority.clone(),
            requires_ech: alternative.requires_ech,
        }
    }
}

#[derive(Clone)]
pub(crate) struct H3Client {
    pool: Pool,
    connector: H3Connector,
    health: std::sync::Arc<std::sync::Mutex<RouteHealth>>,
}

#[derive(Default)]
struct RouteHealth {
    generation: u64,
    coalescing_rejected: std::collections::HashSet<pool::Key>,
    probes: std::collections::HashSet<pool::Key>,
    failed: std::collections::HashMap<pool::Key, (u32, std::time::Instant)>,
}

pub(crate) struct RouteProbe {
    health: std::sync::Arc<std::sync::Mutex<RouteHealth>>,
    key: pool::Key,
    generation: u64,
}
impl Drop for RouteProbe {
    fn drop(&mut self) {
        let mut health = self.health.lock().unwrap_or_else(|e| e.into_inner());
        if health.generation == self.generation {
            health.probes.remove(&self.key);
        }
    }
}

impl H3Client {
    pub fn new(connector: H3Connector, pool_timeout: Option<Duration>) -> Self {
        Self {
            pool: Pool::new(pool_timeout),
            connector,
            health: Default::default(),
        }
    }

    // Establishing a connection cannot consume the request body. The transport
    // may fall back to TCP after this step fails, including for streaming POSTs.
    pub(crate) async fn prepare(
        &mut self,
        origin: &Uri,
        alternative: Option<Route>,
        proxy: Option<&crate::proxy::Intercepted>,
        allow_early: bool,
        deadline: Option<tokio::time::Instant>,
        expected_generation: Option<u64>,
    ) -> Result<PoolClient, BoxError> {
        let caller_alternative = alternative;
        let mut retried_after_invalidation = false;
        loop {
            let current_generation = self
                .health
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .generation;
            let generation = match expected_generation {
                Some(expected) if current_generation != expected => {
                    return Err(Box::new(RouteInvalidated));
                }
                Some(expected) => expected,
                None => current_generation,
            };
            let resolved_alternative = if caller_alternative.is_none() {
                self.discover(origin, proxy)
                    .await
                    .into_iter()
                    .next()
                    .as_ref()
                    .map(Route::from)
            } else {
                caller_alternative.clone()
            };
            let requires_ech = resolved_alternative
                .as_ref()
                .is_some_and(|alternative| alternative.requires_ech);
            let mut key = pool::extract_domain(origin)?;
            if let Some(alternative) = resolved_alternative {
                key.2 = alternative.authority;
            }
            key.3 = proxy.map(pool::ProxyKey::new);

            let mut retried_after_cancel = false;
            let invalidated = loop {
                if self
                    .health
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .generation
                    != generation
                {
                    break true;
                }
                if let Some(mut client) = self.pool.try_pool(&key) {
                    if (!requires_ech || client.info.uses_ech())
                        && (allow_early || client.info.early.accepted().await)
                    {
                        if self
                            .health
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .generation
                            != generation
                        {
                            break true;
                        }
                        let logger = self.connector.logger();
                        if logger.is_enabled(crate::logging::LogLevel::Trace, "htrio::h3::pool") {
                            let origin_str = crate::logging::sanitize_origin(origin);
                            let alt_str = key.2.as_str();
                            logger.emit(
                                crate::logging::LogLevel::Trace,
                                "htrio::h3::pool",
                                "h3_pool_hit",
                                &[("origin", origin_str.as_str()), ("alternative", alt_str)],
                                format_args!("reusing pooled HTTP/3 connection"),
                            );
                        }
                        trace!("getting HTTP/3 client from pool with key {key:?}");
                        return Ok(client);
                    }
                    self.pool.remove(&key);
                }
                if let Some(client) = self.try_coalesce(origin, &key, requires_ech) {
                    if self
                        .health
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .generation
                        != generation
                    {
                        break true;
                    }
                    return Ok(client);
                }
                match self.pool.connecting(&key) {
                    pool::Connecting::InProgress(waiter) => {
                        let logger = self.connector.logger();
                        if logger.is_enabled(crate::logging::LogLevel::Trace, "htrio::h3::pool") {
                            let origin_str = crate::logging::sanitize_origin(origin);
                            let alt_str = key.2.as_str();
                            let gen_str = generation.to_string();
                            logger.emit(
                                crate::logging::LogLevel::Trace,
                                "htrio::h3::pool",
                                "h3_connecting_wait",
                                &[
                                    ("origin", origin_str.as_str()),
                                    ("alternative", alt_str),
                                    ("generation", gen_str.as_str()),
                                ],
                                format_args!("waiting on in-progress HTTP/3 connection attempt"),
                            );
                        }
                        match waiter.receive().await {
                            pool::ConnectingWaitResult::Connected(client) => {
                                if self
                                    .health
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .generation
                                    != generation
                                {
                                    break true;
                                }
                                if requires_ech && !client.info.uses_ech() {
                                    return Err(
                                        "selected ECH route requires a new encrypted handshake"
                                            .into(),
                                    );
                                }
                                return Ok(client);
                            }
                            pool::ConnectingWaitResult::Failed => {
                                if self
                                    .health
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .generation
                                    != generation
                                {
                                    break true;
                                }
                                return Err("failed to establish HTTP/3 connection".into());
                            }
                            pool::ConnectingWaitResult::Invalidated => {
                                break true;
                            }
                            pool::ConnectingWaitResult::Cancelled => {
                                if self
                                    .health
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .generation
                                    != generation
                                {
                                    break true;
                                }
                                if !retried_after_cancel {
                                    retried_after_cancel = true;
                                    continue;
                                }
                                return Err("failed to establish HTTP/3 connection".into());
                            }
                        }
                    }
                    pool::Connecting::Acquired(lock) => {
                        if self
                            .health
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .generation
                            != generation
                        {
                            drop(lock);
                            break true;
                        }
                        return self
                            .finish_connect(
                                lock,
                                key,
                                requires_ech,
                                generation,
                                expected_generation,
                                proxy,
                                allow_early,
                                deadline,
                            )
                            .await;
                    }
                }
            };

            if invalidated {
                // If the caller bound this attempt to a generation or supplied a route selected on
                // the previous network (for example, a non-persistent Alt-Svc alternative), report
                // invalidation so the caller discards/recomputes its entire candidate snapshot.
                if expected_generation.is_some()
                    || caller_alternative.is_some()
                    || retried_after_invalidation
                {
                    return Err(Box::new(RouteInvalidated));
                }
                // For explicit HTTP/3 where discovery belongs to `prepare`, re-consult
                // discovery against the new network (including any updated ECH requirement).
                retried_after_invalidation = true;
                continue;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_connect(
        &mut self,
        lock: pool::ConnectingLock,
        key: pool::Key,
        requires_ech: bool,
        generation: u64,
        expected_generation: Option<u64>,
        proxy: Option<&crate::proxy::Intercepted>,
        allow_early: bool,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<PoolClient, BoxError> {
        let started = std::time::Instant::now();
        let direct = proxy.is_none();
        let destination = pool::domain_as_uri(key.clone());
        let established = match self
            .connector
            .connect(
                destination,
                Route {
                    authority: key.2.clone(),
                    requires_ech,
                },
                proxy,
                allow_early,
                deadline,
            )
            .await
        {
            Ok(established) => established,
            Err(error) => {
                lock.fail();
                if expected_generation.is_some()
                    && self
                        .health
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .generation
                        != generation
                {
                    return Err(Box::new(RouteInvalidated));
                }
                return Err(error);
            }
        };
        let current_generation = {
            let mut health = self.health.lock().unwrap_or_else(|e| e.into_inner());
            if health.generation == generation {
                health.failed.remove(&key);
            }
            health.generation
        };
        if expected_generation.is_some() && current_generation != generation {
            drop(lock);
            drop(established);
            return Err(Box::new(RouteInvalidated));
        }
        Ok(self.pool.new_connection(
            lock,
            established,
            direct,
            started.elapsed(),
            self.connector.tls_info(),
        ))
    }

    fn try_coalesce(
        &self,
        origin: &Uri,
        key: &pool::Key,
        requires_ech: bool,
    ) -> Option<PoolClient> {
        if requires_ech || !self.connector.coalescing_enabled() {
            return None;
        }
        let may_coalesce = {
            let health = self.health.lock().unwrap_or_else(|e| e.into_inner());
            health.coalescing_rejected.len() < 256 && !health.coalescing_rejected.contains(key)
        };
        if may_coalesce {
            for (previous, client) in self.pool.coalescing_candidates(key) {
                if self.connector.can_coalesce(origin, &key.2, &client.info)
                    && let Some(client) = self.pool.alias(key.clone(), &previous)
                {
                    return Some(client);
                }
            }
        }
        None
    }

    pub(crate) async fn discover(
        &self,
        origin: &Uri,
        proxy: Option<&crate::proxy::Intercepted>,
    ) -> Vec<crate::alt_svc::Alternative> {
        if proxy.is_some_and(|proxy| proxy.uri().scheme_str() == Some("socks5h")) {
            return Vec::new();
        }
        let Ok(Ok(cached)) =
            tokio::time::timeout(Duration::from_millis(200), self.connector.discover(origin)).await
        else {
            return Vec::new();
        };
        cached
            .iter()
            .map(|entry| {
                crate::alt_svc::Alternative::service(
                    entry.authority.clone(),
                    entry.ttl,
                    entry.requires_ech,
                )
            })
            .collect()
    }

    pub(crate) fn network_generation(&mut self, generation: u64) -> bool {
        let is_newer = |current: u64| {
            let distance = generation.wrapping_sub(current);
            distance != 0 && distance < (1_u64 << 63)
        };
        if !is_newer(
            self.health
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .generation,
        ) {
            return false;
        }
        // Resolver hooks are application code and may inspect client statistics.
        // Never invoke them while holding a pool or route-health lock.
        self.connector.clear_dns_cache();
        let mut health = self.health.lock().unwrap_or_else(|e| e.into_inner());
        // A concurrent notification may have already installed a newer network.
        if is_newer(health.generation) {
            health.generation = generation;
            health.failed.clear();
            health.coalescing_rejected.clear();
            health.probes.clear();
            self.pool.clear();
            self.connector.network_changed();
            return true;
        }
        false
    }

    pub(crate) fn is_broken(
        &self,
        origin: &Uri,
        alternative: &Authority,
        proxy: Option<&crate::proxy::Intercepted>,
    ) -> bool {
        let Ok(mut key) = pool::extract_domain(origin) else {
            return false;
        };
        key.2 = alternative.clone();
        key.3 = proxy.map(pool::ProxyKey::new);
        self.health
            .lock()
            .unwrap()
            .failed
            .get(&key)
            .is_some_and(|(_, until)| *until > std::time::Instant::now())
    }

    // Call only after the same origin is reachable through the selected TCP
    // route. An offline network must not poison otherwise healthy QUIC routes.
    pub(crate) fn confirm_broken(
        &self,
        origin: &Uri,
        alternative: Authority,
        proxy: Option<&crate::proxy::Intercepted>,
    ) {
        let Ok(mut key) = pool::extract_domain(origin) else {
            return;
        };
        key.2 = alternative;
        key.3 = proxy.map(pool::ProxyKey::new);
        let mut health = self.health.lock().unwrap_or_else(|e| e.into_inner());
        if health.failed.len() >= 256 {
            health
                .failed
                .retain(|_, (_, until)| *until > std::time::Instant::now());
        }
        if health.failed.len() >= 256 {
            return;
        }
        let failures = health
            .failed
            .get(&key)
            .map_or(1, |(count, _)| count.saturating_add(1));
        let delay = Duration::from_secs((30_u64 << failures.min(7)).min(3600));
        health
            .failed
            .insert(key, (failures, std::time::Instant::now() + delay));
    }

    pub(crate) fn pool_stats(&self) -> crate::http3::PoolStats {
        let mut stats = self.pool.stats();
        let health = self.health.lock().unwrap_or_else(|e| e.into_inner());
        stats.probing = health.probes.len();
        stats.broken_routes = health
            .failed
            .values()
            .filter(|(_, until)| *until > std::time::Instant::now())
            .count();
        stats
    }

    pub(crate) fn rebind(&self, socket: std::net::UdpSocket) -> Result<(), BoxError> {
        self.connector.rebind(socket)
    }

    pub(crate) fn probe(
        &self,
        origin: &Uri,
        alternative: Authority,
        proxy: Option<&crate::proxy::Intercepted>,
        generation: u64,
    ) -> Option<RouteProbe> {
        let mut key = pool::extract_domain(origin).ok()?;
        key.2 = alternative;
        key.3 = proxy.map(pool::ProxyKey::new);
        let mut health = self.health.lock().unwrap_or_else(|e| e.into_inner());
        if health.generation != generation
            || health.probes.len() >= 64
            || !health.probes.insert(key.clone())
        {
            return None;
        }
        Some(RouteProbe {
            health: self.health.clone(),
            key,
            generation,
        })
    }

    pub(crate) fn retire_connection(&self, connection: &PoolClient) {
        self.pool.remove(&connection.key);
    }

    pub(crate) fn reject_connection(&self, connection: &PoolClient) {
        let mut health = self.health.lock().unwrap_or_else(|e| e.into_inner());
        if health.coalescing_rejected.len() < 256 {
            health.coalescing_rejected.insert(connection.key.clone());
        }
        self.pool.remove(&connection.key);
    }

    pub(crate) fn reject(
        &self,
        origin: &Uri,
        alternative: Authority,
        proxy: Option<&crate::proxy::Intercepted>,
    ) {
        if let Ok(mut key) = pool::extract_domain(origin) {
            key.2 = alternative.clone();
            key.3 = proxy.map(pool::ProxyKey::new);
            let mut health = self.health.lock().unwrap_or_else(|e| e.into_inner());
            if health.coalescing_rejected.len() < 256 {
                health.coalescing_rejected.insert(key);
            }
        }
        self.remove(origin, alternative, proxy);
    }

    pub(crate) fn remove(
        &self,
        origin: &Uri,
        alternative: Authority,
        proxy: Option<&crate::proxy::Intercepted>,
    ) {
        if let Ok(mut key) = pool::extract_domain(origin) {
            key.2 = alternative;
            key.3 = proxy.map(pool::ProxyKey::new);
            self.pool.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn stale_network_notifications_cannot_restore_an_old_generation() {
        struct Resolver(Arc<AtomicUsize>);
        impl crate::dns::Resolve for Resolver {
            fn resolve(&self, _: crate::dns::Name) -> crate::dns::Resolving {
                unreachable!("network invalidation does not resolve addresses")
            }
            fn clear_cache(&self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let connector = H3Connector::new(
            crate::dns::DynResolver::new(Arc::new(Resolver(calls.clone()))),
            tls,
            None,
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let mut client = H3Client::new(connector, None);
        assert!(client.network_generation(2));
        assert!(!client.network_generation(1));
        assert!(!client.network_generation(2));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        client.health.lock().unwrap().generation = u64::MAX;
        assert!(client.network_generation(0));
        assert!(!client.network_generation(u64::MAX));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
