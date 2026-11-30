//! Structured logging and per-client logger injection.
//!
//! By default, `htrio` forwards its structured diagnostic events to the standard [`log`]
//! facade and stays silent at `INFO` and `WARN` during normal requests. Applications with
//! their own logging pipeline (such as Nowledge Mem) can inject a per-client [`Logger`] via
//! [`ClientBuilder::logger`](crate::ClientBuilder::logger),
//! [`ClientBuilder::log_fn`](crate::ClientBuilder::log_fn), or by adapting an existing
//! [`log::Log`] implementation with [`from_log`].
//!
//! Note on scope: a per-client [`Logger`] receives `htrio`'s structured transport and
//! HTTP/3 diagnostic events. Existing `log` calls elsewhere in the crate and opt-in
//! `http3-log` / `http3-tracing` diagnostics continue to emit through their respective
//! process-global `log` or `tracing` backends.
//!
//! Log records never include sensitive request headers (`Authorization`, `Cookie`,
//! `Proxy-Authorization`, API keys), URL query strings, proxy credentials, or arbitrary
//! formatted error strings; URLs are reduced to sanitized `scheme://host[:port]` origins
//! and failure causes are emitted as bounded static reason labels.

use std::fmt;
use std::sync::Arc;

/// Severity level for [`LogRecord`] events.
///
/// Ordered from highest severity (`Error`) to most verbose (`Trace`), matching
/// [`log::Level`] so `record.level() <= max_level` checks whether a record should be emitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogLevel {
    /// Unrecoverable or severe internal failure.
    Error,
    /// Degraded transport condition (broken route backoff, 421 eviction, early-data rejection,
    /// SOCKS5 association failure). Never emitted on healthy requests.
    Warn,
    /// High-level lifecycle event. Never emitted per request during normal traffic.
    Info,
    /// Diagnostic transport decisions (protocol selection, race winner, failover, probes,
    /// network changes).
    Debug,
    /// Verbose connection-pool and candidate-level trace events.
    Trace,
}

impl LogLevel {
    /// Return a lowercase static string label (`"error"`, `"warn"`, `"info"`, `"debug"`, `"trace"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<LogLevel> for log::Level {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Error => log::Level::Error,
            LogLevel::Warn => log::Level::Warn,
            LogLevel::Info => log::Level::Info,
            LogLevel::Debug => log::Level::Debug,
            LogLevel::Trace => log::Level::Trace,
        }
    }
}

/// A single structured log record emitted by `htrio`.
pub struct LogRecord<'a> {
    level: LogLevel,
    target: &'a str,
    event: &'a str,
    message: fmt::Arguments<'a>,
    fields: &'a [(&'a str, &'a str)],
}

impl<'a> LogRecord<'a> {
    /// Severity level of this record.
    pub const fn level(&self) -> LogLevel {
        self.level
    }

    /// Logical subsystem target (for example `"htrio::transport"` or `"htrio::h3::connect"`).
    pub const fn target(&self) -> &'a str {
        self.target
    }

    /// Stable machine-readable event identifier (for example `"h3_route_broken"`).
    pub const fn event(&self) -> &'a str {
        self.event
    }

    /// Human-readable message arguments.
    pub const fn message(&self) -> fmt::Arguments<'a> {
        self.message
    }

    /// Sanitized structured key-value metadata attached to this event.
    pub const fn fields(&self) -> &'a [(&'a str, &'a str)] {
        self.fields
    }
}

impl fmt::Display for LogRecord<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.event, self.message)?;
        for (key, value) in self.fields {
            write!(f, " {key}={value}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for LogRecord<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogRecord")
            .field("level", &self.level)
            .field("target", &self.target)
            .field("event", &self.event)
            .field("message", &self.message.to_string())
            .field("fields", &self.fields)
            .finish()
    }
}

/// Sink trait for injecting an application logger into a [`Client`](crate::Client).
///
/// Implementations must be thread-safe (`Send + Sync + 'static`) and should return promptly
/// without blocking async runtime worker threads.
pub trait Logger: Send + Sync + 'static {
    /// Fast pre-filter called before formatting record arguments or fields.
    ///
    /// Returning `false` skips all formatting work for that event.
    fn enabled(&self, level: LogLevel, target: &str) -> bool {
        let _ = (level, target);
        true
    }

    /// Handle a log record emitted by `htrio`.
    fn log(&self, record: &LogRecord<'_>);
}

struct FnLogger<F> {
    max_level: LogLevel,
    func: F,
}

impl<F> Logger for FnLogger<F>
where
    F: Fn(&LogRecord<'_>) + Send + Sync + 'static,
{
    fn enabled(&self, level: LogLevel, _target: &str) -> bool {
        level <= self.max_level
    }

    fn log(&self, record: &LogRecord<'_>) {
        if record.level() <= self.max_level {
            (self.func)(record);
        }
    }
}

/// Build an [`Arc<dyn Logger>`] from a closure and maximum verbosity level.
///
/// Records more verbose than `max_level` are filtered out before formatting.
pub fn fn_logger<F>(max_level: LogLevel, f: F) -> Arc<dyn Logger>
where
    F: Fn(&LogRecord<'_>) + Send + Sync + 'static,
{
    Arc::new(FnLogger { max_level, func: f })
}

struct LogCrateAdapter {
    logger: Arc<dyn log::Log>,
}

impl Logger for LogCrateAdapter {
    fn enabled(&self, level: LogLevel, target: &str) -> bool {
        let metadata = log::Metadata::builder()
            .level(level.into())
            .target(target)
            .build();
        self.logger.enabled(&metadata)
    }

    fn log(&self, record: &LogRecord<'_>) {
        let level: log::Level = record.level().into();
        let metadata = log::Metadata::builder()
            .level(level)
            .target(record.target())
            .build();
        if self.logger.enabled(&metadata) {
            self.logger.log(
                &log::Record::builder()
                    .metadata(metadata)
                    .args(format_args!("{record}"))
                    .build(),
            );
        }
    }
}

/// Adapt an existing [`log::Log`] implementation into a per-client [`Logger`].
///
/// Useful when an application already owns a [`log::Log`] backend and wants to route a
/// specific client's structured `htrio` events into it without installing a process-global
/// `log` logger.
pub fn from_log(logger: Arc<dyn log::Log>) -> Arc<dyn Logger> {
    Arc::new(LogCrateAdapter { logger })
}

#[derive(Clone, Default)]
pub(crate) struct ClientLogger {
    inner: Option<Arc<dyn Logger>>,
}

impl fmt::Debug for ClientLogger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientLogger")
            .field("custom", &self.inner.is_some())
            .finish()
    }
}

impl ClientLogger {
    pub(crate) fn new(inner: Option<Arc<dyn Logger>>) -> Self {
        Self { inner }
    }

    #[inline]
    #[cfg_attr(not(feature = "http3"), allow(dead_code))]
    pub(crate) fn is_enabled(&self, level: LogLevel, target: &str) -> bool {
        match &self.inner {
            Some(logger) => logger.enabled(level, target),
            None => log::log_enabled!(target: target, level.into()),
        }
    }

    #[cfg_attr(not(feature = "http3"), allow(dead_code))]
    pub(crate) fn emit(
        &self,
        level: LogLevel,
        target: &str,
        event: &str,
        fields: &[(&str, &str)],
        message: fmt::Arguments<'_>,
    ) {
        if !self.is_enabled(level, target) {
            return;
        }
        let record = LogRecord {
            level,
            target,
            event,
            message,
            fields,
        };
        match &self.inner {
            Some(logger) => logger.log(&record),
            None => log::log!(target: target, level.into(), "{record}"),
        }
    }
}

/// Format only `scheme://host[:port]` so paths, query parameters, and credentials are never logged.
#[cfg(feature = "http3")]
pub(crate) fn sanitize_origin(uri: &http::Uri) -> String {
    let scheme = uri.scheme_str().unwrap_or("https");
    let host = uri.host().unwrap_or("<unknown>");
    match uri.port_u16() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

/// Map an arbitrary error chain to a bounded, static reason label without formatting
/// untrusted error text (for example custom DNS resolver errors that may contain URLs,
/// query strings, or credentials).
#[cfg(feature = "http3")]
pub(crate) fn classify_error(error: &(dyn std::error::Error + 'static)) -> &'static str {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(err) = current {
        if err.is::<crate::error::TimedOut>() || err.is::<tokio::time::error::Elapsed>() {
            return "timeout";
        }
        if let Some(req_err) = err.downcast_ref::<crate::Error>() {
            if req_err.is_timeout() {
                return "timeout";
            }
        }
        if let Some(connect_err) = err.downcast_ref::<quinn::ConnectError>() {
            return match connect_err {
                quinn::ConnectError::InvalidServerName(_) => "invalid_server_name",
                quinn::ConnectError::EndpointStopping => "endpoint_stopping",
                quinn::ConnectError::CidsExhausted => "cids_exhausted",
                quinn::ConnectError::InvalidRemoteAddress(_) => "invalid_remote_address",
                quinn::ConnectError::NoDefaultClientConfig => "missing_client_config",
                quinn::ConnectError::UnsupportedVersion => "unsupported_version",
            };
        }
        if let Some(conn_err) = err.downcast_ref::<quinn::ConnectionError>() {
            return match conn_err {
                quinn::ConnectionError::TimedOut => "timeout",
                quinn::ConnectionError::VersionMismatch => "version_mismatch",
                quinn::ConnectionError::TransportError(_) => "quic_transport_error",
                quinn::ConnectionError::ConnectionClosed(_) => "connection_closed",
                quinn::ConnectionError::ApplicationClosed(_) => "application_closed",
                quinn::ConnectionError::Reset => "connection_reset",
                quinn::ConnectionError::LocallyClosed => "locally_closed",
                quinn::ConnectionError::CidsExhausted => "cids_exhausted",
            };
        }
        if err.is::<rustls::Error>() {
            return "tls_error";
        }
        if err.is::<h3::error::ConnectionError>() || err.is::<h3::error::StreamError>() {
            return "h3_error";
        }
        if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind;
            return match io_err.kind() {
                ErrorKind::TimedOut => "timeout",
                ErrorKind::ConnectionRefused => "connection_refused",
                ErrorKind::ConnectionReset => "connection_reset",
                ErrorKind::ConnectionAborted => "connection_aborted",
                ErrorKind::NotConnected => "not_connected",
                ErrorKind::AddrInUse => "addr_in_use",
                ErrorKind::AddrNotAvailable => "addr_not_available",
                ErrorKind::BrokenPipe => "broken_pipe",
                ErrorKind::PermissionDenied => "permission_denied",
                ErrorKind::UnexpectedEof => "unexpected_eof",
                _ => "io_error",
            };
        }
        current = err.source();
    }
    "other"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    #[test]
    fn fn_logger_filters_by_level_before_invoking_callback() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let logger = ClientLogger::new(Some(fn_logger(LogLevel::Warn, move |rec| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            assert!(rec.level() <= LogLevel::Warn);
        })));

        assert!(!logger.is_enabled(LogLevel::Info, "htrio::transport"));
        assert!(!logger.is_enabled(LogLevel::Debug, "htrio::transport"));
        assert!(!logger.is_enabled(LogLevel::Trace, "htrio::transport"));
        assert!(logger.is_enabled(LogLevel::Warn, "htrio::transport"));
        assert!(logger.is_enabled(LogLevel::Error, "htrio::transport"));

        logger.emit(
            LogLevel::Info,
            "htrio::transport",
            "ignored",
            &[],
            format_args!("info should be filtered"),
        );
        logger.emit(
            LogLevel::Debug,
            "htrio::transport",
            "ignored",
            &[],
            format_args!("debug should be filtered"),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        logger.emit(
            LogLevel::Warn,
            "htrio::transport",
            "degraded",
            &[("origin", "https://example.com")],
            format_args!("fallback triggered"),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn from_log_forwards_structured_records_to_log_impl() {
        struct MockLog {
            max_level: log::Level,
            records: Mutex<Vec<(log::Level, String, String)>>,
        }

        impl log::Log for MockLog {
            fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
                metadata.level() <= self.max_level
            }

            fn log(&self, record: &log::Record<'_>) {
                if self.enabled(record.metadata()) {
                    self.records.lock().unwrap().push((
                        record.level(),
                        record.target().to_owned(),
                        record.args().to_string(),
                    ));
                }
            }

            fn flush(&self) {}
        }

        let mock = Arc::new(MockLog {
            max_level: log::Level::Warn,
            records: Mutex::new(Vec::new()),
        });
        let logger = ClientLogger::new(Some(from_log(mock.clone())));

        assert!(!logger.is_enabled(LogLevel::Info, "htrio::transport"));
        assert!(logger.is_enabled(LogLevel::Warn, "htrio::transport"));

        logger.emit(
            LogLevel::Debug,
            "htrio::transport",
            "ignored",
            &[],
            format_args!("filtered"),
        );
        logger.emit(
            LogLevel::Warn,
            "htrio::transport",
            "h3_route_broken",
            &[("origin", "https://example.com")],
            format_args!("route broken"),
        );

        let captured = mock.records.lock().unwrap().clone();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].0, log::Level::Warn);
        assert_eq!(captured[0].1, "htrio::transport");
        assert!(captured[0].2.contains("[h3_route_broken]"));
        assert!(captured[0].2.contains("origin=https://example.com"));
    }

    #[cfg(feature = "http3")]
    #[test]
    fn sanitize_origin_strips_userinfo_path_and_query() {
        let uri: http::Uri = "https://user:secret@example.com:8443/private?token=abc"
            .parse()
            .unwrap();
        assert_eq!(sanitize_origin(&uri), "https://example.com:8443");
    }

    #[cfg(feature = "http3")]
    #[test]
    fn classify_error_returns_bounded_labels_without_leaking_text() {
        let secret_io = std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "https://alice:secret@internal/?token=do-not-log",
        );
        assert_eq!(classify_error(&secret_io), "connection_refused");

        let custom: crate::error::BoxError =
            "https://alice:secret@internal/?token=do-not-log".into();
        assert_eq!(classify_error(custom.as_ref()), "other");

        let timeout = crate::error::request(crate::error::TimedOut);
        assert_eq!(classify_error(&timeout), "timeout");
    }
}
