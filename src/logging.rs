//! Structured logging and per-client logger injection.
//!
//! By default, `htrio` forwards diagnostic events to the standard [`log`] facade and stays
//! silent at `INFO` and `WARN` during normal requests. Applications with their own logging
//! pipeline (such as Nowledge Mem) can inject a per-client [`Logger`] via
//! [`ClientBuilder::logger`](crate::ClientBuilder::logger) or
//! [`ClientBuilder::log_fn`](crate::ClientBuilder::log_fn).
//!
//! Log records never include sensitive request headers (`Authorization`, `Cookie`,
//! `Proxy-Authorization`, API keys), URL query strings, or proxy credentials; URLs are
//! reduced to sanitized `scheme://host[:port]` origins.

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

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

    #[cfg(feature = "http3")]
    #[test]
    fn sanitize_origin_strips_userinfo_path_and_query() {
        let uri: http::Uri = "https://user:secret@example.com:8443/private?token=abc"
            .parse()
            .unwrap();
        assert_eq!(sanitize_origin(&uri), "https://example.com:8443");
    }
}
