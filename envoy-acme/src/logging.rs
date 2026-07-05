//! Tracing-to-Envoy logging bridge.
//!
//! Application code logs via `tracing` macros. This layer forwards all events
//! to Envoy's logger, preserving Envoy's runtime log-level gating.

use std::fmt;
use std::sync::Arc;

use envoy_proxy_dynamic_modules_rust_sdk::abi;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::registry::{LookupSpan, SpanRef};

type EnvoyLogLevel = abi::envoy_dynamic_module_type_log_level;

trait EnvoySink: Send + Sync + 'static {
    fn log(&self, level: EnvoyLogLevel, msg: &str);
    fn enabled(&self, level: EnvoyLogLevel) -> bool;
}

#[derive(Default)]
#[cfg(not(test))]
struct SdkEnvoySink;

#[cfg(not(test))]
impl EnvoySink for SdkEnvoySink {
    fn log(&self, level: EnvoyLogLevel, msg: &str) {
        match level {
            EnvoyLogLevel::Trace => {
                envoy_proxy_dynamic_modules_rust_sdk::envoy_log_trace!("{}", msg)
            }
            EnvoyLogLevel::Debug => {
                envoy_proxy_dynamic_modules_rust_sdk::envoy_log_debug!("{}", msg)
            }
            EnvoyLogLevel::Info => envoy_proxy_dynamic_modules_rust_sdk::envoy_log_info!("{}", msg),
            EnvoyLogLevel::Warn => envoy_proxy_dynamic_modules_rust_sdk::envoy_log_warn!("{}", msg),
            EnvoyLogLevel::Error => {
                envoy_proxy_dynamic_modules_rust_sdk::envoy_log_error!("{}", msg)
            }
            EnvoyLogLevel::Critical => {
                envoy_proxy_dynamic_modules_rust_sdk::envoy_log_critical!("{}", msg)
            }
            EnvoyLogLevel::Off => {}
        }
    }

    fn enabled(&self, level: EnvoyLogLevel) -> bool {
        envoy_log_enabled(level)
    }
}

#[allow(unsafe_code)]
#[cfg(not(test))]
fn envoy_log_enabled(level: EnvoyLogLevel) -> bool {
    // SAFETY: `envoy_dynamic_module_callback_log_enabled` is an Envoy-provided
    // host callback in production. Unit tests compile out the SDK-backed sink
    // and exercise the bridge via `new_with_sink`.
    unsafe { abi::envoy_dynamic_module_callback_log_enabled(level) }
}

fn map_level(level: &Level) -> EnvoyLogLevel {
    match *level {
        Level::TRACE => EnvoyLogLevel::Trace,
        Level::DEBUG => EnvoyLogLevel::Debug,
        Level::INFO => EnvoyLogLevel::Info,
        Level::WARN => EnvoyLogLevel::Warn,
        Level::ERROR => EnvoyLogLevel::Error,
    }
}

#[derive(Clone, Default)]
struct FieldStorage {
    fields: Vec<(String, String)>,
}

#[derive(Default)]
struct FieldCollector {
    message: Option<String>,
    fields: Vec<(String, String)>,
}

impl FieldCollector {
    fn record_rendered(&mut self, field: &Field, rendered: String) {
        if field.name() == "message" {
            self.message = Some(rendered);
        } else {
            self.fields.push((field.name().to_string(), rendered));
        }
    }
}

impl Visit for FieldCollector {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_rendered(field, value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record_rendered(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record_rendered(field, value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record_rendered(field, value.to_string());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.record_rendered(field, value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.record_rendered(field, format!("{value:?}"));
    }
}

fn append_fields(msg: &mut String, fields: &[(String, String)]) {
    for (key, value) in fields {
        msg.push(' ');
        msg.push_str(key);
        msg.push('=');
        msg.push_str(value);
    }
}

/// A `tracing_subscriber::Layer` that forwards tracing events to Envoy's logger.
#[derive(Clone)]
pub(crate) struct EnvoyBridgeLayer {
    sink: Arc<dyn EnvoySink>,
}

impl EnvoyBridgeLayer {
    /// Creates a new bridge using Envoy SDK logging callbacks as the sink.
    #[cfg(not(test))]
    pub(crate) fn new() -> Self {
        Self {
            sink: Arc::new(SdkEnvoySink),
        }
    }

    #[cfg(test)]
    fn new_with_sink<S>(sink: S) -> Self
    where
        S: EnvoySink,
    {
        Self {
            sink: Arc::new(sink),
        }
    }
}

impl<S> Layer<S> for EnvoyBridgeLayer
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    fn enabled(&self, metadata: &tracing::Metadata<'_>, _ctx: Context<'_, S>) -> bool {
        self.sink.enabled(map_level(metadata.level()))
    }

    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: Context<'_, S>,
    ) {
        if let Some(span) = ctx.span(id) {
            let mut collector = FieldCollector::default();
            attrs.record(&mut collector);
            let mut extensions = span.extensions_mut();
            extensions.insert(FieldStorage {
                fields: collector.fields,
            });
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let mut collector = FieldCollector::default();
        event.record(&mut collector);

        let mut msg = collector.message.unwrap_or_default();
        if let Some(scope) = ctx.event_scope(event) {
            for span in scope.from_root() {
                append_span_fields(&mut msg, span);
            }
        }
        append_fields(&mut msg, &collector.fields);

        self.sink.log(map_level(event.metadata().level()), &msg);
    }
}

fn append_span_fields<S>(msg: &mut String, span: SpanRef<'_, S>)
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    if let Some(storage) = span.extensions().get::<FieldStorage>() {
        append_fields(msg, &storage.fields);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::HashSet;
    use std::fmt::{Debug, Display, Formatter};
    use std::sync::Arc;

    use parking_lot::Mutex;
    use tracing_subscriber::prelude::*;
    use tracing_subscriber::Registry;

    use super::*;

    #[derive(Clone)]
    struct TestSink {
        logs: Arc<Mutex<Vec<(EnvoyLogLevel, String)>>>,
        enabled_levels: HashSet<EnvoyLogLevel>,
    }

    impl TestSink {
        fn with_enabled(enabled: &[EnvoyLogLevel]) -> Self {
            Self {
                logs: Arc::new(Mutex::new(Vec::new())),
                enabled_levels: enabled.iter().copied().collect(),
            }
        }
    }

    impl EnvoySink for TestSink {
        fn log(&self, level: EnvoyLogLevel, msg: &str) {
            self.logs.lock().push((level, msg.to_string()));
        }

        fn enabled(&self, level: EnvoyLogLevel) -> bool {
            self.enabled_levels.contains(&level)
        }
    }

    fn with_test_subscriber<F>(sink: TestSink, f: F)
    where
        F: FnOnce(),
    {
        let subscriber = Registry::default().with(EnvoyBridgeLayer::new_with_sink(sink));
        tracing::subscriber::with_default(subscriber, f);
    }

    #[test]
    fn maps_all_tracing_levels_to_envoy_levels() {
        let sink = TestSink::with_enabled(&[
            EnvoyLogLevel::Trace,
            EnvoyLogLevel::Debug,
            EnvoyLogLevel::Info,
            EnvoyLogLevel::Warn,
            EnvoyLogLevel::Error,
        ]);
        let logs = sink.logs.clone();
        with_test_subscriber(sink, || {
            tracing::trace!("trace event");
            tracing::debug!("debug event");
            tracing::info!("info event");
            tracing::warn!("warn event");
            tracing::error!("error event");
        });

        let levels: Vec<EnvoyLogLevel> = logs.lock().iter().map(|(level, _)| *level).collect();
        assert_eq!(
            levels,
            vec![
                EnvoyLogLevel::Trace,
                EnvoyLogLevel::Debug,
                EnvoyLogLevel::Info,
                EnvoyLogLevel::Warn,
                EnvoyLogLevel::Error
            ]
        );
    }

    #[test]
    fn flattens_fields_in_declaration_order() {
        let sink = TestSink::with_enabled(&[EnvoyLogLevel::Info]);
        let logs = sink.logs.clone();
        with_test_subscriber(sink, || {
            tracing::info!(
                domain = %"example.com",
                not_after_unix = 1_735_689_600u64,
                "field-check"
            );
        });

        let message = logs.lock()[0].1.clone();
        assert!(message.ends_with(" domain=example.com not_after_unix=1735689600"));
    }

    #[test]
    fn propagates_span_fields_into_child_events() {
        let sink = TestSink::with_enabled(&[EnvoyLogLevel::Info]);
        let logs = sink.logs.clone();

        #[tracing::instrument(fields(domain = "example.com"))]
        fn emit() {
            tracing::info!(state = "cached-cert", "test");
        }

        with_test_subscriber(sink, emit);

        let message = logs.lock()[0].1.clone();
        assert!(message.contains(" domain=example.com"));
        assert!(message.contains(" state=cached-cert"));
    }

    struct ExpensiveDisplay<'a>(&'a Cell<bool>);

    impl Display for ExpensiveDisplay<'_> {
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            self.0.set(true);
            write!(f, "expensive")
        }
    }

    #[test]
    fn enabled_gate_skips_formatting_for_disabled_levels() {
        let sink = TestSink::with_enabled(&[]);
        let logs = sink.logs.clone();
        let formatted = Cell::new(false);

        with_test_subscriber(sink, || {
            tracing::info!(reason = %ExpensiveDisplay(&formatted), "disabled");
        });

        assert!(!formatted.get(), "field formatting should not run");
        assert!(logs.lock().is_empty(), "no log should be emitted");
    }

    #[derive(Debug)]
    struct DebugOnly {
        value: &'static str,
    }

    impl Display for DebugOnly {
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            write!(f, "display-{}", self.value)
        }
    }

    #[test]
    fn supports_display_and_debug_field_formatting() {
        let sink = TestSink::with_enabled(&[EnvoyLogLevel::Info]);
        let logs = sink.logs.clone();
        with_test_subscriber(sink, || {
            let err = std::io::Error::other("boom");
            let dbg = DebugOnly { value: "value" };
            tracing::info!(error = %err, reason = ?dbg, "msg");
        });

        let message = logs.lock()[0].1.clone();
        assert!(message.contains(" error=boom"));
        assert!(message.contains(" reason=DebugOnly { value: \"value\" }"));
    }
}
