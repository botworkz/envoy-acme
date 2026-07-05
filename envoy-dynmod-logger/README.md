# envoy-dynmod-logger

Bridge [`tracing`](https://docs.rs/tracing) events into Envoy's logger for Rust dynamic modules.

Application code emits structured log events via `tracing::*!` macros. This crate provides
`EnvoyBridgeLayer`, a `tracing_subscriber::Layer` that forwards each event to Envoy's logger
through the dynamic-modules SDK `envoy_log_*!` macros. Envoy's runtime log-level gating is
preserved: events at levels Envoy has disabled skip formatting entirely.

## Example

```rust,no_run
use tracing_subscriber::{prelude::*, EnvFilter};
use envoy_dynmod_logger::EnvoyBridgeLayer;

fn program_init() -> bool {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(EnvoyBridgeLayer::new())
        .try_init();
    true
}
```

## Status

Currently used by [`envoy-acme`](../envoy-acme) via a workspace path dependency. The crate is
intended to be reusable across other Rust dynamic modules targeting the same
`envoy-proxy-dynamic-modules-rust-sdk` and is a candidate for a future upstream contribution to
`envoy-proxy-dynamic-modules-rust-sdk`. It is not currently published to crates.io.
