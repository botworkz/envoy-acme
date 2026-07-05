# envoy-dynamic-modules-test-stubs

No-op stubs for `envoy-proxy-dynamic-modules-rust-sdk` callback symbols, for
downstream test and coverage builds.

## Why this exists

Rust dynamic modules that link `envoy-proxy-dynamic-modules-rust-sdk` and want
to run `cargo tarpaulin` (or any tool that forces full-linking of dependency
archives) hit undefined-symbol errors from the SDK's `Drop` impls on types the
module never constructs. In production Envoy provides real implementations at
`dlopen` time. In tests they need to resolve to something, even if that
something is a no-op — and the SDK does not currently provide them.

This crate provides `#[no_mangle] extern "C"` no-op implementations of every
`envoy_dynamic_module_callback_*` symbol declared by the SDK. Depend on it as
a `dev-dependency` and pull it in with `extern crate ... as _;` under
`#[cfg(test)]`.

## Consumption

```toml
[dev-dependencies]
envoy-dynamic-modules-test-stubs = { path = "../envoy-dynamic-modules-test-stubs" }
```

```rust
#[cfg(test)]
extern crate envoy_dynamic_modules_test_stubs as _;
```

## Status

Used by [`envoy-acme`](../envoy-acme). Not published to crates.io.
Candidate for eventual upstream contribution to the SDK as a `test-support`
feature.
