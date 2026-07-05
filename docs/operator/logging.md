# Logging

`envoy-acme` uses `tracing` macros in Rust code and forwards all emitted events to Envoy's logger.

## Where logs go

- Rust code logs through `tracing::trace!`, `debug!`, `info!`, `warn!`, `error!`.
- The module installs an Envoy bridge layer at startup.
- The bridge sends events to Envoy's logger (`envoy_log_*`), so logs appear in the same output stream as Envoy.
- Rust code does not install `tracing_subscriber::fmt()` and does not write logs to stdout/stderr.

## Controlling verbosity

- Primary control: Envoy log level (`--log-level` or `--component-log-level dynamic_modules:debug`).
- Secondary control: `RUST_LOG` via `tracing_subscriber::EnvFilter` (default `info`), for targeted module-level filtering such as:
  - `RUST_LOG=envoy_acme::acme::order=trace`

Both gates apply: the event must pass `RUST_LOG` filter and Envoy level enablement.

## Log levels

| Level | Meaning |
|---|---|
| `trace` | Per-request / per-operation details |
| `debug` | State transitions and detailed control flow |
| `info` | Lifecycle and expected operational events |
| `warn` | Degraded behavior; process continues |
| `error` | Failed operation requiring investigation |

## Structured field vocabulary

Use these field names at call sites:

| Field | Meaning |
|---|---|
| `domain` | ACME domain (never `dom`, `host`, `d`) |
| `error` | Error value, recorded with `%e` |
| `state` | Named state string (e.g. `"cached-cert"`) |
| `reason` | Free-text reason string, recorded with `%` |
| `event` | Named lifecycle event (e.g. `"cert-issued"`) |
| `not_after_unix` | Unix timestamp of cert expiry |
| `days_until_renewal` | Signed integer |
| `attempt` | Retry / attempt counter |
| `dropped_ticks` | Count of scheduler tick(s) coalesced because a previous tick was still running |
| `duration_ms` | Elapsed time in milliseconds |
| `path` | Filesystem path, recorded with `%` |
| `token` | ACME challenge token (only in debug/trace) |

## Non-goals

- No separate log file output from Rust code.
- No built-in OTLP export yet.
