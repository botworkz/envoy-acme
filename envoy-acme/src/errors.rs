//! Error types for configuration parsing, certificate issuance, sink writes, and runtime failures.
use thiserror::Error;

use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_metrics_result;

/// Error encountered while parsing a YAML or JSON configuration payload.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("json parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("yaml parse error: {0}")]
    Yaml(#[from] serde_yaml::Error),
}

/// Error produced by a [`CertSink`](crate::cert_sink::CertSink) when writing certificate files.
#[derive(Debug, Error)]
pub enum SinkError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("persist error: {0}")]
    Persist(#[from] tempfile::PersistError),
    /// An I/O operation that names both the operation and the file path.
    ///
    /// Used to give operators a single log line that identifies which file
    /// could not be written, e.g. `io write "/var/lib/…/foo.secret.yaml": No such file or directory (os error 2)`.
    #[error("io {op} {path:?}: {source}")]
    IoContext {
        op: &'static str,
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Error produced during an ACME certificate issuance or renewal attempt.
#[derive(Debug, Error)]
pub enum AcmeError {
    #[error("acme protocol error: {0}")]
    Protocol(#[from] instant_acme::Error),
    #[error("rcgen error: {0}")]
    CertGen(#[from] rcgen::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("order failed: {0}")]
    OrderFailed(String),
    /// The CA tried to validate a domain, and could not.
    #[error("validation failed: {0}")]
    ValidationFailed(String),
    #[error("sink error: {0}")]
    Sink(#[from] SinkError),
    #[error("missing http-01 challenge for domain: {0}")]
    NoChallenge(String),
    #[error("issuance timed out")]
    Timeout,
    /// An I/O operation that names both the operation and the file path.
    ///
    /// Used to give operators a single log line that identifies which file
    /// caused the error, e.g. `io read "/var/lib/…/account.json": No such file or directory (os error 2)`.
    #[error("io {op} {path:?}: {source}")]
    IoContext {
        op: &'static str,
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Error produced by the [`RuntimeBridge`](crate::runtime::RuntimeBridge) or during module bootstrap.
#[derive(Debug, Error)]
pub enum RuntimeError {
    /// I/O error while acquiring `state_dir/.lock`.
    ///
    /// Carries the specific operation (`create_dir_all`, `open`, `flock`,
    /// `set_len`, `write`, `sync_all`) and the path that failed, so operators
    /// can distinguish "state_dir is unreachable" from "lockfile is not
    /// owner-writable by the running uid" etc. — an intentional match for the
    /// `IoContext` variants on `SinkError` and `AcmeError`.
    #[error("failed to acquire state_dir lock ({op} {path:?}): {source}")]
    LockAcquisition {
        op: &'static str,
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("runtime thread already stopped")]
    Stopped,
    #[error("{0}")]
    Bootstrap(String),
    /// Carries the SDK's `envoy_dynamic_module_type_metrics_result` verbatim
    /// so operators see the actual SDK enum variant in logs, not a
    /// stringified `format!("{e:?}")` of it.
    #[error("metrics registration failed: {0:?}")]
    Metrics(envoy_dynamic_module_type_metrics_result),
}

impl From<envoy_dynamic_module_type_metrics_result> for RuntimeError {
    fn from(e: envoy_dynamic_module_type_metrics_result) -> Self {
        Self::Metrics(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn acme_error_io_context_display_contains_op_and_path() {
        let path = PathBuf::from("/var/lib/envoy-acme/state/account.json");
        let source = std::io::Error::new(std::io::ErrorKind::NotFound, "No such file or directory");
        let e = AcmeError::IoContext {
            op: "read",
            path: path.clone(),
            source,
        };
        let msg = e.to_string();
        assert!(
            msg.contains("read"),
            "Display should contain the operation, got: {msg}"
        );
        assert!(
            msg.contains(&format!("{path:?}")),
            "Display should contain the path (Debug-formatted), got: {msg}"
        );
        assert!(
            msg.contains("No such file or directory"),
            "Display should contain the underlying error, got: {msg}"
        );
    }

    #[test]
    fn sink_error_io_context_display_contains_op_and_path() {
        let path = PathBuf::from("/var/lib/envoy-acme/certs/example.test.secret.yaml");
        let source = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "Permission denied");
        let e = SinkError::IoContext {
            op: "write",
            path: path.clone(),
            source,
        };
        let msg = e.to_string();
        assert!(
            msg.contains("write"),
            "Display should contain the operation, got: {msg}"
        );
        assert!(
            msg.contains(&format!("{path:?}")),
            "Display should contain the path (Debug-formatted), got: {msg}"
        );
        assert!(
            msg.contains("Permission denied"),
            "Display should contain the underlying error, got: {msg}"
        );
    }
}
