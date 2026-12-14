//! Certificate sink abstraction and shared bundle type.
use crate::config::CertSinkConfig;
use crate::errors::SinkError;

pub mod filesystem;
pub mod pem;

/// A PEM-encoded certificate and private key pair issued by an ACME CA.
#[derive(Clone, Debug)]
pub struct CertBundle {
    /// PEM-encoded certificate chain (leaf certificate first).
    pub cert_pem: Vec<u8>,
    /// PEM-encoded private key corresponding to the certificate.
    pub key_pem: Vec<u8>,
}

/// Sink that receives newly issued or renewed [`CertBundle`]s and makes them available to Envoy.
pub trait CertSink: Send + Sync {
    /// Persist `bundle` under the given `name` (typically the domain), atomically replacing any previous bundle.
    fn publish(&self, name: &str, bundle: &CertBundle) -> Result<(), SinkError>;
}

/// Each of these in turn. Envoy's own comes first, so that it has its certificate whatever happens
/// to the rest.
struct AllSinks(Vec<Box<dyn CertSink>>);

impl CertSink for AllSinks {
    fn publish(&self, name: &str, bundle: &CertBundle) -> Result<(), SinkError> {
        self.0
            .iter()
            .try_for_each(|sink| sink.publish(name, bundle))
    }
}

/// The sinks which are configured, as one.
pub fn from_config(config: &CertSinkConfig) -> Box<dyn CertSink> {
    let sds = filesystem::FilesystemSink::new(config.cert_dir.clone(), config.layout);
    match &config.pem {
        Some(pem) => Box::new(AllSinks(vec![
            Box::new(sds),
            Box::new(pem::PemSink::new(pem)),
        ])),
        None => Box::new(sds),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Layout, PemConfig};

    #[test]
    fn pem_files_are_written_beside_envoys_only_if_configured() {
        let tmp = tempfile::tempdir().unwrap();
        let (cert_dir, dir) = (tmp.path().join("certs"), tmp.path().join("pem"));
        let bundle = CertBundle {
            cert_pem: b"chain".to_vec(),
            key_pem: b"key".to_vec(),
        };
        let mut config = CertSinkConfig {
            sink_type: "filesystem".into(),
            cert_dir: cert_dir.clone(),
            layout: Layout::PerDomain,
            pem: None,
        };
        from_config(&config).publish("a.test", &bundle).unwrap();
        assert!(cert_dir.join("a.test.secret.yaml").exists() && !dir.exists());
        config.pem = Some(PemConfig {
            dir: dir.clone(),
            group: None,
        });
        from_config(&config).publish("a.test", &bundle).unwrap();
        assert!(dir.join("a.test/current/privkey.pem").exists());
    }
}
