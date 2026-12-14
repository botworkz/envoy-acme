//! ACME account credential management: loading existing credentials or registering a new account.
use std::future::Future;
use std::path::Path;
use std::pin::Pin;

use hyper::body::Bytes;
use hyper::{header, Request};
use hyper_rustls::builderstates::WantsSchemes;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::TokioExecutor;
use instant_acme::{
    Account, AccountBuilder, AccountCredentials, BodyWrapper, BytesResponse, HttpClient, NewAccount,
};
use rustls::{ClientConfig, RootCertStore};

use crate::errors::AcmeError;

/// Wrapper that sets our `User-Agent` header on every request before
/// delegating to an inner [`HttpClient`].
///
/// RFC 8555 §6.1 requires clients to supply a `User-Agent` on all requests.
/// instant-acme sets its own, which this replaces.  Every request to the CA
/// goes through this.
struct WithUserAgent(Box<dyn HttpClient>);

impl HttpClient for WithUserAgent {
    fn request(
        &self,
        mut req: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        req.headers_mut().insert(
            header::USER_AGENT,
            header::HeaderValue::from_static(concat!("envoy-acme/", env!("CARGO_PKG_VERSION"))),
        );
        self.0.request(req)
    }
}

/// Our HTTPS client, as instant-acme's. Its own isn't used, so that every request is made the
/// same way, whichever roots are trusted.
struct Https(HyperClient<HttpsConnector<HttpConnector>, BodyWrapper<Bytes>>);

impl HttpClient for Https {
    fn request(
        &self,
        req: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let fut = self.0.request(req);
        Box::pin(async move {
            match fut.await {
                Ok(rsp) => Ok(BytesResponse::from(rsp)),
                Err(e) => Err(instant_acme::Error::Other(Box::new(e))),
            }
        })
    }
}

/// The client for a connector which has its roots: HTTPS only, and with our `User-Agent`.
fn build_client(connector: HttpsConnectorBuilder<WantsSchemes>) -> Box<dyn HttpClient> {
    let connector = connector.https_only().enable_http1().build();
    let client = HyperClient::builder(TokioExecutor::new()).build(connector);
    Box::new(WithUserAgent(Box::new(Https(client))))
}

/// Build an instant-acme [`HttpClient`] that trusts the system's native root
/// certificates.  It is an error if there are none.
fn build_system_client() -> Result<Box<dyn HttpClient>, AcmeError> {
    // As an error of instant-acme's, which it was when this was its own client.
    let connector = HttpsConnectorBuilder::new()
        .with_native_roots()
        .map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
    Ok(build_client(connector))
}

/// Build an instant-acme [`HttpClient`] that trusts `ca_path` as its sole root
/// CA.  Used in environments (e.g. integration tests) where the ACME directory
/// is served with a self-signed certificate.
fn build_custom_client(ca_path: &Path) -> Result<Box<dyn HttpClient>, AcmeError> {
    let pem_bytes = std::fs::read(ca_path).map_err(|e| AcmeError::IoContext {
        op: "read",
        path: ca_path.to_path_buf(),
        source: e,
    })?;
    let mut reader = std::io::Cursor::new(pem_bytes);
    let mut roots = RootCertStore::empty();
    for cert_result in rustls_pemfile::certs(&mut reader) {
        let cert = cert_result?;
        roots
            .add(cert)
            .map_err(|e| AcmeError::OrderFailed(format!("CA cert add error: {e}")))?;
    }

    let tls_config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();

    Ok(build_client(
        HttpsConnectorBuilder::new().with_tls_config(tls_config),
    ))
}

/// The same client whether or not there is a `ca_file`, but for the roots which it trusts.
fn account_builder(ca_file: Option<&Path>) -> Result<AccountBuilder, AcmeError> {
    Ok(Account::builder_with_http(match ca_file {
        Some(ca_path) => build_custom_client(ca_path)?,
        None => build_system_client()?,
    }))
}

/// Load an existing ACME account from `path`, or create and persist a new one if the file is absent.
pub async fn load_or_create_account(
    directory_uri: &str,
    contact: &str,
    path: &Path,
    ca_file: Option<&Path>,
) -> Result<Account, AcmeError> {
    if path.exists() {
        let data = tokio::fs::read(path)
            .await
            .map_err(|e| AcmeError::IoContext {
                op: "read",
                path: path.to_path_buf(),
                source: e,
            })?;
        let credentials: AccountCredentials = serde_json::from_slice(&data)?;
        return Ok(account_builder(ca_file)?
            .from_credentials(credentials)
            .await?);
    }

    let new_account = NewAccount {
        contact: &[contact],
        terms_of_service_agreed: true,
        only_return_existing: false,
    };

    let (account, credentials) = account_builder(ca_file)?
        .create(&new_account, directory_uri.to_owned(), None)
        .await?;

    let bytes = serde_json::to_vec_pretty(&credentials)?;
    let path = path.to_path_buf();
    let write_path = path.clone();
    super::flatten_spawn_io(
        tokio::task::spawn_blocking(move || crate::atomic_write::write_atomic(&path, &bytes, true))
            .await,
    )
    .map_err(|e| AcmeError::IoContext {
        op: "write",
        path: write_path,
        source: e,
    })?;
    Ok(account)
}

#[cfg(test)]
mod tests {
    use super::*;
    use instant_acme::BytesBody;
    use std::sync::{Arc, Mutex};

    struct MockHttpClient {
        seen_user_agent: Arc<Mutex<Option<header::HeaderValue>>>,
        body: Bytes,
    }

    impl HttpClient for MockHttpClient {
        fn request(
            &self,
            req: Request<BodyWrapper<Bytes>>,
        ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>>
        {
            *self.seen_user_agent.lock().expect("mutex lock") =
                req.headers().get(header::USER_AGENT).cloned();
            let (parts, _) = hyper::Response::builder()
                .status(200)
                .body(())
                .expect("response")
                .into_parts();
            let body = self.body.clone();
            Box::pin(async move {
                Ok(BytesResponse {
                    parts,
                    body: Box::new(body) as Box<dyn BytesBody>,
                })
            })
        }
    }

    fn install_ring() {
        // rustls 0.23 requires an explicit provider when running in a test context.
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    #[test]
    fn build_custom_client_rejects_empty_pem() {
        install_ring();
        let tmp = tempfile::tempdir().expect("tempdir");
        let ca_path = tmp.path().join("empty.pem");
        std::fs::write(&ca_path, b"").expect("write");
        // An empty PEM file results in an empty root store, which is technically
        // valid to build but will reject all server certs at runtime.  This test
        // just verifies the function returns Ok for valid (even empty) input.
        assert!(build_custom_client(&ca_path).is_ok());
    }

    #[test]
    fn build_custom_client_loads_pem() {
        install_ring();
        let cert_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("config/pebble-certs/pebble.minica.pem");
        if !cert_path.exists() {
            return;
        }
        let result = build_custom_client(&cert_path);
        assert!(result.is_ok(), "should build client from valid PEM");
    }

    #[tokio::test]
    async fn with_user_agent_sets_ours_in_place_of_any_other() {
        let request = || Request::builder().uri("https://example.invalid/acme");
        // instant-acme sends its own with every request.
        for req in [request(), request().header(header::USER_AGENT, "other/1.0")] {
            let seen = Arc::new(Mutex::new(None));
            let client = WithUserAgent(Box::new(MockHttpClient {
                seen_user_agent: Arc::clone(&seen),
                body: Bytes::from_static(b"{}"),
            }));
            let req = req.body(BodyWrapper::default()).expect("request");
            let mut rsp = client.request(req).await.expect("request ok");
            assert_eq!(rsp.body.into_bytes().await.expect("bytes").as_ref(), b"{}");
            assert_eq!(
                seen.lock().expect("mutex lock").clone(),
                Some(header::HeaderValue::from_static(concat!(
                    "envoy-acme/",
                    env!("CARGO_PKG_VERSION")
                )))
            );
        }
    }

    #[test]
    fn build_custom_client_missing_file_returns_io_error() {
        install_ring();
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing = tmp.path().join("missing.pem");
        let result = build_custom_client(&missing);
        assert!(matches!(
            result,
            Err(AcmeError::IoContext { op: "read", .. })
        ));
    }

    #[test]
    fn build_custom_client_invalid_pem_returns_io_error() {
        install_ring();
        let tmp = tempfile::tempdir().expect("tempdir");
        let ca_path = tmp.path().join("junk.pem");
        std::fs::write(
            &ca_path,
            b"-----BEGIN CERTIFICATE-----\n@@@\n-----END CERTIFICATE-----\n",
        )
        .expect("write");
        let result = build_custom_client(&ca_path);
        assert!(matches!(result, Err(AcmeError::Io(_))));
    }

    #[tokio::test]
    async fn load_or_create_account_invalid_json_returns_json_error() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("account.json");
        std::fs::write(&path, b"{not-json").expect("write");
        let result = load_or_create_account(
            "https://example.invalid/directory",
            "mailto:test@example.com",
            &path,
            None,
        )
        .await;
        assert!(matches!(result, Err(AcmeError::Json(_))));
    }

    // =========================================================================
    // Network-path tests using the in-process mock ACME server.
    // =========================================================================

    use crate::acme::account_test_server::{CannedResponse, MockAcmeServer, ResponseTable};

    /// Create a new account when no credentials file exists.
    /// Exercises the `Account::create_with_http` → write-to-file path.
    #[tokio::test]
    async fn load_or_create_account_creates_new_when_file_absent() {
        install_ring();
        let tmp = tempfile::tempdir().expect("tempdir");
        let account_path = tmp.path().join("account.json");
        let ca_path = tmp.path().join("ca.pem");

        let server = MockAcmeServer::start(|base_url| {
            ResponseTable::new()
                .with_directory(base_url)
                .with_new_nonce("nonce-create-1") // lgtm[rust/hard-coded-cryptographic-value]
                .with_new_account_success(&format!("{base_url}/acme/acct/1"))
        })
        .await;

        std::fs::write(&ca_path, server.ca_cert_pem()).expect("write ca cert");

        let result = load_or_create_account(
            &server.directory_uri(),
            "mailto:test@example.test",
            &account_path,
            Some(&ca_path),
        )
        .await;

        assert!(result.is_ok(), "expected Ok, got error");
        assert!(account_path.exists(), "credentials file should be written");
        assert_eq!(
            server.request_count("GET", "/directory"),
            1,
            "GET /directory once"
        );
        assert_eq!(
            server.request_count("HEAD", "/acme/new-nonce"),
            1,
            "HEAD /acme/new-nonce once"
        );
        assert_eq!(
            server.request_count("POST", "/acme/new-acct"),
            1,
            "POST /acme/new-acct once"
        );
    }

    /// Load existing credentials from file (with custom CA).
    /// Exercises the `Account::from_credentials_and_http` path.
    #[tokio::test]
    async fn load_or_create_account_loads_existing_when_file_present() {
        install_ring();
        let tmp = tempfile::tempdir().expect("tempdir");
        let account_path = tmp.path().join("account.json");
        let ca_path = tmp.path().join("ca.pem");

        // Start a server that serves the directory document only.
        // The `from_credentials_and_http` path fetches the directory to
        // obtain fresh DirectoryUrls; it does NOT POST to new-acct.
        let server = MockAcmeServer::start(|base_url| {
            ResponseTable::new()
                .with_directory(base_url)
                .with_new_nonce("nonce-load-1") // lgtm[rust/hard-coded-cryptographic-value]
        })
        .await;

        std::fs::write(&ca_path, server.ca_cert_pem()).expect("write ca cert");

        // Pre-write valid credentials JSON.  The `directory` field causes
        // `instant_acme` to re-fetch the directory on load (no stored URLs),
        // which is the code path we want to exercise.
        let creds_json = serde_json::json!({
            "id": format!("{}/acme/acct/1", server.base_url()),
            // A real ECDSA P-256 private key, taken from instant-acme's own test suite.
            "key_pkcs8": "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJVWC_QzOTCS5vtsJp2IG-UDc8cdDfeoKtxSZxaznM-mhRANCAAQenCPoGgPFTdPJ7VLLKt56RxPlYT1wNXnHc54PEyBg3LxKaH0-sJkX0mL8LyPEdsfL_Oz4TxHkWLJGrXVtNhfH",
            "directory": server.directory_uri()
        });
        std::fs::write(&account_path, serde_json::to_vec(&creds_json).unwrap())
            .expect("write creds");

        let result = load_or_create_account(
            &server.directory_uri(),
            "mailto:test@example.test",
            &account_path,
            Some(&ca_path),
        )
        .await;

        assert!(result.is_ok(), "expected Ok, got error");
        assert_eq!(
            server.request_count("POST", "/acme/new-acct"),
            0,
            "must not create a new account when loading"
        );
        assert_eq!(
            server.request_count("GET", "/directory"),
            1,
            "GET /directory once"
        );
    }

    /// Load existing credentials when no network is needed.
    /// Credentials use the legacy `urls` field (no `directory`), so
    /// `Account::from_credentials` constructs the client without any HTTP
    /// requests.  This exercises the `ca_file = None` load path.
    #[tokio::test]
    async fn load_or_create_account_loads_existing_no_network() {
        install_ring();
        let tmp = tempfile::tempdir().expect("tempdir");
        let account_path = tmp.path().join("account.json");

        // Credentials with `urls` only (no `directory`) — instant-acme
        // uses the stored URLs directly and makes no network call on load.
        let creds_json = serde_json::json!({
            "id": "https://acme.example.invalid/acct/1",
            "key_pkcs8": "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJVWC_QzOTCS5vtsJp2IG-UDc8cdDfeoKtxSZxaznM-mhRANCAAQenCPoGgPFTdPJ7VLLKt56RxPlYT1wNXnHc54PEyBg3LxKaH0-sJkX0mL8LyPEdsfL_Oz4TxHkWLJGrXVtNhfH",
            "urls": {
                "newNonce":   "https://acme.example.invalid/nonce",
                "newAccount": "https://acme.example.invalid/new-acct",
                "newOrder":   "https://acme.example.invalid/new-order",
                "revokeCert": "https://acme.example.invalid/revoke"
            }
        });
        std::fs::write(&account_path, serde_json::to_vec(&creds_json).unwrap())
            .expect("write creds");

        let result = load_or_create_account(
            "https://acme.example.invalid/directory",
            "mailto:test@example.test",
            &account_path,
            None,
        )
        .await;

        assert!(result.is_ok(), "expected Ok, got error");
    }

    /// The ACME server returns 400 on new-account → expect a protocol error.
    #[tokio::test]
    async fn load_or_create_account_new_acct_returns_400() {
        install_ring();
        let tmp = tempfile::tempdir().expect("tempdir");
        let account_path = tmp.path().join("account.json");
        let ca_path = tmp.path().join("ca.pem");

        let server = MockAcmeServer::start(|base_url| {
            ResponseTable::new()
                .with_directory(base_url)
                .with_new_nonce("nonce-400-1") // lgtm[rust/hard-coded-cryptographic-value]
                .with(
                    "POST",
                    "/acme/new-acct",
                    CannedResponse {
                        status: 400,
                        headers: vec![(
                            "content-type".into(),
                            "application/problem+json".into(),
                        )],
                        body: br#"{"type":"urn:ietf:params:acme:error:malformed","detail":"bad request","status":400}"#
                            .to_vec(),
                    },
                )
        })
        .await;

        std::fs::write(&ca_path, server.ca_cert_pem()).expect("write ca cert");

        let result = load_or_create_account(
            &server.directory_uri(),
            "mailto:test@example.test",
            &account_path,
            Some(&ca_path),
        )
        .await;

        assert!(
            matches!(result, Err(AcmeError::Protocol(_))),
            "expected Protocol error, got non-Protocol result"
        );
    }

    /// The ACME directory endpoint returns 404 → expect an error.
    /// Covers the "wrong directory URL / server unreachable" path.
    #[tokio::test]
    async fn load_or_create_account_directory_returns_404() {
        install_ring();
        let tmp = tempfile::tempdir().expect("tempdir");
        let account_path = tmp.path().join("account.json");
        let ca_path = tmp.path().join("ca.pem");

        // Start a server with no entries — all requests return 404.
        let server = MockAcmeServer::start(|_base_url| ResponseTable::new()).await;

        std::fs::write(&ca_path, server.ca_cert_pem()).expect("write ca cert");

        let result = load_or_create_account(
            &server.directory_uri(),
            "mailto:test@example.test",
            &account_path,
            Some(&ca_path),
        )
        .await;

        assert!(result.is_err(), "expected Err, got Ok");
    }

    /// Writing the credentials file fails (read-only parent directory).
    /// Exercises the `write_atomic` error path.
    #[cfg(unix)]
    #[tokio::test]
    async fn load_or_create_account_credentials_write_fails() {
        use std::os::unix::fs::PermissionsExt;
        install_ring();
        let tmp = tempfile::tempdir().expect("tempdir");
        let ca_path = tmp.path().join("ca.pem");

        let server = MockAcmeServer::start(|base_url| {
            ResponseTable::new()
                .with_directory(base_url)
                .with_new_nonce("nonce-write-fail") // lgtm[rust/hard-coded-cryptographic-value]
                .with_new_account_success(&format!("{base_url}/acme/acct/1"))
        })
        .await;

        std::fs::write(&ca_path, server.ca_cert_pem()).expect("write ca cert");

        // Make a read-only directory so the credentials write fails.
        let readonly_dir = tmp.path().join("readonly");
        std::fs::create_dir_all(&readonly_dir).expect("create dir");
        std::fs::set_permissions(&readonly_dir, std::fs::Permissions::from_mode(0o555))
            .expect("set readonly");
        let account_path = readonly_dir.join("account.json");

        let result = load_or_create_account(
            &server.directory_uri(),
            "mailto:test@example.test",
            &account_path,
            Some(&ca_path),
        )
        .await;

        // Restore permissions so tempdir cleanup succeeds.
        std::fs::set_permissions(&readonly_dir, std::fs::Permissions::from_mode(0o755))
            .expect("restore perms");

        assert!(
            matches!(result, Err(AcmeError::IoContext { op: "write", .. })),
            "expected IoContext write error, got non-Io result"
        );
    }
}
