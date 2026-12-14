//! ACME order submission, HTTP-01 challenge registration, and certificate issuance.
//!
//! Challenge tokens are registered with [`challenge_store`] via a `scopeguard`-wrapped
//! RAII guard inside [`issue_certificate`], so every registered token is removed when
//! the function returns — whether by a normal `Ok`, an `Err` via `?`, a
//! `tokio::time::timeout` cancellation, or a future drop/abort.  The TTL eviction
//! built into `ChallengeStore` remains as defence-in-depth but is no longer the
//! primary cleanup mechanism.
use instant_acme::{
    Authorization, AuthorizationStatus, Challenge, ChallengeType, Identifier, NewOrder, OrderStatus,
};
use rcgen::{CertificateParams, KeyPair};
use tokio::time::{sleep, Duration};

use crate::acme::backoff::Attempt;
use crate::acme::client::AcmeAccount;
use crate::cert_sink::CertBundle;
use crate::challenge_store;
use crate::config::AcmeConfig;
use crate::errors::AcmeError;

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const MAX_POLLS: usize = 30;

/// Result of inspecting a single authorization returned by the ACME server.
#[derive(Debug)]
enum AuthorizationAction<'a> {
    /// Authorization is already valid; nothing to do for this domain.
    Skip,
    /// Authorization is pending; the caller must register this HTTP-01 challenge.
    Register { challenge: &'a Challenge },
}

/// Decision returned by `classify_poll_status` for each iteration of the
/// readiness-polling loop.
#[derive(Debug)]
enum PollDecision {
    /// The order has reached a terminal success state; stop polling.
    Done,
    /// The order has failed irrecoverably; stop polling.
    Abort,
    /// The order is still in-progress; sleep and retry.
    Wait,
}

/// Map `config.domains` to the `Vec<Identifier>` required by `NewOrder`.
fn build_identifiers(domains: &[String]) -> Vec<Identifier> {
    domains.iter().cloned().map(Identifier::Dns).collect()
}

/// Inspect a single `Authorization` and decide what action `issue_certificate`
/// should take for the corresponding domain.
///
/// # Errors
/// - Returns `AcmeError::OrderFailed` when the authorization is in an
///   unexpected state (not `Pending` or `Valid`).
/// - Returns `AcmeError::NoChallenge` when the authorization is `Pending` but
///   contains no `http-01` challenge.
fn evaluate_authorization(authz: &Authorization) -> Result<AuthorizationAction<'_>, AcmeError> {
    let Identifier::Dns(domain) = &authz.identifier;

    if !matches!(
        authz.status,
        AuthorizationStatus::Pending | AuthorizationStatus::Valid
    ) {
        return Err(AcmeError::OrderFailed(format!(
            "authorization for {domain} in state {:?}",
            authz.status
        )));
    }

    if matches!(authz.status, AuthorizationStatus::Valid) {
        return Ok(AuthorizationAction::Skip);
    }

    let challenge = authz
        .challenges
        .iter()
        .find(|c| c.r#type == ChallengeType::Http01)
        .ok_or_else(|| AcmeError::NoChallenge(domain.clone()))?;

    Ok(AuthorizationAction::Register { challenge })
}

/// Classify an `OrderStatus` seen during the readiness-polling loop.
fn classify_poll_status(status: OrderStatus) -> PollDecision {
    match status {
        OrderStatus::Ready | OrderStatus::Valid => PollDecision::Done,
        OrderStatus::Invalid => PollDecision::Abort,
        _ => PollDecision::Wait,
    }
}

/// Why the CA could not validate each domain it could not, as it says.
fn validation_errors(authorizations: &[Authorization]) -> Vec<String> {
    let of_domain = |authz: &Authorization| {
        let Identifier::Dns(domain) = &authz.identifier;
        let error = authz.challenges.iter().find_map(|c| c.error.as_ref())?;
        Some(format!("{domain}: {error}"))
    };
    authorizations.iter().filter_map(of_domain).collect()
}

/// Generate a fresh key pair and serialize a CSR for the given domains.
///
/// Returns `(key_pair, csr_der)` where `csr_der` is the DER-encoded
/// certificate-signing request suitable for passing to `Order::finalize`.
fn build_csr(domains: &[String]) -> Result<(KeyPair, Vec<u8>), AcmeError> {
    let key_pair = KeyPair::generate()?;
    let params = CertificateParams::new(domains.to_vec())?;
    let csr = params.serialize_request(&key_pair)?;
    Ok((key_pair, csr.der().to_vec()))
}

/// Build the final `CertBundle` from the downloaded certificate chain and key
/// pair.
///
/// # Errors
/// Returns `AcmeError::OrderFailed` when `cert_chain` is `None`, meaning the
/// polling loop exhausted all retries without receiving a certificate.
fn assemble_bundle(
    cert_chain: Option<Vec<u8>>,
    key_pair: KeyPair,
) -> Result<CertBundle, AcmeError> {
    let cert_pem = cert_chain.ok_or_else(|| {
        AcmeError::OrderFailed("timed out waiting for certificate download".to_string())
    })?;
    Ok(CertBundle {
        cert_pem,
        key_pem: key_pair.serialize_pem().into_bytes(),
    })
}

// TODO(sdk): envoy bootstrap send_http_callout exists, but instant-acme currently owns request
// formatting/signing and transport lifecycle. v0 keeps instant-acme's client on a dedicated runtime
// thread and uses the in-process HTTP filter for HTTP-01 challenge responses.
/// Submit an ACME order for all domains in `config`, respond to HTTP-01 challenges, and return the issued [`CertBundle`].
///
/// `attempt` begins when the CA is about to be told to validate, or to issue.
pub async fn issue_certificate(
    config: &AcmeConfig,
    account: &dyn AcmeAccount,
    attempt: &Attempt,
) -> Result<CertBundle, AcmeError> {
    let identifiers = build_identifiers(&config.domains);

    let mut order = account
        .new_order(&NewOrder {
            identifiers: &identifiers,
        })
        .await?;

    let mut guard = scopeguard::guard(Vec::<String>::new(), |tokens| {
        for token in &tokens {
            challenge_store::remove(token);
        }
    });

    let authorizations = order.authorizations().await?;

    // All of them first, so that nothing has begun if one can't be answered.
    let mut challenge_urls = Vec::new();
    for authz in &authorizations {
        match evaluate_authorization(authz)? {
            AuthorizationAction::Skip => continue,
            AuthorizationAction::Register { challenge } => {
                let key_auth = order.key_authorization(challenge);
                challenge_store::insert(challenge.token.clone(), key_auth);
                guard.push(challenge.token.clone());
                challenge_urls.push(&challenge.url);
            }
        }
    }

    attempt.begin().await?;
    for url in challenge_urls {
        order.set_challenge_ready(url).await?;
    }

    let mut ready = false;
    for _ in 0..MAX_POLLS {
        let state = order.refresh().await?;
        match classify_poll_status(state.status) {
            PollDecision::Done => {
                ready = true;
                break;
            }
            PollDecision::Abort => {
                let error = state.error.as_ref().map(ToString::to_string);
                let reasons = validation_errors(&order.authorizations().await.unwrap_or_default());
                return Err(AcmeError::ValidationFailed(if reasons.is_empty() {
                    error.unwrap_or_else(|| "the CA gave no reason".to_string())
                } else {
                    reasons.join("; ")
                }));
            }
            PollDecision::Wait => sleep(POLL_INTERVAL).await,
        }
    }

    if !ready {
        return Err(AcmeError::ValidationFailed(
            "timed out waiting for ready authorization".to_string(),
        ));
    }

    let (key_pair, csr_der) = build_csr(&config.domains)?;
    order.finalize(&csr_der).await?;

    let mut cert_chain = None;
    for _ in 0..MAX_POLLS {
        if let Some(chain) = order.certificate().await? {
            cert_chain = Some(chain.into_bytes());
            break;
        }
        sleep(POLL_INTERVAL).await;
    }

    assemble_bundle(cert_chain, key_pair)
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use instant_acme::{Authorization, ChallengeType, Identifier, OrderState};
    use std::collections::VecDeque;
    use std::sync::Mutex;

    async fn issue(
        config: &AcmeConfig,
        account: &dyn AcmeAccount,
    ) -> Result<CertBundle, AcmeError> {
        let dir = tempfile::tempdir().expect("tempdir");
        issue_certificate(
            config,
            account,
            &Attempt::new(dir.path(), Default::default()),
        )
        .await
    }

    /// Issues `order`, and returns whether the attempt had begun, and whether it succeeded.
    async fn begins(order: MockAcmeOrder) -> (bool, bool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let attempt = Attempt::new(dir.path(), Default::default());
        let account = MockAcmeAccount {
            new_order_result: Mutex::new(Some(Ok(Box::new(order)))),
        };
        let result = issue_certificate(&make_config(), &account, &attempt).await;
        (attempt.has_begun(), result.is_ok())
    }

    #[tokio::test]
    async fn an_attempt_begins_before_the_ca_validates_or_issues() {
        let error = || Some(Err(instant_acme::Error::Str("connection lost")));
        let pending = |names: &[&str]| {
            let of = |name: &&str| make_authz_with_token("pending", name, "http-01", name);
            Some(Ok(names.iter().map(of).collect()))
        };
        let ready = || MockAcmeOrder::with_statuses(vec![OrderStatus::Ready]);

        // One name can't be answered for, so the CA is told of neither.
        let mut order = ready();
        let mut authorizations = vec![make_authz_with_token("pending", "a", "http-01", "begins-a")];
        authorizations.push(make_authz("pending", "b", &["dns-01"]));
        order.authorizations_response = Some(Ok(authorizations));
        assert_eq!(begins(order).await, (false, false));

        let mut order = ready();
        order.authorizations_response = pending(&["begins-b"]);
        order.set_challenge_ready_result = error();
        assert_eq!(begins(order).await, (true, false));

        // Validated before, so that only the certificate is asked for.
        let mut order = ready();
        order.finalize_response = error();
        assert_eq!(begins(order).await, (true, false));

        let mut order = ready();
        order.certificate_responses = [Err(instant_acme::Error::Str("connection lost"))].into();
        assert_eq!(begins(order).await, (true, false));
        assert_eq!(begins(ready()).await, (true, true));
    }

    fn make_authz(status: &str, domain: &str, challenge_types: &[&str]) -> Authorization {
        let challenges: Vec<serde_json::Value> = challenge_types
            .iter()
            .enumerate()
            .map(|(i, t)| {
                serde_json::json!({
                    "type": t,
                    "url": format!("https://acme.test/chal/{i}"),
                    "token": format!("token-{i}"),
                    "status": "pending"
                })
            })
            .collect();

        let raw = serde_json::json!({
            "status": status,
            "expires": "2099-01-01T00:00:00Z",
            "identifier": {"type": "dns", "value": domain},
            "challenges": challenges
        });
        serde_json::from_value(raw).expect("fixture must deserialise")
    }

    fn make_authz_with_token(
        status: &str,
        domain: &str,
        challenge_type: &str,
        token: &str,
    ) -> Authorization {
        let raw = serde_json::json!({
            "status": status,
            "expires": "2099-01-01T00:00:00Z",
            "identifier": {"type": "dns", "value": domain},
            "challenges": [{
                "type": challenge_type,
                "url": format!("https://acme.test/chal/{token}"),
                "token": token,
                "status": "pending"
            }]
        });
        serde_json::from_value(raw).expect("fixture must deserialise")
    }

    /// Build a single `Pending` HTTP-01 authorization with an explicit token
    /// string.  Use distinct tokens across tests to avoid cross-test
    /// interference with the process-global `ChallengeStore`.
    fn make_pending_authz(token: &str) -> Authorization {
        let raw = serde_json::json!({
            "status": "pending",
            "expires": "2099-01-01T00:00:00Z",
            "identifier": {"type": "dns", "value": "example.test"},
            "challenges": [{"type": "http-01", "url": "https://acme.test/chal/0", "token": token, "status": "pending"}]
        });
        serde_json::from_value(raw).expect("fixture must deserialise")
    }

    #[test]
    fn build_identifiers_empty() {
        let ids = build_identifiers(&[]);
        assert!(ids.is_empty());
    }

    #[test]
    fn build_identifiers_single() {
        let ids = build_identifiers(&["example.com".to_owned()]);
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0], Identifier::Dns("example.com".to_owned()));
    }

    #[test]
    fn build_identifiers_multiple() {
        let domains = ["a.test", "b.test", "c.test"].map(str::to_owned).to_vec();
        let ids = build_identifiers(&domains);
        assert_eq!(ids.len(), 3);
        assert_eq!(ids[2], Identifier::Dns("c.test".to_owned()));
    }

    #[test]
    fn evaluate_authorization_valid_returns_skip() {
        let authz = make_authz("valid", "example.test", &[]);
        let action = evaluate_authorization(&authz).expect("should succeed");
        assert!(matches!(action, AuthorizationAction::Skip));
    }

    #[test]
    fn evaluate_authorization_pending_with_http01_returns_register() {
        let authz = make_authz("pending", "example.test", &["http-01", "dns-01"]);
        let action = evaluate_authorization(&authz).expect("should succeed");
        match action {
            AuthorizationAction::Register { challenge } => {
                assert_eq!(challenge.r#type, ChallengeType::Http01);
            }
            AuthorizationAction::Skip => panic!("expected Register, got Skip"),
        }
    }

    #[test]
    fn evaluate_authorization_pending_without_http01_returns_no_challenge() {
        let authz = make_authz("pending", "no-http.test", &["dns-01", "tls-alpn-01"]);
        let err = evaluate_authorization(&authz).expect_err("should fail");
        assert!(
            matches!(err, AcmeError::NoChallenge(ref d) if d == "no-http.test"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn evaluate_authorization_bad_status_returns_order_failed() {
        let authz = make_authz("revoked", "bad.test", &["http-01"]);
        let err = evaluate_authorization(&authz).expect_err("should fail");
        match err {
            AcmeError::OrderFailed(msg) => {
                assert!(
                    msg.contains("authorization for bad.test in state"),
                    "unexpected message: {msg}"
                );
            }
            other => panic!("expected OrderFailed, got {other:?}"),
        }
    }

    #[test]
    fn evaluate_authorization_error_message_exact_format() {
        let authz = make_authz("expired", "expired.test", &[]);
        let err = evaluate_authorization(&authz).expect_err("should fail");
        let AcmeError::OrderFailed(msg) = err else {
            panic!("expected OrderFailed");
        };
        assert!(
            msg.starts_with("authorization for expired.test in state "),
            "message was: {msg}"
        );
    }

    #[test]
    fn classify_poll_status_ready_is_done() {
        assert!(matches!(
            classify_poll_status(OrderStatus::Ready),
            PollDecision::Done
        ));
    }

    #[test]
    fn classify_poll_status_valid_is_done() {
        assert!(matches!(
            classify_poll_status(OrderStatus::Valid),
            PollDecision::Done
        ));
    }

    #[test]
    fn classify_poll_status_invalid_is_abort() {
        assert!(matches!(
            classify_poll_status(OrderStatus::Invalid),
            PollDecision::Abort
        ));
    }

    #[test]
    fn classify_poll_status_pending_is_wait() {
        assert!(matches!(
            classify_poll_status(OrderStatus::Pending),
            PollDecision::Wait
        ));
    }

    #[test]
    fn classify_poll_status_processing_is_wait() {
        assert!(matches!(
            classify_poll_status(OrderStatus::Processing),
            PollDecision::Wait
        ));
    }

    #[test]
    fn build_csr_returns_non_empty_der() {
        let (key_pair, csr_der) = build_csr(&["example.com".to_owned()]).expect("build_csr failed");
        assert!(!csr_der.is_empty(), "CSR DER must not be empty");
        let pem = key_pair.serialize_pem();
        assert!(pem.contains("PRIVATE KEY"), "key PEM looks wrong: {pem}");
    }

    #[test]
    fn build_csr_multiple_domains() {
        let domains = ["a.test", "b.test"].map(str::to_owned).to_vec();
        let (_, csr_der) = build_csr(&domains).expect("build_csr failed");
        assert!(!csr_der.is_empty());
    }

    #[test]
    fn assemble_bundle_some_chain_produces_bundle() {
        let (key_pair, _) = build_csr(&["example.com".to_owned()]).unwrap();
        let cert_bytes = b"-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n".to_vec();
        let bundle = assemble_bundle(Some(cert_bytes.clone()), key_pair)
            .expect("assemble_bundle should succeed");
        assert_eq!(bundle.cert_pem, cert_bytes);
        assert!(!bundle.key_pem.is_empty());
    }

    #[test]
    fn assemble_bundle_none_chain_returns_order_failed() {
        let (key_pair, _) = build_csr(&["example.com".to_owned()]).unwrap();
        let err = assemble_bundle(None, key_pair).expect_err("should fail");
        match err {
            AcmeError::OrderFailed(msg) => {
                assert!(
                    msg.contains("timed out waiting for certificate download"),
                    "unexpected message: {msg}"
                );
            }
            other => panic!("expected OrderFailed, got {other:?}"),
        }
    }

    struct MockAcmeAccount {
        new_order_result: Mutex<
            Option<Result<Box<dyn crate::acme::client::AcmeOrder + Send>, instant_acme::Error>>,
        >,
    }

    #[async_trait]
    impl crate::acme::client::AcmeAccount for MockAcmeAccount {
        async fn new_order(
            &self,
            _req: &NewOrder<'_>,
        ) -> Result<Box<dyn crate::acme::client::AcmeOrder + Send>, instant_acme::Error> {
            self.new_order_result
                .lock()
                .expect("mutex lock")
                .take()
                .expect("new_order called once")
        }
    }

    struct MockAcmeOrder {
        authorizations_response: Option<Result<Vec<Authorization>, instant_acme::Error>>,
        failed_authorizations: Vec<Authorization>,
        /// `set_challenge_ready` returns this result (taken once) and then `Ok(())`.
        set_challenge_ready_result: Option<Result<(), instant_acme::Error>>,
        /// If non-zero, `set_challenge_ready` sleeps for this many milliseconds
        /// before returning (simulating a slow CA for cancellation tests).
        set_challenge_ready_delay_ms: u64,
        refresh_statuses: VecDeque<OrderStatus>,
        refresh_state: OrderState,
        finalize_response: Option<Result<(), instant_acme::Error>>,
        certificate_responses: VecDeque<Result<Option<String>, instant_acme::Error>>,
        /// The string returned by `key_authorization`.  Tests that care override
        /// via `.with_key_auth(...)`; tests that don't get the default.
        key_auth_stash: String,
    }

    impl MockAcmeOrder {
        fn with_statuses(statuses: Vec<OrderStatus>) -> Self {
            Self {
                authorizations_response: Some(Ok(vec![make_authz("valid", "example.test", &[])])),
                failed_authorizations: Vec::new(),
                set_challenge_ready_result: None,
                set_challenge_ready_delay_ms: 0,
                refresh_statuses: statuses.into(),
                refresh_state: OrderState {
                    status: OrderStatus::Pending,
                    authorizations: Vec::new(),
                    error: None,
                    finalize: "https://acme.test/finalize".to_string(),
                    certificate: Some("https://acme.test/cert".to_string()),
                },
                finalize_response: Some(Ok(())),
                certificate_responses: VecDeque::from([Ok(Some("CERT-CHAIN".to_string()))]),
                key_auth_stash: "default-key-auth-for-tests".to_string(),
            }
        }

        fn with_key_auth(mut self, key_auth: &str) -> Self {
            self.key_auth_stash = key_auth.to_string();
            self
        }
    }

    #[async_trait]
    impl crate::acme::client::AcmeOrder for MockAcmeOrder {
        async fn authorizations(&mut self) -> Result<Vec<Authorization>, instant_acme::Error> {
            // Asked again for the reasons, once the order has failed.
            self.authorizations_response
                .take()
                .unwrap_or_else(|| Ok(std::mem::take(&mut self.failed_authorizations)))
        }

        fn key_authorization(&self, _challenge: &Challenge) -> String {
            self.key_auth_stash.clone()
        }

        async fn set_challenge_ready(&mut self, _url: &str) -> Result<(), instant_acme::Error> {
            if self.set_challenge_ready_delay_ms > 0 {
                sleep(Duration::from_millis(self.set_challenge_ready_delay_ms)).await;
            }
            self.set_challenge_ready_result.take().unwrap_or(Ok(()))
        }

        async fn refresh(&mut self) -> Result<&OrderState, instant_acme::Error> {
            if let Some(status) = self.refresh_statuses.front().copied() {
                self.refresh_state.status = status;
                self.refresh_statuses.pop_front();
            }
            Ok(&self.refresh_state)
        }

        async fn finalize(&mut self, _csr_der: &[u8]) -> Result<(), instant_acme::Error> {
            self.finalize_response.take().expect("finalize called once")
        }

        async fn certificate(&mut self) -> Result<Option<String>, instant_acme::Error> {
            self.certificate_responses.pop_front().unwrap_or(Ok(None))
        }
    }

    fn make_config() -> AcmeConfig {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        AcmeConfig {
            directory_profile: None,
            directory_uri: "https://acme.test/directory".to_string(),
            directory_ca_file: None,
            contact: "mailto:test@example.test".to_string(),
            domains: vec!["example.test".to_string()],
            renewal_window_days: 30,
            state_dir: temp_dir.path().to_path_buf(),
            cert_sink: crate::config::CertSinkConfig {
                sink_type: "files".to_string(),
                cert_dir: temp_dir.path().to_path_buf(),
                layout: crate::config::Layout::PerDomain,
                pem: None,
            },
            tick_seconds: 60,
            issuance_timeout_seconds: 120,
        }
    }

    #[tokio::test]
    async fn issue_certificate_success_returns_bundle() {
        let account = MockAcmeAccount {
            new_order_result: Mutex::new(Some(Ok(Box::new(MockAcmeOrder::with_statuses(vec![
                OrderStatus::Ready,
            ]))))),
        };
        let bundle = issue(&make_config(), &account)
            .await
            .expect("issue_certificate should succeed");
        assert_eq!(bundle.cert_pem, b"CERT-CHAIN".to_vec());
        assert!(!bundle.key_pem.is_empty());
    }

    #[tokio::test]
    async fn issue_certificate_register_branch_success_cleans_up_token() {
        let token = "order-register-insert-token";
        let key_auth = "order-register-insert-key-auth";

        let authz = make_authz_with_token("pending", "example.test", "http-01", token);
        let mut order = MockAcmeOrder::with_statuses(vec![OrderStatus::Ready]);
        order.authorizations_response = Some(Ok(vec![authz]));
        let order = order.with_key_auth(key_auth);

        let account = MockAcmeAccount {
            new_order_result: Mutex::new(Some(Ok(Box::new(order)))),
        };

        let bundle = issue(&make_config(), &account)
            .await
            .expect("should succeed");

        assert_eq!(bundle.cert_pem, b"CERT-CHAIN".to_vec());
        assert!(
            challenge_store::lookup(token).is_none(),
            "token should be removed after successful issuance"
        );
    }

    #[tokio::test]
    async fn issue_certificate_register_branch_not_ready_cleans_up_token() {
        let token = "order-register-timeout-token";
        let key_auth = "order-register-timeout-key-auth";

        let authz = make_authz_with_token("pending", "example.test", "http-01", token);
        let mut order = MockAcmeOrder::with_statuses(vec![OrderStatus::Invalid]);
        order.authorizations_response = Some(Ok(vec![authz]));
        let order = order.with_key_auth(key_auth);

        let account = MockAcmeAccount {
            new_order_result: Mutex::new(Some(Ok(Box::new(order)))),
        };

        let err = issue(&make_config(), &account)
            .await
            .expect_err("should fail as the order is invalid");

        assert!(matches!(err, AcmeError::ValidationFailed(_)), "{err:?}");
        assert!(
            challenge_store::lookup(token).is_none(),
            "token should be removed after ready-timeout path"
        );
    }

    #[tokio::test]
    async fn issue_certificate_new_order_error_is_propagated() {
        let account = MockAcmeAccount {
            new_order_result: Mutex::new(Some(Err(instant_acme::Error::Str("new-order-error")))),
        };
        let err = issue(&make_config(), &account)
            .await
            .expect_err("expected failure");
        assert!(matches!(
            err,
            AcmeError::Protocol(instant_acme::Error::Str("new-order-error"))
        ));
    }

    #[tokio::test]
    async fn issue_certificate_says_why_validation_failed() {
        let why = |order: MockAcmeOrder| async move {
            let account = MockAcmeAccount {
                new_order_result: Mutex::new(Some(Ok(Box::new(order)))),
            };
            issue(&make_config(), &account)
                .await
                .expect_err("expected failure")
                .to_string()
        };
        let problem = |detail: &str| serde_json::json!({"type": "urn:ietf:params:acme:error:dns", "detail": detail});
        // The CA's reason for each domain which failed.
        let mut order = MockAcmeOrder::with_statuses(vec![OrderStatus::Invalid]);
        order.failed_authorizations = vec![
            make_authz("valid", "a.test", &["http-01"]),
            serde_json::from_value(serde_json::json!({
                "status": "invalid",
                "identifier": {"type": "dns", "value": "b.test"},
                "challenges": [{"type": "http-01", "url": "https://acme.test/chal/0", "token": "t", "status": "invalid", "error": problem("no such host")}]
            }))
            .unwrap(),
        ];
        assert_eq!(
            why(order).await,
            "validation failed: b.test: API error: no such host (urn:ietf:params:acme:error:dns)"
        );
        // Else that of the order, if it has one.
        let mut order = MockAcmeOrder::with_statuses(vec![OrderStatus::Invalid]);
        order.refresh_state.error = Some(serde_json::from_value(problem("order refused")).unwrap());
        assert!(why(order).await.contains("order refused"));
        let order = MockAcmeOrder::with_statuses(vec![OrderStatus::Invalid]);
        assert_eq!(why(order).await, "validation failed: the CA gave no reason");
    }

    #[tokio::test]
    async fn issue_certificate_finalize_error_is_propagated() {
        let mut order = MockAcmeOrder::with_statuses(vec![OrderStatus::Ready]);
        order.finalize_response = Some(Err(instant_acme::Error::Str("finalize-error")));
        let account = MockAcmeAccount {
            new_order_result: Mutex::new(Some(Ok(Box::new(order)))),
        };
        let err = issue(&make_config(), &account)
            .await
            .expect_err("expected failure");
        assert!(matches!(
            err,
            AcmeError::Protocol(instant_acme::Error::Str("finalize-error"))
        ));
    }

    #[tokio::test]
    async fn issue_certificate_certificate_error_is_propagated() {
        let mut order = MockAcmeOrder::with_statuses(vec![OrderStatus::Ready]);
        order.certificate_responses =
            VecDeque::from([Err(instant_acme::Error::Str("certificate-error"))]);
        let account = MockAcmeAccount {
            new_order_result: Mutex::new(Some(Ok(Box::new(order)))),
        };
        let err = issue(&make_config(), &account)
            .await
            .expect_err("expected failure");
        assert!(matches!(
            err,
            AcmeError::Protocol(instant_acme::Error::Str("certificate-error"))
        ));
    }

    /// Order goes through Processing → Ready, requiring one sleep in the
    /// readiness-polling loop.
    #[tokio::test]
    async fn issue_certificate_polling_eventually_ready() {
        let account = MockAcmeAccount {
            new_order_result: Mutex::new(Some(Ok(Box::new(MockAcmeOrder::with_statuses(vec![
                OrderStatus::Processing,
                OrderStatus::Ready,
            ]))))),
        };
        let bundle = issue(&make_config(), &account)
            .await
            .expect("should succeed after polling");
        assert_eq!(bundle.cert_pem, b"CERT-CHAIN".to_vec());
    }

    /// Certificate download returns None on the first poll and Some on the
    /// second, so the sleep inside the certificate-download loop is exercised.
    #[tokio::test]
    async fn issue_certificate_certificate_polling_eventually_some() {
        let mut order = MockAcmeOrder::with_statuses(vec![OrderStatus::Ready]);
        order.certificate_responses = VecDeque::from([
            Ok(None),                           // first poll: not yet available
            Ok(Some("CERT-CHAIN".to_string())), // second poll: ready
        ]);
        let account = MockAcmeAccount {
            new_order_result: Mutex::new(Some(Ok(Box::new(order)))),
        };
        let bundle = issue(&make_config(), &account)
            .await
            .expect("should succeed on second certificate poll");
        assert_eq!(bundle.cert_pem, b"CERT-CHAIN".to_vec());
    }

    /// A delay much longer than any test timeout, used to simulate a mock that
    /// blocks indefinitely (e.g. a slow CA) so that abort/timeout tests can
    /// fire before the mock resolves.
    const MOCK_LONG_DELAY_MS: u64 = 5_000;

    /// Happy-path issuance: all authorizations are already Valid so no tokens
    /// are registered, and the scope guard must leave the store empty.
    #[tokio::test]
    async fn cleanup_on_ok_return() {
        let account = MockAcmeAccount {
            new_order_result: Mutex::new(Some(Ok(Box::new(MockAcmeOrder::with_statuses(vec![
                OrderStatus::Ready,
            ]))))),
        };
        issue(&make_config(), &account)
            .await
            .expect("should succeed");
        assert!(
            challenge_store::lookup("token-0").is_none(),
            "no tokens should remain in the store after a successful return"
        );
    }

    /// `set_challenge_ready` returns `Err` after the token has already been
    /// inserted into the store.  The `?` propagation must drop the scope guard,
    /// which removes the token.
    #[tokio::test]
    async fn cleanup_on_err_return() {
        const TOKEN: &str = "tok-err-return";
        let mut order = MockAcmeOrder::with_statuses(vec![]);
        order.authorizations_response = Some(Ok(vec![make_pending_authz(TOKEN)]));
        order.set_challenge_ready_result =
            Some(Err(instant_acme::Error::Str("set-challenge-error")));
        let account = MockAcmeAccount {
            new_order_result: Mutex::new(Some(Ok(Box::new(order)))),
        };
        let _ = issue(&make_config(), &account).await;
        assert!(
            challenge_store::lookup(TOKEN).is_none(),
            "token '{TOKEN}' must be removed after Err propagation via ?"
        );
    }

    /// The `issue_certificate` future is aborted mid-flight (while blocked in
    /// `set_challenge_ready`).  The scope guard must run during the drop and
    /// remove the token.
    #[tokio::test]
    async fn cleanup_on_future_drop() {
        const TOKEN: &str = "tok-future-drop";
        let mut order = MockAcmeOrder::with_statuses(vec![]);
        order.authorizations_response = Some(Ok(vec![make_pending_authz(TOKEN)]));
        order.set_challenge_ready_delay_ms = MOCK_LONG_DELAY_MS;
        let account = std::sync::Arc::new(MockAcmeAccount {
            new_order_result: Mutex::new(Some(Ok(Box::new(order)))),
        });
        let config = std::sync::Arc::new(make_config());
        let handle = tokio::spawn({
            let account = account.clone();
            let config = config.clone();
            async move { issue(&config, account.as_ref()).await }
        });
        sleep(Duration::from_millis(50)).await;
        assert!(
            challenge_store::lookup(TOKEN).is_some(),
            "token '{TOKEN}' should be in the store before abort"
        );
        handle.abort();
        // Give the runtime time to drop the task and run the scope guard.
        sleep(Duration::from_millis(50)).await;
        assert!(
            challenge_store::lookup(TOKEN).is_none(),
            "token '{TOKEN}' must be removed after future abort"
        );
    }

    /// `tokio::time::timeout` cancels `issue_certificate` while it is blocked
    /// in `set_challenge_ready`.  The scope guard must fire during the drop and
    /// remove the token.
    #[tokio::test]
    async fn cleanup_on_timeout_cancellation() {
        const TOKEN: &str = "tok-timeout";
        let mut order = MockAcmeOrder::with_statuses(vec![]);
        order.authorizations_response = Some(Ok(vec![make_pending_authz(TOKEN)]));
        order.set_challenge_ready_delay_ms = MOCK_LONG_DELAY_MS;
        let account = MockAcmeAccount {
            new_order_result: Mutex::new(Some(Ok(Box::new(order)))),
        };
        let config = make_config();
        let result = tokio::time::timeout(Duration::from_millis(5), issue(&config, &account)).await;
        assert!(
            result.is_err(),
            "timeout must have fired (expected Elapsed)"
        );
        // The drop of the cancelled future runs synchronously as part of the
        // Timeout future's drop when .await returns; no additional sleep needed.
        assert!(
            challenge_store::lookup(TOKEN).is_none(),
            "token '{TOKEN}' must be removed after timeout cancellation"
        );
    }
}
