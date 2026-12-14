//! Per-domain backoff for the ACME renewal loop.
//!
//! ## Error classification
//!
//! `classify_acme_error` inspects an [`AcmeError`] and returns an
//! [`ErrorClass`]:
//!
//! - [`ErrorClass::RateLimited`] — the ACME server returned a problem
//!   document whose `type` ends with `rateLimited`
//!   (`urn:ietf:params:acme:error:rateLimited`), or whose embedded HTTP
//!   status is 429.  These trigger exponential back-off.
//!
//! - [`ErrorClass::Transient`] — any other protocol error (network hiccup,
//!   bad-nonce retry exhausted, etc.).  The caller can retry
//!   on the next ordinary tick without a long back-off.
//!
//! - [`ErrorClass::Permanent`] — bug-class errors that retrying will not fix
//!   (e.g. `malformed`, key-generation failure, sink I/O error).  The tick
//!   logs at `error!` level and returns the error to the caller.
//!
//! - [`ErrorClass::RecoveryRequired`] — operator-action-required errors that
//!   retrying will not fix (e.g. `accountDoesNotExist`, `unauthorized`).
//!   The tick logs at `error!` level (rate-limited to once per 60 s) and
//!   returns the error to the caller.
//!
//! ## Attempts
//!
//! The class of an error doesn't say how far the attempt got, which is what
//! counts: CAs limit how many validations can fail, and how many certificates
//! are issued (Let's Encrypt: 5 failed validations of a name an hour, and 5
//! certificates for the same names a week).  So just before the CA is told to
//! validate, [`Attempt::begin`] saves a longer back-off, which only a
//! certificate clears.  It is there whatever happens next: an error of any
//! class, a timeout, or a crash.  An attempt which fails before that is made
//! again at the next tick.
//!
//! **Limitation**: `instant-acme` wraps every non-2xx response body as a
//! `Problem` document.  If the ACME server returns HTTP 429 *without* a
//! valid JSON problem body, `instant-acme` will produce a JSON parse error
//! (`AcmeError::Protocol(Error::Json(…))`) rather than `Error::Api(…)`.  In
//! that uncommon case this classifier returns `Transient` rather than
//! `RateLimited`.  Real Let's Encrypt always sends a valid problem document
//! on 429, so this is not expected to matter in practice.
//!
//! ## Backoff schedule
//!
//! Base delay: 60 s if rate-limited, 15 min for an attempt which had begun, which makes
//! at most 4 attempts in the first hour.  Multiplier: 2× per consecutive
//! failure.  Cap: 24 h.
//! ±20 % jitter applied to each computed delay (random, using
//! `rand::thread_rng`; across restarts is fine for a back-off).
//!
//! State is serialised to `backoff.json` in the domain's `state_dir` so
//! that `next_retry_at` is respected across process restarts.  It is for the
//! names and the directory it was saved for: when those change, it is ignored.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::errors::AcmeError;

/// How an [`AcmeError`] should be classified for retry scheduling.
#[derive(Debug, PartialEq, Eq)]
pub enum ErrorClass {
    /// ACME rate-limit; triggers exponential back-off.
    RateLimited,
    /// Transient error; retry on the next ordinary tick.
    Transient,
    /// Permanent bug-class error that won't be resolved by retrying
    /// (e.g. `malformed`, key-generation failure, sink I/O error).
    Permanent,
    /// Operator action required; retrying produces the same error every tick
    /// (e.g. `accountDoesNotExist`, `unauthorized`).
    RecoveryRequired,
}

/// Inspect `e` and return the appropriate [`ErrorClass`].
pub fn classify_acme_error(e: &AcmeError) -> ErrorClass {
    match e {
        AcmeError::Protocol(inner) => classify_protocol_error(inner),
        AcmeError::Sink(_) | AcmeError::Io(_) | AcmeError::CertGen(_) => ErrorClass::Permanent,
        // JSON parse, missing challenge: transient enough to retry next tick
        // without a long delay.
        _ => ErrorClass::Transient,
    }
}

fn classify_protocol_error(e: &instant_acme::Error) -> ErrorClass {
    match e {
        instant_acme::Error::Api(problem) => classify_problem(problem),
        // Hyper / HTTP transport errors → transient.
        _ => ErrorClass::Transient,
    }
}

fn classify_problem(p: &instant_acme::Problem) -> ErrorClass {
    // RFC 8555 §6.7 uses urn:ietf:params:acme:error:rateLimited.
    // Check both exact match and suffix to be forward-compatible.
    if let Some(t) = &p.r#type {
        if t.ends_with("rateLimited") {
            return ErrorClass::RateLimited;
        }
        // Operator-action-required: the local account.json references an
        // account the server no longer recognises, or domain validation was
        // revoked.  Retrying produces the same error every tick.
        if t.ends_with("accountDoesNotExist") || t.ends_with("unauthorized") {
            return ErrorClass::RecoveryRequired;
        }
        // Bug-class: malformed request shape.  Retrying won't fix it.
        if t.ends_with("malformed") {
            return ErrorClass::Permanent;
        }
    }
    // Some servers embed the HTTP status directly in the problem document.
    if p.status == Some(429) {
        return ErrorClass::RateLimited;
    }
    ErrorClass::Transient
}

/// The first delay after a rate limit.
pub const RATE_LIMITED_DELAY_SECS: i64 = 60;
/// The first delay after an attempt which had begun.
pub const BEGUN_DELAY_SECS: i64 = 15 * 60;
const MAX_DELAY_SECS: i64 = 24 * 60 * 60; // 24 h
const JITTER_FRACTION: f64 = 0.20; // ±20 %

/// Compute the Unix timestamp at which the next retry is allowed.
///
/// - `now_unix`: current time (Unix seconds).
/// - `consecutive`: 0-based failure index (0 → first failure, 1 → second, …).
///
/// - `base`: the delay after the first failure (seconds).
///
/// Returns `now_unix + delay` where `delay = min(base * 2^consecutive, 86400)`,
/// with ±20 % random jitter.
pub fn compute_next_retry_at(now_unix: i64, consecutive: u32, base: i64) -> i64 {
    // Saturate the exponent so we don't overflow.
    let exp = consecutive.min(20);
    let delay = base
        .saturating_mul(1i64.checked_shl(exp).unwrap_or(i64::MAX))
        .min(MAX_DELAY_SECS);

    let jitter_max = ((delay as f64) * JITTER_FRACTION) as i64;
    let jitter: i64 = if jitter_max > 0 {
        rand::thread_rng().gen_range(-jitter_max..=jitter_max)
    } else {
        // jitter_max == 0 is unreachable from the public API: every base is
        // at least 60 and JITTER_FRACTION = 0.20, so jitter_max is always >= 12. Kept as defensive
        // code; not exercised by tests.
        0
    };

    now_unix.saturating_add((delay + jitter).max(1))
}

/// Identifies what is asked for: which names, of which directory.
pub fn order_id(directory_uri: &str, domains: &[String]) -> String {
    let mut names = domains.to_vec();
    names.sort_unstable();
    super::sha256_hex(format!("{directory_uri}\n{}", names.join("\n")).as_bytes())
}

/// Per-domain backoff state, persisted to `backoff.json`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct BackoffState {
    /// How many consecutive failures which back off have occurred.
    pub consecutive_failures: u32,
    /// Unix timestamp before which issuance must not be attempted again.
    /// `None` means no active backoff.
    pub next_retry_at: Option<i64>,
    /// What was asked for, as [`order_id`] has it.
    #[serde(default)]
    pub order: String,
}

impl BackoffState {
    /// Returns `true` if the domain is currently in its back-off window.
    pub fn is_blocked(&self, now_unix: i64) -> bool {
        // Further ahead than any delay: the clock was wrong when it was saved, or is now.
        let max = MAX_DELAY_SECS + (MAX_DELAY_SECS as f64 * JITTER_FRACTION) as i64;
        self.next_retry_at
            .is_some_and(|t| now_unix < t && t.saturating_sub(now_unix) <= max)
    }

    /// The state after one more failure, `base` being the delay after a first one.
    pub fn after_failure(&self, now_unix: i64, base: i64, order: &str) -> Self {
        Self {
            consecutive_failures: self.consecutive_failures.saturating_add(1),
            next_retry_at: Some(compute_next_retry_at(
                now_unix,
                self.consecutive_failures,
                base,
            )),
            order: order.to_string(),
        }
    }

    /// Clear the back-off state after a successful issuance.
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

/// One attempt at a certificate; see the [module docs](self).
pub struct Attempt {
    state_dir: PathBuf,
    failed: BackoffState,
    begun: AtomicBool,
}

impl Attempt {
    /// `failed` is the state to be in unless it succeeds, once it has begun.
    pub fn new(state_dir: &Path, failed: BackoffState) -> Self {
        Self {
            state_dir: state_dir.to_path_buf(),
            failed,
            begun: AtomicBool::new(false),
        }
    }

    /// To be called before the CA is asked for anything which it limits.  Nothing must be asked
    /// if this fails, as the next attempt would then not wait.
    pub async fn begin(&self) -> Result<(), AcmeError> {
        if !self.has_begun() {
            super::persist_backoff(&self.state_dir, &self.failed).await?;
            self.begun.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    pub fn has_begun(&self) -> bool {
        self.begun.load(Ordering::Relaxed)
    }

    /// The state to be in, if it has begun and not succeeded.
    pub fn failed(&self) -> &BackoffState {
        &self.failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_rate_limited_error() -> AcmeError {
        let problem: instant_acme::Problem = serde_json::from_value(serde_json::json!({
            "type": "urn:ietf:params:acme:error:rateLimited",
            "detail": "too many requests",
            "status": 429
        }))
        .unwrap();
        AcmeError::Protocol(instant_acme::Error::Api(problem))
    }

    fn make_bad_nonce_error() -> AcmeError {
        let problem: instant_acme::Problem = serde_json::from_value(serde_json::json!({
            "type": "urn:ietf:params:acme:error:badNonce",
            "detail": "nonce stale"
        }))
        .unwrap();
        AcmeError::Protocol(instant_acme::Error::Api(problem))
    }

    #[test]
    fn classify_rate_limited_urn() {
        assert_eq!(
            classify_acme_error(&make_rate_limited_error()),
            ErrorClass::RateLimited,
        );
    }

    #[test]
    fn classify_rate_limited_via_status_only() {
        let problem: instant_acme::Problem = serde_json::from_value(serde_json::json!({
            "status": 429
        }))
        .unwrap();
        let e = AcmeError::Protocol(instant_acme::Error::Api(problem));
        assert_eq!(classify_acme_error(&e), ErrorClass::RateLimited);
    }

    #[test]
    fn classify_other_problem_is_transient() {
        assert_eq!(
            classify_acme_error(&make_bad_nonce_error()),
            ErrorClass::Transient,
        );
    }

    #[test]
    fn classify_account_does_not_exist_is_recovery_required() {
        let problem: instant_acme::Problem = serde_json::from_value(serde_json::json!({
            "type": "urn:ietf:params:acme:error:accountDoesNotExist",
            "detail": "account not found"
        }))
        .unwrap();
        let e = AcmeError::Protocol(instant_acme::Error::Api(problem));
        assert_eq!(classify_acme_error(&e), ErrorClass::RecoveryRequired);
    }

    #[test]
    fn classify_unauthorized_is_recovery_required() {
        let problem: instant_acme::Problem = serde_json::from_value(serde_json::json!({
            "type": "urn:ietf:params:acme:error:unauthorized",
            "detail": "not authorized for domain"
        }))
        .unwrap();
        let e = AcmeError::Protocol(instant_acme::Error::Api(problem));
        assert_eq!(classify_acme_error(&e), ErrorClass::RecoveryRequired);
    }

    #[test]
    fn classify_malformed_is_permanent() {
        let problem: instant_acme::Problem = serde_json::from_value(serde_json::json!({
            "type": "urn:ietf:params:acme:error:malformed",
            "detail": "request was malformed"
        }))
        .unwrap();
        let e = AcmeError::Protocol(instant_acme::Error::Api(problem));
        assert_eq!(classify_acme_error(&e), ErrorClass::Permanent);
    }

    #[test]
    fn classify_bad_nonce_stays_transient() {
        assert_eq!(
            classify_acme_error(&make_bad_nonce_error()),
            ErrorClass::Transient,
        );
    }

    #[test]
    fn classify_io_error_is_permanent() {
        let e = AcmeError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        ));
        assert_eq!(classify_acme_error(&e), ErrorClass::Permanent);
    }

    #[test]
    fn backoff_state_is_blocked() {
        let s = BackoffState::default();
        assert!(!s.is_blocked(1000));
        let s = s.after_failure(1000, RATE_LIMITED_DELAY_SECS, "");
        assert!(s.next_retry_at.unwrap() > 1000);
        assert!(s.is_blocked(1001));
        assert!(!s.is_blocked(s.next_retry_at.unwrap() + 1));
    }

    #[test]
    fn backoff_clear_resets_state() {
        let mut s = BackoffState::default().after_failure(1000, RATE_LIMITED_DELAY_SECS, "");
        s.clear();
        assert_eq!(s, BackoffState::default());
    }

    #[test]
    fn a_wait_longer_than_any_delay_is_ignored() {
        // Saved while the clock was 30 days ahead.
        let state = BackoffState::default().after_failure(30 * 86_400, BEGUN_DELAY_SECS, "");
        assert!(!state.is_blocked(0));
        assert!(state.is_blocked(30 * 86_400));
    }

    #[test]
    fn order_id_is_of_the_names_and_the_directory() {
        let names = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
        let id = order_id("https://a", &names(&["a.test", "b.test"]));
        assert_eq!(id, order_id("https://a", &names(&["b.test", "a.test"])));
        assert_ne!(id, order_id("https://a", &names(&["a.test"])));
        assert_ne!(id, order_id("https://b", &names(&["a.test", "b.test"])));
    }

    #[tokio::test]
    async fn an_attempt_begins_only_if_that_can_be_saved() {
        let tmp = tempfile::tempdir().unwrap();
        let failed = BackoffState::default().after_failure(0, BEGUN_DELAY_SECS, "id");
        // A file can't be written over a directory with something in it.
        let unwritable = tmp.path().join("unwritable");
        std::fs::create_dir_all(unwritable.join(super::super::BACKOFF_FILE).join("full")).unwrap();
        let attempt = Attempt::new(&unwritable, failed.clone());
        assert!(attempt.begin().await.is_err());
        assert!(!attempt.has_begun());

        let attempt = Attempt::new(tmp.path(), failed.clone());
        attempt.begin().await.unwrap();
        assert!(attempt.has_begun());
        assert_eq!(super::super::load_backoff(tmp.path()).await, failed);
    }

    #[test]
    fn begun_attempts_stay_below_the_cas_hourly_limit() {
        // Each delay as short as the jitter makes it.
        for _ in 0..100 {
            let (mut state, mut now, mut attempts) = (BackoffState::default(), 0, 0);
            while now < 3600 {
                attempts += 1;
                state = state.after_failure(now, BEGUN_DELAY_SECS, "");
                now = state.next_retry_at.unwrap();
            }
            assert!(attempts <= 4, "{attempts} attempts in an hour");
        }
    }
}
