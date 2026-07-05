//! Advisory single-writer lock on `state_dir`.
//!
//! Enforces the "single instance per `state_dir`" contract documented in
//! the README. A second process attempting to acquire the lock fails
//! immediately at bootstrap with an error naming the holding PID — rather
//! than silently racing on `cert.pem`, `key.pem`, `account.json`, and
//! `backoff.json`.
//!
//! The lock is a non-blocking `flock(LOCK_EX)` on `state_dir/.lock`. The
//! file is kept open for the lifetime of `StateLock`; the kernel releases
//! the flock when the fd closes — including on `kill -9` — so no manual
//! cleanup is needed for stale lockfiles.
//!
//! The lockfile content (`pid=...\nstarted_at=...\n`) is best-effort
//! debugging aid: it is read back into the contention error message so an
//! operator sees *which* PID is holding the lock without having to
//! `cat state_dir/.lock` separately.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::errors::RuntimeError;

#[derive(Debug)]
pub(crate) struct StateLock {
    // Keep the File alive; dropping it releases the flock.
    _file: File,
}

impl StateLock {
    /// Acquire an exclusive non-blocking flock on `state_dir/.lock`.
    /// Writes `pid={pid}\nstarted_at={unix_ts}\n` into the lockfile.
    /// On contention, returns an Err whose message includes the
    /// existing lockfile contents (best-effort).
    pub(crate) fn acquire(state_dir: &Path) -> Result<Self, RuntimeError> {
        std::fs::create_dir_all(state_dir).map_err(|source| RuntimeError::LockAcquisition {
            op: "create_dir_all",
            path: state_dir.to_path_buf(),
            source,
        })?;
        let lock_path = state_dir.join(".lock");

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|source| RuntimeError::LockAcquisition {
                op: "open",
                path: lock_path.clone(),
                source,
            })?;

        // rustix::fs::flock with LOCK_EX | LOCK_NB
        use rustix::fs::{flock, FlockOperation};
        flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|errno| {
            let existing = std::fs::read_to_string(&lock_path)
                .unwrap_or_else(|_| "<unreadable>".to_string());
            RuntimeError::LockAcquisition {
                op: "flock",
                path: lock_path.clone(),
                source: std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    format!(
                        "state_dir {state_dir:?} is locked by another process; existing lockfile contents: {existing}; errno: {errno}",
                    ),
                ),
            }
        })?;

        // Lock acquired. Write our identity. Truncate first so a stale longer
        // string from a previous holder doesn't get partially overwritten.
        file.set_len(0)
            .map_err(|source| RuntimeError::LockAcquisition {
                op: "set_len",
                path: lock_path.clone(),
                source,
            })?;
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        writeln!(&file, "pid={}", std::process::id()).map_err(|source| {
            RuntimeError::LockAcquisition {
                op: "write",
                path: lock_path.clone(),
                source,
            }
        })?;
        writeln!(&file, "started_at={ts}").map_err(|source| RuntimeError::LockAcquisition {
            op: "write",
            path: lock_path.clone(),
            source,
        })?;
        file.sync_all()
            .map_err(|source| RuntimeError::LockAcquisition {
                op: "sync_all",
                path: lock_path.clone(),
                source,
            })?;

        Ok(Self { _file: file })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn acquire_succeeds_on_fresh_dir() {
        let dir = tempdir().unwrap();
        let lock = StateLock::acquire(dir.path());
        assert!(lock.is_ok(), "expected Ok, got {lock:?}");

        let contents = std::fs::read_to_string(dir.path().join(".lock")).unwrap();
        assert!(
            contents.contains("pid="),
            "lockfile missing pid=: {contents:?}"
        );
        assert!(
            contents.contains("started_at="),
            "lockfile missing started_at=: {contents:?}"
        );
    }

    #[test]
    fn second_acquire_fails_while_first_held() {
        let dir = tempdir().unwrap();
        let _first = StateLock::acquire(dir.path()).expect("first acquire should succeed");

        let second = StateLock::acquire(dir.path());
        assert!(second.is_err(), "expected Err on second acquire");
        let err = second.unwrap_err();
        match &err {
            RuntimeError::LockAcquisition { op, source, .. } => {
                assert_eq!(*op, "flock");
                assert_eq!(source.kind(), std::io::ErrorKind::WouldBlock);
            }
            other => panic!("expected LockAcquisition, got {other:?}"),
        }
        let msg = err.to_string();
        assert!(
            msg.contains("locked by another process"),
            "error should mention lock contention: {msg:?}"
        );
        assert!(
            msg.contains(&format!("pid={}", std::process::id())),
            "error should include the holding PID: {msg:?}"
        );
    }

    #[test]
    fn acquire_succeeds_after_first_dropped() {
        let dir = tempdir().unwrap();
        {
            let _first = StateLock::acquire(dir.path()).expect("first acquire should succeed");
        }
        // _first is dropped here; flock is released.
        let second = StateLock::acquire(dir.path());
        assert!(
            second.is_ok(),
            "expected Ok after first lock dropped, got {second:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn acquire_returns_open_context_on_readonly_state_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let state_dir = dir.path().to_path_buf();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o500)).unwrap();

        let err = StateLock::acquire(&state_dir).unwrap_err();
        match err {
            RuntimeError::LockAcquisition { op, path, source } => {
                assert_eq!(op, "open", "expected op=open, got op={op}");
                assert_eq!(path, state_dir.join(".lock"));
                assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
            }
            other => panic!("expected LockAcquisition, got {other:?}"),
        }

        // Restore perms so tempdir cleanup succeeds.
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}
