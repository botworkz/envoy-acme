//! [`CertSink`] that writes PEM files, for servers other than Envoy.
//!
//! ```text
//! <dir>/<name>/current -> 3f1c…            switched when the certificate changes
//! <dir>/<name>/3f1c…/fullchain.pem
//! <dir>/<name>/3f1c…/privkey.pem
//! <dir>/<name>/9a27…/                      the one before
//! ```
//!
//! The two files of a certificate are written to a new directory, and `current` is then switched
//! to it. A reader which opens both through `current` can still get one from either side of the
//! switch, so it should resolve `current` once and open both there, for which the one before is
//! kept, or read them again when `current` changes.
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::atomic_write::write_atomic;
use crate::cert_sink::{CertBundle, CertSink};
use crate::config::PemConfig;
use crate::errors::SinkError;

const CURRENT: &str = "current";
const CHAIN_FILE: &str = "fullchain.pem";
const KEY_FILE: &str = "privkey.pem";

/// Adds what was being done, and to which path, to an I/O error.
fn during(op: &'static str, path: &Path) -> impl FnOnce(io::Error) -> SinkError {
    let path = path.to_path_buf();
    move |source| SinkError::IoContext { op, path, source }
}

/// Writes each certificate as `fullchain.pem` and `privkey.pem`; see the [module docs](self).
pub struct PemSink {
    dir: PathBuf,
    group: Option<u32>,
}

impl PemSink {
    pub fn new(config: &PemConfig) -> Self {
        Self {
            dir: config.dir.clone(),
            group: config.group,
        }
    }

    /// Whether files can be written, and given to the group, so that a wrong setting is found at
    /// startup rather than at the first certificate.
    pub fn probe(&self) -> Result<(), SinkError> {
        fs::create_dir_all(&self.dir).map_err(during("create_dir_all", &self.dir))?;
        let probe =
            tempfile::NamedTempFile::new_in(&self.dir).map_err(during("write", &self.dir))?;
        self.share(probe.path(), 0o600, 0o640)
    }

    /// Gives a path to the group, if there is one, with the mode for that, and else keeps it
    /// private.
    fn share(&self, path: &Path, private: u32, shared: u32) -> Result<(), SinkError> {
        if self.group.is_some() {
            chown(path, None, self.group).map_err(during("chown", path))?;
        }
        let mode = if self.group.is_some() {
            shared
        } else {
            private
        };
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(during("chmod", path))
    }

    /// The directory of a bundle: of its contents, and of the group, so that a change of group
    /// applies without waiting for a renewal.
    fn version(&self, bundle: &CertBundle) -> String {
        let mut digest = Sha256::new();
        for part in [&bundle.cert_pem, &bundle.key_pem] {
            digest.update((part.len() as u64).to_be_bytes());
            digest.update(part);
        }
        digest.update(format!("{:?}", self.group));
        digest.finalize()[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn write_version(
        &self,
        base: &Path,
        version: &str,
        bundle: &CertBundle,
    ) -> Result<(), SinkError> {
        let dir = base.join(version);
        fs::create_dir_all(&dir).map_err(during("create_dir_all", &dir))?;
        self.share(&dir, 0o700, 0o750)?;
        for (name, pem) in [(CHAIN_FILE, &bundle.cert_pem), (KEY_FILE, &bundle.key_pem)] {
            let path = dir.join(name);
            write_atomic(&path, pem, true).map_err(during("write", &path))?;
            self.share(&path, 0o600, 0o640)?;
        }
        Ok(())
    }

    /// Switches `current` to a version. The link is relative, so that it also works where the
    /// directory is mounted elsewhere.
    fn switch(&self, base: &Path, version: &str) -> Result<(), SinkError> {
        let current = base.join(CURRENT);
        let next = base.join(format!(".{CURRENT}.next"));
        match fs::remove_file(&next) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                return Err(during("remove", &next)(e))
            }
            _ => {}
        }
        symlink(version, &next).map_err(during("symlink", &next))?;
        fs::rename(&next, &current).map_err(during("rename", &current))?;
        File::open(base)
            .and_then(|dir| dir.sync_all())
            .map_err(during("sync", base))
    }

    /// Removes the versions other than those to keep, and nothing which is not a version.
    fn remove_old(&self, base: &Path, keep: &[&str]) -> Result<(), SinkError> {
        for entry in fs::read_dir(base).map_err(during("read_dir", base))? {
            let name = entry.map_err(during("read_dir", base))?.file_name();
            let Some(name) = name.to_str() else { continue };
            let is_version = name.len() == 32 && name.bytes().all(|b| b.is_ascii_hexdigit());
            if is_version && !keep.contains(&name) {
                let path = base.join(name);
                fs::remove_dir_all(&path).map_err(during("remove", &path))?;
            }
        }
        Ok(())
    }
}

impl CertSink for PemSink {
    /// Writes the bundle, if it is not what `current` is already: it is published at every tick,
    /// and a reader may reload whenever the link changes.
    fn publish(&self, name: &str, bundle: &CertBundle) -> Result<(), SinkError> {
        let base = self.dir.join(name);
        let version = self.version(bundle);
        let before = fs::read_link(base.join(CURRENT)).ok();
        let before = before.as_deref().and_then(Path::to_str);
        let holds = |file: &str, pem: &[u8]| {
            fs::read(base.join(&version).join(file)).is_ok_and(|found| found == pem)
        };
        if before == Some(version.as_str())
            && holds(CHAIN_FILE, &bundle.cert_pem)
            && holds(KEY_FILE, &bundle.key_pem)
        {
            return Ok(());
        }
        fs::create_dir_all(&base).map_err(during("create_dir_all", &base))?;
        self.share(&base, 0o700, 0o750)?;
        self.write_version(&base, &version, bundle)?;
        self.switch(&base, &version)?;
        self.remove_old(&base, &[&version, before.unwrap_or_default()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn bundle(n: u32) -> CertBundle {
        CertBundle {
            cert_pem: format!("chain {n}").into_bytes(),
            key_pem: format!("key {n}").into_bytes(),
        }
    }

    fn sink(dir: &Path, group: Option<u32>) -> PemSink {
        PemSink::new(&PemConfig {
            dir: dir.to_path_buf(),
            group,
        })
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn entries(dir: &Path) -> usize {
        fs::read_dir(dir).unwrap().count()
    }

    fn assert_current(base: &Path, n: u32) {
        let current = base.join(CURRENT);
        assert_eq!(
            fs::read(current.join(CHAIN_FILE)).unwrap(),
            bundle(n).cert_pem
        );
        assert_eq!(fs::read(current.join(KEY_FILE)).unwrap(), bundle(n).key_pem);
    }

    #[test]
    fn writes_the_files_privately_behind_a_relative_link() {
        let tmp = tempfile::tempdir().unwrap();
        sink(tmp.path(), None)
            .publish("a.test", &bundle(1))
            .unwrap();
        let base = tmp.path().join("a.test");
        assert_current(&base, 1);
        assert!(fs::read_link(base.join(CURRENT)).unwrap().is_relative());
        let current = base.join(CURRENT);
        assert_eq!((mode(&base), mode(&current)), (0o700, 0o700));
        assert_eq!(
            (
                mode(&current.join(CHAIN_FILE)),
                mode(&current.join(KEY_FILE))
            ),
            (0o600, 0o600)
        );
        // The link still works where the directory is found at another path.
        let moved = tmp.path().join("moved");
        fs::rename(&base, &moved).unwrap();
        assert_current(&moved, 1);
    }

    #[test]
    fn writes_only_what_changed() {
        let tmp = tempfile::tempdir().unwrap();
        let (sink, base) = (sink(tmp.path(), None), tmp.path().join("a.test"));
        let link = |base: &Path| fs::symlink_metadata(base.join(CURRENT)).unwrap().ino();
        sink.publish("a.test", &bundle(1)).unwrap();
        let first = link(&base);
        sink.publish("a.test", &bundle(1)).unwrap();
        assert_eq!(link(&base), first);
        sink.publish("a.test", &bundle(2)).unwrap();
        assert_ne!(link(&base), first);
        assert_current(&base, 2);
    }

    #[test]
    fn keeps_the_one_before_and_nothing_older() {
        let tmp = tempfile::tempdir().unwrap();
        let (sink, base) = (sink(tmp.path(), None), tmp.path().join("a.test"));
        sink.publish("a.test", &bundle(1)).unwrap();
        fs::write(base.join("notes"), "").unwrap();
        for n in 2..5 {
            sink.publish("a.test", &bundle(n)).unwrap();
        }
        assert_current(&base, 4);
        assert!(base.join(sink.version(&bundle(3))).exists());
        // The link, two versions, and what is not ours.
        assert_eq!(entries(&base), 4);
    }

    #[test]
    fn mends_what_was_left_or_broken() {
        let tmp = tempfile::tempdir().unwrap();
        let (sink, base) = (sink(tmp.path(), None), tmp.path().join("a.test"));
        // Stopped before switching, with only one of the files written.
        let dir = base.join(sink.version(&bundle(1)));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(CHAIN_FILE), "cha").unwrap();
        symlink("nowhere", base.join(".current.next")).unwrap();
        sink.publish("a.test", &bundle(1)).unwrap();
        assert_current(&base, 1);
        // Removed, or changed, since.
        fs::remove_file(base.join(CURRENT).join(KEY_FILE)).unwrap();
        sink.publish("a.test", &bundle(1)).unwrap();
        assert_current(&base, 1);
        assert_eq!(entries(&base), 2);
    }

    #[test]
    fn shares_with_the_group() {
        let tmp = tempfile::tempdir().unwrap();
        // The only group sure to be allowed is our own.
        let group = fs::metadata(tmp.path()).unwrap().gid();
        let shared = sink(tmp.path(), Some(group));
        sink(tmp.path(), None)
            .publish("a.test", &bundle(1))
            .unwrap();
        shared.probe().unwrap();
        // Applied though the certificate is the same.
        shared.publish("a.test", &bundle(1)).unwrap();
        let base = tmp.path().join("a.test");
        let key = base.join(CURRENT).join(KEY_FILE);
        assert_eq!(
            (mode(&base), mode(&base.join(CURRENT)), mode(&key)),
            (0o750, 0o750, 0o640)
        );
        assert_eq!(fs::metadata(&key).unwrap().gid(), group);
    }

    #[test]
    fn probe_finds_a_directory_it_cannot_make() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("file");
        fs::write(&file, "").unwrap();
        let error = sink(&file.join("pem"), None)
            .probe()
            .unwrap_err()
            .to_string();
        assert!(error.contains("pem"), "{error}");
        sink(&tmp.path().join("new/pem"), None).probe().unwrap();
        assert_eq!(entries(&tmp.path().join("new/pem")), 0);
    }
}
