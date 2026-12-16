//! Serialize checkpoint publication independently of the journal being audited.

use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

use super::{Checkpoint, Error, MAX_NOTE_BYTES, Result, Tree, Vkey, vkey::LogSigner};
use crate::{Digest, SigningKey, fsutil};

const LATEST: &str = "latest.note";

/// A single writer for a protected directory containing the last signed checkpoint.
///
/// Use one directory per origin and keep it outside journal backups. Never reset
/// state on error. Local locking cannot protect a rolled-back directory or two
/// independent copies of a signing key. Keep the directory stable while open.
///
/// Every checkpoint carries two signatures by the log: Ed25519 and ML-DSA-44, both
/// derived from the one [`SigningKey`]. Give verifiers [`Self::vkeys`].
pub struct Publisher {
    dir: PathBuf,
    signer: LogSigner,
    latest: Checkpoint,
    failed: bool,
    _lock: Arc<File>,
}

impl Publisher {
    /// Initialize a new directory with a signed empty checkpoint.
    /// The parent must exist. Use [`Self::open`] for every restart.
    ///
    /// # Errors
    /// Rejects existing directories, invalid origins and storage failures.
    pub fn create(dir: impl AsRef<Path>, origin: &str, key: SigningKey) -> Result<Self> {
        let dir = std::path::absolute(dir)?;
        let signer = LogSigner::new(origin, key)?;
        let latest = Checkpoint::sign(&signer, 0, Digest::of(&[]), now())?;
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700).create(&dir)?;
        #[cfg(not(unix))]
        fs::create_dir(&dir)?;
        let lock = crate::journal::lock(&dir)?;
        fsutil::write_atomic(&dir, LATEST, &[latest.as_str().as_bytes()])?;
        let parent = dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fsutil::sync_dir(parent)?;
        Ok(Self {
            dir,
            signer,
            latest,
            failed: false,
            _lock: lock,
        })
    }

    /// Acquire exclusive ownership and verify the saved checkpoint.
    ///
    /// # Errors
    /// Fails for missing, corrupt or busy state, or an unexpected key or origin.
    pub fn open(dir: impl AsRef<Path>, origin: &str, key: SigningKey) -> Result<Self> {
        let dir = fs::canonicalize(dir)?;
        let path = dir.join(LATEST);
        // An accidental open of an unrelated directory must not create a LOCK there.
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(Error::Invalid("expected a regular latest.note file"));
        }
        let lock = crate::journal::lock(&dir)?;
        let mut note = String::new();
        File::open(path)?
            .take(MAX_NOTE_BYTES as u64 + 1)
            .read_to_string(&mut note)?;
        let signer = LogSigner::new(origin, key)?;
        let latest = Checkpoint::verify(&note, &signer.vkeys())?;
        // A previous replacement may have succeeded before a directory sync failed.
        fsutil::sync_dir(&dir)?;
        Ok(Self {
            dir,
            signer,
            latest,
            failed: false,
            _lock: lock,
        })
    }

    /// The log's vkeys: ML-DSA-44 first, then Ed25519. See [`log_vkeys`](super::log_vkeys).
    #[must_use]
    pub fn vkeys(&self) -> [Vkey; 2] {
        self.signer.vkeys()
    }

    /// Last successfully published checkpoint on this handle.
    #[must_use]
    pub fn latest(&self) -> &Checkpoint {
        &self.latest
    }

    /// Sign and persist the current tree head. Repeating the same head returns
    /// the saved checkpoint. Only hashes are needed to check the prior prefix.
    ///
    /// Validate and durably store external leaves before calling this method.
    /// The publisher cannot check their contents or recover them after a crash.
    /// Use a separate origin and publisher for each log.
    ///
    /// # Errors
    /// Refuses shorter trees, divergent prefixes and failed publication.
    /// Reopen the publisher after a storage failure.
    pub fn checkpoint(&mut self, tree: &Tree) -> Result<Checkpoint> {
        let candidate = self.candidate(tree)?;
        self.publish(candidate)
    }

    // Only the two prefix lookups require access to the applied state.
    pub(super) fn candidate(&self, tree: &Tree) -> Result<(u64, Digest)> {
        if self.failed {
            return Err(Error::PublicationUncertain);
        }
        if tree.root(self.latest.size())? != self.latest.root() {
            return Err(Error::Invalid(
                "tree does not extend the published checkpoint",
            ));
        }
        Ok((tree.size(), tree.root(tree.size())?))
    }

    pub(super) fn publish(&mut self, (size, root): (u64, Digest)) -> Result<Checkpoint> {
        if size == self.latest.size() {
            return Ok(self.latest.clone());
        }
        let next = Checkpoint::sign(&self.signer, size, root, now())?;
        // An error after rename leaves the outcome uncertain. Require a fresh open.
        self.failed = true;
        fsutil::write_atomic(&self.dir, LATEST, &[next.as_str().as_bytes()])?;
        self.latest = next.clone();
        self.failed = false;
        Ok(next)
    }
}

/// Seconds since the Unix epoch for the ML-DSA-44 timestamp; 0 for a clock before 1970.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
