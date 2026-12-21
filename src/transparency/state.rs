//! The locked directory that remembers the last checkpoint a publisher or witness signed.

use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

use super::{Checkpoint, Error, MAX_NOTE_BYTES, Result};
use crate::fsutil;

const LATEST: &str = "latest.note";

#[derive(Debug)]
pub(super) struct State {
    dir: PathBuf,
    latest: Checkpoint,
    failed: bool,
    _lock: Arc<File>,
}

impl State {
    /// A new directory holding `first`. The parent must exist, the directory must not.
    pub(super) fn create(dir: impl AsRef<Path>, first: Checkpoint) -> Result<Self> {
        let dir = std::path::absolute(dir)?;
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700).create(&dir)?;
        #[cfg(not(unix))]
        fs::create_dir(&dir)?;
        let lock = crate::journal::lock(&dir)?;
        fsutil::write_atomic(&dir, LATEST, &[first.as_str().as_bytes()])?;
        let parent = dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fsutil::sync_dir(parent)?;
        Ok(Self {
            dir,
            latest: first,
            failed: false,
            _lock: lock,
        })
    }

    /// Lock an existing directory and authenticate the saved note.
    pub(super) fn open(
        dir: impl AsRef<Path>,
        authenticate: impl FnOnce(&str) -> Result<Checkpoint>,
    ) -> Result<Self> {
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
        let latest = authenticate(&note)?;
        // A previous replacement may have succeeded before a directory sync failed.
        fsutil::sync_dir(&dir)?;
        Ok(Self {
            dir,
            latest,
            failed: false,
            _lock: lock,
        })
    }

    pub(super) fn latest(&self) -> &Checkpoint {
        &self.latest
    }

    /// Refuse to go on after a save whose outcome is unknown.
    pub(super) fn usable(&self) -> Result<()> {
        if self.failed {
            return Err(Error::PublicationUncertain);
        }
        Ok(())
    }

    /// Replace the saved checkpoint durably.
    pub(super) fn save(&mut self, next: Checkpoint) -> Result<()> {
        // An error after rename leaves the outcome uncertain. Require a fresh open.
        self.failed = true;
        fsutil::write_atomic(&self.dir, LATEST, &[next.as_str().as_bytes()])?;
        self.latest = next;
        self.failed = false;
        Ok(())
    }
}
