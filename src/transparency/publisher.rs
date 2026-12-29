//! Serialize checkpoint publication independently of the journal being audited.

use std::path::Path;

use super::{Checkpoint, Error, Result, Tree, Vkey, state::State, vkey::Signer};
use crate::{Digest, SigningKey};

/// A single writer for a protected directory containing the last signed checkpoint.
///
/// Use one directory per origin and keep it outside journal backups. Never reset
/// state on error. Local locking cannot protect a rolled-back directory or two
/// independent copies of a signing key. Keep the directory stable while open.
///
/// Every checkpoint carries two signatures by the log: Ed25519 and ML-DSA-44, both
/// derived from the one [`SigningKey`]. Give verifiers [`Self::vkeys`].
pub struct Publisher {
    signer: Signer,
    state: State,
}

impl Publisher {
    /// Initialize a new directory with a signed empty checkpoint.
    /// The parent must exist. Use [`Self::open`] for every restart.
    ///
    /// # Errors
    /// Rejects existing directories, invalid origins and storage failures.
    pub fn create(dir: impl AsRef<Path>, origin: &str, key: SigningKey) -> Result<Self> {
        let signer = Signer::new(origin, key)?;
        let empty = Checkpoint::sign(&signer, 0, Digest::of(&[]), now()?)?;
        let state = State::create(dir, empty)?;
        Ok(Self { signer, state })
    }

    /// Acquire exclusive ownership and verify the saved checkpoint.
    ///
    /// # Errors
    /// Fails for missing, corrupt or busy state, or an unexpected key or origin.
    pub fn open(dir: impl AsRef<Path>, origin: &str, key: SigningKey) -> Result<Self> {
        let signer = Signer::new(origin, key)?;
        let state = State::open(dir, |note| Checkpoint::verify(note, &signer.vkeys()))?;
        Ok(Self { signer, state })
    }

    /// The log's vkeys: ML-DSA-44 first, then Ed25519. See [`log_vkeys`](super::log_vkeys).
    #[must_use]
    pub fn vkeys(&self) -> [Vkey; 2] {
        self.signer.vkeys()
    }

    /// Last successfully published checkpoint on this handle.
    #[must_use]
    pub fn latest(&self) -> &Checkpoint {
        self.state.latest()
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
        self.state.usable()?;
        let latest = self.latest();
        if tree.root(latest.size())? != latest.root() {
            return Err(Error::Invalid(
                "tree does not extend the published checkpoint",
            ));
        }
        Ok((tree.size(), tree.root(tree.size())?))
    }

    pub(super) fn publish(&mut self, (size, root): (u64, Digest)) -> Result<Checkpoint> {
        if size == self.latest().size() {
            return Ok(self.latest().clone());
        }
        let next = Checkpoint::sign(&self.signer, size, root, now()?)?;
        self.state.save(next.clone())?;
        Ok(next)
    }
}

/// Seconds since the Unix epoch for a timestamp. Zero would disclaim it.
pub(super) fn now() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs())
        .filter(|seconds| *seconds > 0)
        .ok_or(Error::Journal(crate::Error::Clock))
}
