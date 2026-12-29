//! Bytes that name a person, beside an object journal.

use std::fmt;

use object_store::{ObjectStoreExt, path::Path};

use super::store::{Layout, Put};
use crate::{Error, SpoolRef, spool};

const SPOOL: &str = "spool";

/// The spool of an object journal: `<prefix>/spool/<reference>`.
///
/// The same contract as [`Spool`](crate::Spool). In a **versioned** bucket an erased entry
/// survives as an old version: disable versioning for the prefix, or expire noncurrent
/// versions with a lifecycle rule.
pub struct ObjectSpool {
    pub(super) layout: Layout,
    pub(super) read_only: bool,
}

impl fmt::Debug for ObjectSpool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectSpool")
            .field("dir", &self.layout.dir(SPOOL).as_ref())
            .finish_non_exhaustive()
    }
}

impl ObjectSpool {
    fn path(&self, r: &SpoolRef) -> Path {
        self.layout.dir(SPOOL).join(r.file_name())
    }

    /// Stores `bytes` and returns their reference.
    ///
    /// # Errors
    ///
    /// [`Error::ReadOnly`], or [`Error::SpoolInDoubt`] with the entry to erase.
    pub async fn put(&self, bytes: &[u8]) -> Result<SpoolRef, Error> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let salt = spool::salt()?;
        let r = spool::reference(&salt, bytes);
        let mut data = salt.to_vec();
        data.extend_from_slice(bytes);
        match self.layout.create(&self.path(&r), data.into()).await {
            // The salt is new, so an entry that is there already is this one.
            Put::Done | Put::Refused(_) => Ok(r),
            Put::Failed(source) => Err(Error::SpoolInDoubt { entry: r, source }),
        }
    }

    /// The bytes of an entry, or `None` when it was erased or never existed.
    ///
    /// # Errors
    ///
    /// [`Error::SpoolCorrupt`], [`Error::Store`].
    pub async fn get(&self, r: &SpoolRef) -> Result<Option<Vec<u8>>, Error> {
        match self.layout.fetch(&self.path(r)).await? {
            Some(data) => spool::open_entry(r, data).map(Some),
            None => Ok(None),
        }
    }

    /// Erases an entry and confirms it is gone. Returns whether it existed.
    ///
    /// # Errors
    ///
    /// [`Error::ReadOnly`], [`Error::Store`].
    pub async fn erase(&self, r: &SpoolRef) -> Result<bool, Error> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let path = self.path(r);
        let existed = match self.layout.store.head(&path).await {
            Ok(_) => true,
            Err(object_store::Error::NotFound { .. }) => false,
            Err(e) => return Err(Error::Store(e)),
        };
        match self.layout.store.delete(&path).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => {}
            Err(e) => return Err(Error::Store(e)),
        }
        match self.layout.store.head(&path).await {
            Err(object_store::Error::NotFound { .. }) => Ok(existed),
            Ok(_) => Err(Error::Unsupported(
                "deleting objects (the entry is still there)",
            )),
            Err(e) => Err(Error::Store(e)),
        }
    }
}
