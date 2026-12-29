//! Bytes that name a person, beside the journal, until their purpose ends.

use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
    str::FromStr,
};

use sha2::{Digest as _, Sha256};

use crate::{
    Error,
    digest::{fmt_hex, parse_hex32, push_hex, serde_via_str},
    fsutil,
};

pub(crate) const SALT: usize = 32;

/// A reference to a spool entry: what a record holds in place of personal bytes.
///
/// It is the SHA-256 of 32 random bytes of salt followed by the entry, so it says nothing
/// about the bytes once the entry and its salt are erased, and equal bytes put twice get
/// different references. Its text form is 64 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SpoolRef([u8; 32]);

impl SpoolRef {
    pub(crate) fn file_name(&self) -> String {
        let mut name = Vec::with_capacity(64);
        push_hex(&mut name, &self.0);
        String::from_utf8_lossy(&name).into_owned()
    }
}

impl fmt::Display for SpoolRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0, f)
    }
}

impl fmt::Debug for SpoolRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpoolRef({self})")
    }
}

impl FromStr for SpoolRef {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_hex32(s.as_bytes())
            .map(SpoolRef)
            .ok_or(Error::Parse("spool reference (64 lowercase hex digits)"))
    }
}

serde_via_str!(SpoolRef);

/// Fresh random salt for a new entry.
pub(crate) fn salt() -> Result<[u8; SALT], Error> {
    let mut salt = [0u8; SALT];
    getrandom::fill(&mut salt).map_err(|e| Error::from(io::Error::other(e)))?;
    Ok(salt)
}

/// Checks stored `salt ‖ bytes` against its reference and returns the bytes.
pub(crate) fn open_entry(r: &SpoolRef, mut data: Vec<u8>) -> Result<Vec<u8>, Error> {
    if data.len() < SALT || reference(&data[..SALT], &data[SALT..]) != *r {
        return Err(Error::SpoolCorrupt(*r));
    }
    Ok(data.split_off(SALT))
}

pub(crate) fn reference(salt: &[u8], bytes: &[u8]) -> SpoolRef {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(bytes);
    SpoolRef(hasher.finalize().into())
}

/// The spool of a journal: `put` personal bytes, keep the [`SpoolRef`] in the record,
/// `erase` when the purpose ends. The journal still verifies after an erase.
///
/// ```
/// # fn main() -> Result<(), factlog::Error> {
/// # let dir = tempfile::tempdir()?;
/// use factlog::{Fact, Journal};
///
/// let mut journal = Journal::create(dir.path())?;
/// let person = journal.spool().put(b"Ada Lovelace, ada@example.org")?;
/// journal.append(Fact::new("contact.added", person.to_string()))?;
///
/// assert!(journal.spool().get(&person)?.is_some());
/// journal.spool().erase(&person)?;
/// assert_eq!(journal.spool().get(&person)?, None);
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct Spool {
    /// `None` for a journal opened from bytes without a spool: no entries, no writes.
    dir: Option<PathBuf>,
    read_only: bool,
}

impl Spool {
    pub(crate) fn new(dir: Option<PathBuf>, read_only: bool) -> Spool {
        Spool { dir, read_only }
    }

    /// The directory that holds the entries; `None` for a journal opened from bytes without
    /// one.
    #[must_use]
    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// The directory, if this spool may write.
    fn writable(&self) -> Result<&Path, Error> {
        match &self.dir {
            Some(dir) if !self.read_only => Ok(dir),
            _ => Err(Error::ReadOnly),
        }
    }

    /// Stores `bytes` durably and returns their reference.
    ///
    /// # Errors
    ///
    /// [`Error::ReadOnly`] or [`Error::Io`].
    pub fn put(&self, bytes: &[u8]) -> Result<SpoolRef, Error> {
        let dir = self.writable()?;
        let salt = salt()?;
        let r = reference(&salt, bytes);
        fsutil::create_dir_all(dir).map_err(Error::io(dir))?;
        fsutil::write_atomic(dir, &r.file_name(), &[&salt, bytes]).map_err(Error::io(dir))?;
        Ok(r)
    }

    /// The bytes of an entry, or `None` when it was erased or never existed.
    ///
    /// # Errors
    ///
    /// [`Error::SpoolCorrupt`] when the stored bytes do not match the reference, or
    /// [`Error::Io`].
    pub fn get(&self, r: &SpoolRef) -> Result<Option<Vec<u8>>, Error> {
        let Some(dir) = &self.dir else {
            return Ok(None);
        };
        let path = dir.join(r.file_name());
        let data = match fs::read(&path) {
            Ok(data) => data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::io(path)(e)),
        };
        open_entry(r, data).map(Some)
    }

    /// Erases an entry durably. Returns whether it existed.
    ///
    /// factlog erases its own copy. Copies outside it (backups, filesystem snapshots,
    /// folded state that held the bytes instead of the reference) are the operator's.
    ///
    /// # Errors
    ///
    /// [`Error::ReadOnly`] or [`Error::Io`].
    pub fn erase(&self, r: &SpoolRef) -> Result<bool, Error> {
        let dir = self.writable()?;
        let path = dir.join(r.file_name());
        let existed = match fs::remove_file(&path) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(Error::io(path)(e)),
        };
        // Also when it is gone already: the erase that removed it may have failed here.
        match fsutil::sync_dir(dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            result => result.map(|()| existed).map_err(Error::io(dir)),
        }
    }
}
