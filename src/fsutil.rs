//! Owner-only files, atomic writes and directory syncs.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

/// Creates `dir` and missing parents, owner-only on Unix. Existing directories are kept.
pub(crate) fn create_dir_all(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// Open options that create files owner-only on Unix.
pub(crate) fn private() -> OpenOptions {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

/// Makes a directory's entries durable. A no-op where directories cannot be synced.
#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

const TEMP_PREFIX: &str = ".tmp-";
const TEMP_BYTES: usize = 8;

/// Own only a name that this writer created, until it is published.
pub(crate) struct TempPath {
    path: PathBuf,
    published: bool,
}

impl TempPath {
    pub(crate) fn create(dir: &Path) -> io::Result<(Self, File)> {
        let mut random = [0u8; TEMP_BYTES];
        getrandom::fill(&mut random).map_err(io::Error::other)?;
        Self::create_with(dir, random)
    }

    fn create_with(dir: &Path, random: [u8; TEMP_BYTES]) -> io::Result<(Self, File)> {
        let mut name = TEMP_PREFIX.as_bytes().to_vec();
        crate::digest::push_hex(&mut name, &random);
        let path = dir.join(String::from_utf8_lossy(&name).as_ref());
        let file = private()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        Ok((
            Self {
                path,
                published: false,
            },
            file,
        ))
    }

    pub(crate) fn publish(mut self, target: &Path) -> io::Result<()> {
        fs::rename(&self.path, target)?;
        self.published = true;
        Ok(())
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn reserved_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .and_then(|s| s.strip_prefix(TEMP_PREFIX))
        .is_some_and(|suffix| {
            suffix.len() == TEMP_BYTES * 2
                && suffix
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Writes `parts` to `dir/name` through a synced temporary file and a rename, then syncs
/// `dir`. An aborted write cleans up its own candidate on drop.
pub(crate) fn write_atomic(dir: &Path, name: &str, parts: &[&[u8]]) -> io::Result<()> {
    replace(dir, name, parts, true)
}

/// Like [`write_atomic`], without syncing: for hints a crash may lose or leave stale.
#[cfg(feature = "raft")]
pub(crate) fn write_replace(dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    replace(dir, name, &[data], false)
}

fn replace(dir: &Path, name: &str, parts: &[&[u8]], durable: bool) -> io::Result<()> {
    let (temp, mut file) = TempPath::create(dir)?;
    for part in parts {
        file.write_all(part)?;
    }
    if durable {
        file.sync_all()?;
    }
    drop(file);
    temp.publish(&dir.join(name))?;
    if durable { sync_dir(dir) } else { Ok(()) }
}

/// Removes temporary files a crash left in `dir`; they may hold bytes an erase removed.
pub(crate) fn remove_temp_files(dir: &Path) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut removed = false;
    for entry in entries {
        let entry = entry?;
        if reserved_name(&entry.file_name()) && entry.file_type()?.is_file() {
            fs::remove_file(entry.path())?;
            removed = true;
        }
    }
    if removed {
        sync_dir(dir)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_create_collision_preserves_the_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("live");
        fs::write(&target, b"live").unwrap();
        let candidate = dir.path().join(".tmp-aaaaaaaaaaaaaaaa");
        fs::write(&candidate, b"prior").unwrap();
        let attempt = TempPath::create_with(dir.path(), [0xaa; TEMP_BYTES]);
        assert!(matches!(attempt, Err(e) if e.kind()==io::ErrorKind::AlreadyExists));
        assert_eq!(fs::read(candidate).unwrap(), b"prior");
        assert_eq!(fs::read(target).unwrap(), b"live");
    }

    #[test]
    fn aborted_publication_cleans_only_the_candidate() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("live");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("held"), b"keep").unwrap();
        assert!(write_atomic(dir.path(), "live", &[b"data"]).is_err());
        assert_eq!(fs::read(target.join("held")).unwrap(), b"keep");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        let (temp, file) = TempPath::create(dir.path()).unwrap();
        let path = temp.path.clone();
        assert!(reserved_name(path.file_name().unwrap()));
        drop(file);
        drop(temp);
        assert!(!path.exists());
    }
}
