//! Owner-only files, atomic writes and directory syncs.

#[cfg(unix)]
use std::fs::File;
use std::{
    fs::{self, OpenOptions},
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

fn temp_path(dir: &Path) -> io::Result<PathBuf> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let mut name = TEMP_PREFIX.as_bytes().to_vec();
    crate::digest::push_hex(&mut name, &random);
    Ok(dir.join(String::from_utf8_lossy(&name).as_ref()))
}

/// Writes `parts` to `dir/name` through a synced temporary file and a rename, then syncs
/// `dir`. The temporary file never outlives the call.
pub(crate) fn write_atomic(dir: &Path, name: &str, parts: &[&[u8]]) -> io::Result<()> {
    replace(dir, name, parts, true)
}

/// Like [`write_atomic`], without syncing: for hints a crash may lose or leave stale.
#[cfg(feature = "raft")]
pub(crate) fn write_replace(dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    replace(dir, name, &[data], false)
}

fn replace(dir: &Path, name: &str, parts: &[&[u8]], durable: bool) -> io::Result<()> {
    let temp = temp_path(dir)?;
    let result = (|| {
        let mut file = private().write(true).create_new(true).open(&temp)?;
        for part in parts {
            file.write_all(part)?;
        }
        if durable {
            file.sync_all()?;
        }
        fs::rename(&temp, dir.join(name))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result?;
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
        if entry.file_name().to_string_lossy().starts_with(TEMP_PREFIX) {
            fs::remove_file(entry.path())?;
            removed = true;
        }
    }
    if removed {
        sync_dir(dir)?;
    }
    Ok(())
}
