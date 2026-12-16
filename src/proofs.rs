//! Offline proof exchange for the CLI.

use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    process::ExitCode,
};

use factlog::{
    Journal, MAX_LINE_BYTES,
    transparency::{
        Checkpoint, Error, MAX_NOTE_BYTES, MAX_PROOF_BYTES, Publisher, Vkey, log_vkeys, proof_note,
    },
};

pub(super) const HELP: &str = "
Transparency commands (use journal directories and exact record lines with LF)
  vkey ORIGIN < SECRET_KEY_FILE
  checkpoint DIR ORIGIN EXPECTED_HEAD STATE_DIR [--init] < SECRET_KEY_FILE
  prove record DIR SEQ
  prove detached DIR SEQ TRUST NOTE
  prove consistency DIR OLD_SIZE NEW_SIZE
  verify-checkpoint TRUST NOTE [POLICY]
  verify-proof TRUST SEQ LINE PROOF [POLICY]
  verify-consistency TRUST OLD_NOTE NEW_NOTE PROOF [POLICY]

vkey     print the log's ML-DSA-44 vkey, then its Ed25519 vkey
TRUST    a file of the log's vkeys, one per line; every one must have signed.
         Keep only the ML-DSA-44 line unless a verifier cannot check it.
POLICY   --quorum N WITNESS_FILE, a file of witness vkeys, one per line
verify-proof names the fields of a record that differs from the logged one.";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Trust files hold a few vkeys of at most 1.8 KB each.
const MAX_TRUST_BYTES: usize = 64 * 1024;

pub(super) fn run(cmd: &str, args: &[OsString], out: &mut impl Write) -> io::Result<ExitCode> {
    let strings = args
        .iter()
        .map(|arg| arg.to_str())
        .collect::<Option<Vec<_>>>();
    let Some(args) = strings else {
        return Ok(super::usage());
    };
    match execute(cmd, &args, out) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(e) => {
            writeln!(io::stderr(), "factlog: {}", super::escape(&e.to_string()))?;
            if e.downcast_ref::<factlog::Error>()
                .is_some_and(factlog::Error::is_integrity)
                || matches!(
                    e.downcast_ref::<Error>(),
                    Some(Error::Invalid(_) | Error::Altered { .. })
                )
                || e.downcast_ref::<serde_json::Error>()
                    .is_some_and(|err| !err.is_io())
            {
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::from(2))
        }
    }
}

fn bounded(path: &str, max: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(Error::Invalid("oversized proof, note, line or key file").into());
    }
    Ok(bytes)
}

fn text(path: &str, max: usize) -> Result<String> {
    String::from_utf8(bounded(path, max)?).map_err(|_| Error::Invalid("invalid UTF-8").into())
}

/// The vkeys of a file, one per line; blank lines and `#` comments are skipped.
fn vkeys(path: &str) -> Result<Vec<Vkey>> {
    let keys = text(path, MAX_TRUST_BYTES)?
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::parse)
        .collect::<std::result::Result<Vec<Vkey>, _>>()?;
    if keys.is_empty() {
        return Err(Error::Invalid("no vkeys in the key file").into());
    }
    Ok(keys)
}

fn authenticate(note: &str, trust: &[Vkey], policy: &[&str]) -> Result<Checkpoint> {
    match policy {
        [] => Ok(Checkpoint::verify(note, trust)?),
        ["--quorum", n, file] => Ok(Checkpoint::verify_witnessed(
            note,
            trust,
            &vkeys(file)?,
            n.parse()?,
        )?),
        _ => Err(HELP.into()),
    }
}

fn execute(cmd: &str, args: &[&str], out: &mut impl Write) -> Result<()> {
    match (cmd, args) {
        ("vkey", [origin]) => {
            for vkey in log_vkeys(origin, &super::read_key()?)? {
                writeln!(out, "{vkey}")?;
            }
            return Ok(());
        }
        ("checkpoint", [dir, origin, expected, state, init @ ..])
            if matches!(init, [] | ["--init"]) =>
        {
            let head = expected.parse::<factlog::Head>()?;
            let journal = Journal::open_read_only(dir)?;
            if journal.dropped_bytes() != 0 || journal.head() != head {
                return Err(Error::Invalid("incomplete journal or unexpected head").into());
            }
            let key = super::read_key()?;
            let mut publisher = if init.is_empty() {
                Publisher::open(state, origin, key)?
            } else {
                Publisher::create(state, origin, key)?
            };
            let signed = journal.checkpoint(&mut publisher)?;
            out.write_all(signed.as_str().as_bytes())?;
            return Ok(());
        }
        ("prove", ["detached", dir, seq, trust, note]) => {
            let checkpoint = Checkpoint::verify(&text(note, MAX_NOTE_BYTES)?, &vkeys(trust)?)?;
            let journal = Journal::open_read_only(dir)?;
            out.write_all(journal.tlog_proof(seq.parse()?, &checkpoint)?.as_bytes())?;
            return Ok(());
        }
        ("prove", ["record", dir, seq]) => {
            let journal = Journal::open_read_only(dir)?;
            out.write_all(&journal.record(seq.parse()?)?.into_line()?)?;
            return Ok(());
        }
        ("prove", ["consistency", dir, old, new]) => {
            let journal = Journal::open_read_only(dir)?;
            let proof = journal.consistency_proof(old.parse()?, new.parse()?)?;
            serde_json::to_writer(&mut *out, &proof)?;
            writeln!(out)?;
            return Ok(());
        }
        ("verify-checkpoint", [trust, note, policy @ ..]) => {
            authenticate(&text(note, MAX_NOTE_BYTES)?, &vkeys(trust)?, policy)?;
        }
        ("verify-proof", [trust, seq, line, file, policy @ ..]) => {
            let proof = text(file, MAX_PROOF_BYTES)?;
            let trusted = authenticate(proof_note(&proof)?, &vkeys(trust)?, policy)?;
            trusted.verify_proof(seq.parse()?, &bounded(line, MAX_LINE_BYTES)?, &proof)?;
        }
        ("verify-consistency", [trust, old, new, proof, policy @ ..]) => {
            let trust = vkeys(trust)?;
            let before = authenticate(&text(old, MAX_NOTE_BYTES)?, &trust, policy)?;
            let after = authenticate(&text(new, MAX_NOTE_BYTES)?, &trust, policy)?;
            after.verify_extension(&before, &serde_json::from_slice(&bounded(proof, 8192)?)?)?;
        }
        _ => return Err(HELP.into()),
    }
    writeln!(out, "ok")?;
    Ok(())
}
