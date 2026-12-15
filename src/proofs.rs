//! Offline proof exchange for the CLI.

use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    process::ExitCode,
};

use factlog::{
    Journal, MAX_LINE_BYTES, PublicKey,
    transparency::{Checkpoint, Error, MAX_NOTE_BYTES, MAX_PROOF_BYTES, Publisher, proof_note},
};

pub(super) const HELP: &str = "
Transparency commands (use journal directories and exact record lines with LF)
  checkpoint DIR ORIGIN EXPECTED_HEAD STATE_DIR [--init] < SECRET_KEY_FILE
  prove record DIR SEQ
  prove detached DIR SEQ ORIGIN PUBLIC_KEY NOTE
  prove inclusion DIR SEQ SIZE
  prove consistency DIR OLD_SIZE NEW_SIZE
  verify-checkpoint ORIGIN PUBLIC_KEY NOTE [POLICY]
  verify-proof ORIGIN PUBLIC_KEY SEQ LINE FILE [POLICY]
  verify-inclusion ORIGIN PUBLIC_KEY NOTE SEQ LINE PROOF [POLICY]
  verify-consistency ORIGIN PUBLIC_KEY OLD_NOTE NEW_NOTE PROOF [POLICY]

POLICY is --quorum N NAME PUBLIC_KEY [NAME PUBLIC_KEY ...]";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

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
                || matches!(e.downcast_ref::<Error>(), Some(Error::Invalid(_)))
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
        return Err(Error::Invalid("oversized proof, note or line").into());
    }
    Ok(bytes)
}

fn note(path: &str) -> Result<String> {
    String::from_utf8(bounded(path, MAX_NOTE_BYTES)?)
        .map_err(|_| Error::Invalid("invalid checkpoint UTF-8").into())
}

fn authenticate(path: &str, origin: &str, key: PublicKey, policy: &[&str]) -> Result<Checkpoint> {
    verify_note(&note(path)?, origin, key, policy)
}

fn verify_note(text: &str, origin: &str, key: PublicKey, policy: &[&str]) -> Result<Checkpoint> {
    if policy.is_empty() {
        return Ok(Checkpoint::verify(text, origin, key)?);
    }
    let ["--quorum", n, pairs @ ..] = policy else {
        return Err(HELP.into());
    };
    let mut witnesses = Vec::new();
    for pair in pairs.chunks(2) {
        let [name, public] = pair else {
            return Err(HELP.into());
        };
        witnesses.push((*name, public.parse()?));
    }
    Ok(Checkpoint::verify_witnessed(
        text,
        origin,
        key,
        &witnesses,
        n.parse()?,
    )?)
}

fn execute(cmd: &str, args: &[&str], out: &mut impl Write) -> Result<()> {
    match (cmd, args) {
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
        ("prove", ["detached", dir, seq, origin, key, path]) => {
            let checkpoint = authenticate(path, origin, key.parse()?, &[])?;
            let journal = Journal::open_read_only(dir)?;
            out.write_all(
                journal
                    .tree()
                    .tlog_proof(seq.parse()?, &checkpoint)?
                    .as_bytes(),
            )?;
            return Ok(());
        }
        ("verify-proof", [origin, key, seq, line, file, policy @ ..]) => {
            let proof = String::from_utf8(bounded(file, MAX_PROOF_BYTES)?)
                .map_err(|_| Error::Invalid("invalid proof UTF-8"))?;
            let trusted = verify_note(proof_note(&proof)?, origin, key.parse()?, policy)?;
            trusted.verify_proof(seq.parse()?, &bounded(line, MAX_LINE_BYTES)?, &proof)?;
        }
        ("prove", ["record", dir, seq]) => {
            let journal = Journal::open_read_only(dir)?;
            out.write_all(&journal.record(seq.parse()?)?.into_line()?)?;
            return Ok(());
        }
        ("prove", [kind, dir, first, last]) => {
            let journal = Journal::open_read_only(dir)?;
            let tree = journal.tree();
            let (a, b) = (first.parse()?, last.parse()?);
            match *kind {
                "inclusion" => serde_json::to_writer(&mut *out, &tree.inclusion_proof(a, b)?)?,
                "consistency" => serde_json::to_writer(&mut *out, &tree.consistency_proof(a, b)?)?,
                _ => return Err(HELP.into()),
            }
            writeln!(out)?;
            return Ok(());
        }
        ("verify-checkpoint", [origin, key, path, policy @ ..]) => {
            authenticate(path, origin, key.parse()?, policy)?;
        }
        ("verify-inclusion", [origin, key, path, seq, line, proof, policy @ ..]) => {
            let trusted = authenticate(path, origin, key.parse()?, policy)?;
            trusted.verify_record(
                seq.parse()?,
                &bounded(line, MAX_LINE_BYTES)?,
                &serde_json::from_slice(&bounded(proof, 8192)?)?,
            )?;
        }
        ("verify-consistency", [origin, key, old, new, proof, policy @ ..]) => {
            let public = key.parse()?;
            let before = authenticate(old, origin, public, policy)?;
            let after = authenticate(new, origin, public, policy)?;
            after.verify_extension(&before, &serde_json::from_slice(&bounded(proof, 8192)?)?)?;
        }
        _ => return Err(HELP.into()),
    }
    writeln!(out, "ok")?;
    Ok(())
}
