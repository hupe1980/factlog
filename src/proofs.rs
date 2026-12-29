//! Offline proof exchange for the CLI.

use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    process::ExitCode,
    time::Duration,
};

use factlog::{
    Journal, MAX_LINE_BYTES,
    transparency::{
        Checkpoint, Error, MAX_NOTE_BYTES, MAX_PROOF_BYTES, MAX_REQUEST_BYTES, Publisher, Vkey,
        Witness, log_vkeys, proof_note,
    },
};

pub(super) const HELP: &str = "
Transparency commands (use journal directories and exact record lines with LF)
  vkey NAME [--ed25519] < SECRET_KEY_FILE
  checkpoint DIR ORIGIN EXPECTED_HEAD STATE_DIR [--init] < SECRET_KEY_FILE
  prove record DIR SEQ
  prove detached DIR SEQ TRUST NOTE
  prove consistency DIR OLD_SIZE NEW_SIZE
  prove extension DIR OLD_SIZE TRUST NOTE
  cosign NAME TRUST STATE_DIR REQUEST [--init] < SECRET_KEY_FILE
  verify-checkpoint TRUST NOTE [POLICY]
  verify-proof TRUST SEQ LINE PROOF [POLICY]
  verify-consistency TRUST OLD_NOTE NEW_NOTE PROOF [POLICY]

vkey     print the ML-DSA-44 vkey of a log (its ORIGIN) or a witness. --ed25519 prints a
         log's Ed25519 vkey, for verifiers that cannot check ML-DSA-44.
prove extension  ask a witness to cosign NOTE. OLD_SIZE is the size it last cosigned, 0 at
         first. The output is a C2SP add-checkpoint request, for cosign or any witness.
cosign   as witness NAME, check the REQUEST against the last one and print a signature
         line to append to the note. --init creates STATE_DIR, once per log.
TRUST    a file of the log's vkeys, one per line; every one must have signed
POLICY   --quorum N WITNESS_FILE [--max-age SECONDS]: N witnesses of the file cosigned,
         within the last SECONDS and not in the future (verify-consistency: the new note)
verify-proof names the fields of a record that differs from the logged one.";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Arguments that match no command.
#[derive(Debug)]
struct Usage;

impl std::fmt::Display for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("wrong arguments")
    }
}
impl std::error::Error for Usage {}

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
        Err(e) if e.is::<Usage>() => {
            writeln!(io::stderr(), "factlog: {cmd}: wrong arguments\n{HELP}")?;
            Ok(ExitCode::from(2))
        }
        Err(e) => {
            writeln!(io::stderr(), "factlog: {}", super::escape(&e.to_string()))?;
            if e.downcast_ref::<factlog::Error>()
                .is_some_and(factlog::Error::is_integrity)
                || matches!(
                    e.downcast_ref::<Error>(),
                    Some(Error::Invalid(_) | Error::Altered { .. } | Error::Fork { .. })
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
    let keys = text(path, MAX_TRUST_BYTES)
        .map_err(|e| match e.downcast_ref() {
            // The caller's own file, not evidence that was judged.
            Some(Error::Invalid(reason)) => Error::Argument(reason).into(),
            _ => e,
        })?
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::parse)
        .collect::<std::result::Result<Vec<Vkey>, _>>()?;
    if keys.is_empty() {
        return Err(Error::Argument("no vkeys in the key file").into());
    }
    Ok(keys)
}

/// Check a note against the log's keys and, with a policy, a witness quorum and its age.
fn authenticate(note: &str, trust: &[Vkey], policy: &[&str]) -> Result<Checkpoint> {
    let (n, file, max_age) = match policy {
        [] => return Ok(Checkpoint::verify(note, trust)?),
        ["--quorum", n, file] => (n, file, None),
        ["--quorum", n, file, "--max-age", age] => (n, file, Some(age.parse::<u64>()?)),
        _ => return Err(Usage.into()),
    };
    let checkpoint = Checkpoint::verify_witnessed(note, trust, &vkeys(file)?, n.parse()?)?;
    if let Some(max_age) = max_age {
        checkpoint.check_age(Duration::from_secs(max_age))?;
    }
    Ok(checkpoint)
}

fn execute(cmd: &str, args: &[&str], out: &mut impl Write) -> Result<()> {
    match (cmd, args) {
        ("vkey", [name, option @ ..]) if matches!(option, [] | ["--ed25519"]) => {
            let [ml_dsa, ed25519] = log_vkeys(name, &super::read_key()?)?;
            let vkey = if option.is_empty() { ml_dsa } else { ed25519 };
            writeln!(out, "{vkey}")?;
            return Ok(());
        }
        ("cosign", [name, trust, state, request, init @ ..]) if matches!(init, [] | ["--init"]) => {
            let log = vkeys(trust)?;
            let request = text(request, MAX_REQUEST_BYTES)?;
            let key = super::read_key()?;
            let mut witness = if init.is_empty() {
                Witness::open(state, name, key, &log)?
            } else {
                Witness::create(state, name, key, &log)?
            };
            let line = witness.cosign(&request).inspect_err(|_| {
                if !init.is_empty() {
                    let _ = writeln!(
                        io::stderr(),
                        "factlog: STATE_DIR was created and is ready: try again without --init"
                    );
                }
            })?;
            out.write_all(line.as_bytes())?;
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
        ("prove", ["extension", dir, old, trust, note]) => {
            let checkpoint = Checkpoint::verify(&text(note, MAX_NOTE_BYTES)?, &vkeys(trust)?)?;
            let journal = Journal::open_read_only(dir)?;
            let request = journal.tree().witness_request(old.parse()?, &checkpoint)?;
            out.write_all(request.as_bytes())?;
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
            // The old note may be any age.
            let quorum = &policy[..policy.len().min(3)];
            let before = authenticate(&text(old, MAX_NOTE_BYTES)?, &trust, quorum)?;
            let after = authenticate(&text(new, MAX_NOTE_BYTES)?, &trust, policy)?;
            after.verify_extension(&before, &serde_json::from_slice(&bounded(proof, 8192)?)?)?;
        }
        _ => return Err(Usage.into()),
    }
    writeln!(out, "ok")?;
    Ok(())
}
