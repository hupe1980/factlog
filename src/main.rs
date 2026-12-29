//! `factlog`: verify a journal without trusting the service that wrote it.

#![forbid(unsafe_code)]

use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};

use factlog::{Error, Head, Reason, SigningKey, Verified, Verifier};

#[cfg(feature = "transparency")]
mod proofs;

const USAGE: &str = "\
usage: factlog verify <JOURNAL> [--strict] [--json] [OPTIONS]
       factlog head <JOURNAL> [--strict] [OPTIONS]
       factlog owed <JOURNAL> [--strict] [OPTIONS]
       factlog keygen
       factlog pubkey < <KEY FILE>

JOURNAL is a journal directory, its journal.jsonl, or - for stdin.

verify  validate complete records and signatures, optionally against one published head
head    print the accepted head as <seq>:<digest>
owed    list outstanding deliveries by sequence, destination, kind and ID
keygen  print a new secret signing key
pubkey  print the public key for the signing key on stdin

--head <SEQ:DIGEST>        require a published head anywhere in the accepted history
--exact-head <SEQ:DIGEST>  require that final head and complete input
--strict  reject incomplete lines and, with --key, unsigned suffixes
--json    emit one versioned verification report
--key <PUBLIC KEY>  require a signature and accept only listed signers (repeat for several)
          The accepted prefix ends at the last trusted signature. Without keys,
          each signature is checked but its signer is not automatically trusted.

Exit codes are 0 for an accepted input, 1 for a failed check and 2 for usage or I/O errors.";

fn main() -> ExitCode {
    let mut out = io::stdout().lock();
    match dispatch(&mut out).and_then(|code| out.flush().map(|()| code)) {
        Ok(code) => code,
        Err(_) => ExitCode::from(2),
    }
}

fn dispatch(out: &mut impl Write) -> io::Result<ExitCode> {
    let mut arguments = std::env::args_os().skip(1);
    let command = arguments.next();
    let rest: Vec<_> = arguments.collect();
    match command.as_deref().and_then(OsStr::to_str) {
        Some("-h" | "--help") if rest.is_empty() => {
            writeln!(out, "{USAGE}")?;
            #[cfg(feature = "transparency")]
            writeln!(out, "{}", proofs::HELP)?;
        }
        #[cfg(feature = "transparency")]
        Some(
            cmd @ ("vkey" | "checkpoint" | "prove" | "cosign" | "verify-consistency"
            | "verify-checkpoint" | "verify-proof"),
        ) => {
            return proofs::run(cmd, &rest, out);
        }
        Some("-V" | "--version") if rest.is_empty() => {
            writeln!(out, "factlog {}", env!("CARGO_PKG_VERSION"))?;
        }
        Some("keygen") if rest.is_empty() => match SigningKey::generate() {
            Ok(key) => writeln!(out, "{}", key.to_hex())?,
            Err(e) => return Ok(fail(&e)),
        },
        Some("pubkey") if rest.is_empty() => match read_key() {
            Ok(key) => writeln!(out, "{}", key.public_key())?,
            Err(e) => return Ok(fail(&e)),
        },
        Some(cmd @ ("verify" | "head" | "owed")) => {
            let show = match cmd {
                "head" => Show::Head,
                "owed" => Show::Owed,
                _ => Show::Report,
            };
            return match Args::parse(&rest, show) {
                Ok(args) => run(&args, show, out),
                Err(e) => Ok(fail(&e)),
            };
        }
        _ => return Ok(usage()),
    }
    Ok(ExitCode::SUCCESS)
}

fn usage() -> ExitCode {
    let _ = writeln!(io::stderr(), "{USAGE}");
    ExitCode::from(2)
}

struct Args<'a> {
    journal: &'a OsStr,
    json: bool,
    verifier: Verifier,
    head: Option<Head>,
    trusted: bool,
}

impl<'a> Args<'a> {
    fn parse(rest: &'a [OsString], show: Show) -> Result<Args<'a>, Error> {
        const USE: Error = Error::Parse("arguments (see factlog --help)");
        let mut args = Args {
            journal: OsStr::new(""),
            json: false,
            verifier: Verifier::new(),
            head: None,
            trusted: false,
        };
        let report = matches!(show, Show::Report);
        let mut strict = false;
        let mut iter = rest.iter();
        while let Some(arg) = iter.next() {
            match arg.to_str() {
                Some(flag @ ("--head" | "--exact-head")) if args.head.is_none() => {
                    let head = iter.next().and_then(|s| s.to_str()).ok_or(USE)?.parse()?;
                    args.verifier = if flag == "--exact-head" {
                        args.verifier.exact_head(head)
                    } else {
                        args.verifier.head(head)
                    };
                    args.head = Some(head);
                }
                Some("--key") => {
                    let key = iter.next().and_then(|s| s.to_str()).ok_or(USE)?.parse()?;
                    args.verifier = args.verifier.trust(key).require_signature();
                    args.trusted = true;
                }
                Some("--strict") if !strict => {
                    strict = true;
                    args.verifier = args.verifier.strict();
                }
                Some("--json") if report && !args.json => args.json = true,
                _ if args.journal.is_empty() && !arg.as_encoded_bytes().starts_with(b"--") => {
                    args.journal = arg;
                }
                _ => return Err(USE),
            }
        }
        if args.journal.is_empty() {
            return Err(USE);
        }
        Ok(args)
    }
}

#[derive(Clone, Copy)]
enum Show {
    Report,
    Head,
    Owed,
}

fn run(args: &Args<'_>, show: Show, out: &mut impl Write) -> io::Result<ExitCode> {
    let result = open(args.journal).and_then(|reader| args.verifier.verify(reader));
    if args.json {
        return machine(out, result.as_ref(), args.trusted);
    }
    let verified = match result {
        Ok(v) => v,
        Err(e) => return Ok(fail(&e)),
    };
    match show {
        Show::Head => writeln!(out, "{}", verified.head)?,
        Show::Owed => {
            for owed in &verified.owed {
                writeln!(
                    out,
                    "{}\t{}\t{}\t{}",
                    owed.seq(),
                    owed.to(),
                    owed.kind(),
                    owed.id()
                )?;
            }
        }
        Show::Report => report(out, &verified, args.head.as_ref(), args.trusted)?,
    }
    Ok(ExitCode::SUCCESS)
}

fn machine(
    out: &mut impl Write,
    result: Result<&Verified, &Error>,
    trusted: bool,
) -> io::Result<ExitCode> {
    let (exit, verdict, reason) = match result {
        Ok(_) => (0, "pass", "ok"),
        // The published head is too old for this journal: neither confirmed nor refuted.
        Err(Error::Pruned { .. }) => (2, "error", "pruned"),
        Err(e) if !e.is_integrity() => (2, "error", "io"),
        Err(e) => (
            1,
            "fail",
            match e {
                Error::MissingSignature { .. } => "unsigned",
                Error::Incomplete { .. } => "incomplete",
                Error::Truncated { .. } => "truncated",
                Error::Extended { .. } => "extended",
                Error::Forked { .. } => "forked",
                Error::Broken {
                    reason: Reason::Untrusted,
                    ..
                } => "untrusted",
                Error::Broken {
                    reason: Reason::Unconfirmed,
                    ..
                } => "unconfirmed",
                _ => "broken",
            },
        ),
    };
    let counts = match result {
        Ok(v) => Some((v.unsigned, v.dropped_bytes)),
        Err(
            Error::MissingSignature {
                unsigned,
                dropped_bytes,
            }
            | Error::Incomplete {
                unsigned,
                dropped_bytes,
            },
        ) => Some((*unsigned, *dropped_bytes)),
        _ => None,
    };
    let accepted = result.ok();
    let signed = accepted
        .map(|v| v.signed_head)
        .filter(|h| *h != Head::EMPTY);
    let value = serde_json::json!({
        "version":1,"verdict":verdict,"reason":reason,
        "accepted_head":accepted.map(|v|v.head),
        "pruned_head":accepted.map(|v| v.pruned).filter(|h| *h != Head::EMPTY),
        "signed_head":signed,
        "trusted_signature": trusted && signed.is_some(),
        "unsigned_records":counts.map(|v|v.0),
        "dropped_bytes":counts.map(|v|v.1)
    });
    writeln!(out, "{value}")?;
    Ok(ExitCode::from(exit))
}

fn open(journal: &OsStr) -> Result<Box<dyn Read>, Error> {
    if journal == "-" {
        return Ok(Box::new(io::stdin().lock()));
    }
    let mut path = Path::new(journal).to_path_buf();
    if path.is_dir() {
        path.push("journal.jsonl");
    }
    let file = File::open(&path).map_err(|source| Error::Io {
        path: Some(path),
        source,
    })?;
    Ok(Box::new(file))
}

fn report(
    out: &mut impl Write,
    verified: &Verified,
    head: Option<&Head>,
    trusted: bool,
) -> io::Result<()> {
    let n = verified.head.seq;
    let records = if n == 1 { "record" } else { "records" };
    writeln!(out, "ok: {n} {records}, head {}", verified.head)?;
    if verified.pruned.seq > 0 {
        writeln!(
            out,
            "note: pruned: the writer dropped the records up to {}",
            verified.pruned
        )?;
    }
    match verified.owed.len() {
        0 => {}
        1 => writeln!(out, "owed: 1 delivery (factlog owed lists it)")?,
        owed => writeln!(out, "owed: {owed} deliveries (factlog owed lists them)")?,
    }
    if let Some(head) = head {
        writeln!(out, "ok: holds the published head {head}")?;
    }
    if trusted {
        writeln!(
            out,
            "ok: signed by a trusted key up to {}",
            verified.signed_head
        )?;
    } else if verified.signed_head.seq > 0 {
        writeln!(
            out,
            "note: signed up to {}, by no trusted key: a signature proves origin only if you \
             trust its key (--key)",
            verified.signed_head
        )?;
    }
    for key in &verified.signers {
        writeln!(out, "signer: {key}")?;
    }
    if verified.unsigned > 0 && (trusted || verified.signed_head.seq > 0) {
        let what = if trusted {
            "not read"
        } else {
            "after the last signature"
        };
        writeln!(out, "note: {} unsigned records ({what})", verified.unsigned)?;
    }
    if verified.dropped_bytes > 0 {
        writeln!(
            out,
            "note: ignored {} bytes after the last complete record (an unfinished append, or a cut)",
            verified.dropped_bytes
        )?;
    }
    Ok(())
}

fn fail(error: &Error) -> ExitCode {
    let _ = writeln!(io::stderr(), "factlog: {}", escape(&error.to_string()));
    if matches!(error, Error::Extended { .. }) {
        return ExitCode::from(1);
    }
    if error.is_integrity() {
        let _ = writeln!(
            io::stderr(),
            "factlog: do not fold or extend this journal; compare it with a copy you trust \
             and with the heads you published"
        );
        ExitCode::from(1)
    } else {
        ExitCode::from(2)
    }
}

/// Escapes control characters, so nothing read from a journal or a path drives the terminal.
fn escape(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn read_key() -> Result<SigningKey, Error> {
    let mut text = String::new();
    if io::stdin().take(67).read_to_string(&mut text)? > 66 {
        return Err(Error::Parse("signing key"));
    }
    text.strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text)
        .parse()
}
