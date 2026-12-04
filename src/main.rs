//! `factlog`: verify a journal without trusting the service that wrote it.

#![forbid(unsafe_code)]

use std::{
    fs::File,
    io::{self, Read},
    path::Path,
    process::ExitCode,
};

use factlog::{Error, Head, SigningKey, Verified, Verifier};

const USAGE: &str = "\
usage: factlog verify <JOURNAL> [--head <SEQ:DIGEST>] [--key <PUBLIC KEY>]...
       factlog head <JOURNAL> [--key <PUBLIC KEY>]...
       factlog owed <JOURNAL> [--key <PUBLIC KEY>]...
       factlog keygen
       factlog pubkey < <KEY FILE>

JOURNAL is a journal directory, its journal.jsonl, or - for stdin.

verify  checks every link of the chain and every signature; with --head, that the
        journal still holds the published head (not truncated, not forked)
head    prints the head as <seq>:<digest>, to publish it
owed    lists the deliveries still owed, oldest first: seq, destination, kind, id
keygen  prints a new signing key (keep it secret: factlog keygen > journal.key)
pubkey  prints the public key of the signing key on stdin, for readers to trust

--key   trust signatures by this public key (repeat for several); the journal then
        ends at the last trusted signature, and records after it are not read.
        Without --key every signature is still checked; verify names the signers

exit codes: 0 intact, 1 broken, truncated or forked, 2 usage or I/O error";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["-h" | "--help"] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        ["-V" | "--version"] => {
            println!("factlog {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["keygen"] => match SigningKey::generate() {
            Ok(key) => {
                println!("{}", key.to_hex());
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        },
        ["pubkey"] => {
            let mut text = String::new();
            let parsed = io::stdin()
                .read_to_string(&mut text)
                .map_err(Error::from)
                .and_then(|_| text.trim().parse::<SigningKey>());
            match parsed {
                Ok(key) => {
                    println!("{}", key.public_key());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        [command @ ("verify" | "head" | "owed"), rest @ ..] => {
            let show = match *command {
                "head" => Show::Head,
                "owed" => Show::Owed,
                _ => Show::Report,
            };
            match Args::parse(rest, show) {
                Ok(args) => run(&args, show),
                Err(e) => fail(&e),
            }
        }
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

struct Args<'a> {
    journal: &'a str,
    verifier: Verifier,
    head: Option<Head>,
    trusted: bool,
}

impl<'a> Args<'a> {
    fn parse(rest: &[&'a str], show: Show) -> Result<Args<'a>, Error> {
        const USE: Error = Error::Parse("arguments (see factlog --help)");
        let mut args = Args {
            journal: "",
            verifier: Verifier::new(),
            head: None,
            trusted: false,
        };
        let mut i = 0;
        while i < rest.len() {
            let value = rest.get(i + 1);
            match (rest[i], value) {
                ("--head", Some(value)) if matches!(show, Show::Report) => {
                    let head: Head = value.parse()?;
                    args.verifier = args.verifier.head(head);
                    args.head = Some(head);
                    i += 2;
                }
                ("--key", Some(value)) => {
                    args.verifier = args.verifier.trust(value.parse()?);
                    args.trusted = true;
                    i += 2;
                }
                (path, _) if args.journal.is_empty() && !path.starts_with("--") => {
                    args.journal = path;
                    i += 1;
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

fn run(args: &Args<'_>, show: Show) -> ExitCode {
    let result = open(args.journal).and_then(|reader| args.verifier.verify(reader));
    match result {
        Ok(verified) => {
            match show {
                Show::Head => println!("{}", verified.head),
                Show::Owed => {
                    for owed in &verified.owed {
                        println!(
                            "{}\t{}\t{}\t{}",
                            owed.seq(),
                            owed.to(),
                            owed.kind(),
                            owed.id()
                        );
                    }
                }
                Show::Report => report(&verified, args.head.as_ref(), args.trusted),
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

fn open(journal: &str) -> Result<Box<dyn Read>, Error> {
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

fn report(verified: &Verified, head: Option<&Head>, trusted: bool) {
    let n = verified.head.seq;
    let records = if n == 1 { "record" } else { "records" };
    println!("ok: {n} {records}, head {}", verified.head);
    match verified.owed.len() {
        0 => {}
        1 => println!("owed: 1 delivery (factlog owed lists it)"),
        owed => println!("owed: {owed} deliveries (factlog owed lists them)"),
    }
    if let Some(head) = head {
        println!("ok: holds the published head {head}");
    }
    if trusted {
        println!("ok: signed by a trusted key up to {}", verified.signed_head);
    } else if verified.signed_head.seq > 0 {
        println!(
            "note: signed up to {}, by no trusted key: a signature proves origin only if you \
             trust its key (--key)",
            verified.signed_head
        );
    }
    for key in &verified.signers {
        println!("signer: {key}");
    }
    if verified.unsigned > 0 && (trusted || verified.signed_head.seq > 0) {
        let what = if trusted {
            "not read"
        } else {
            "after the last signature"
        };
        println!("note: {} unsigned records ({what})", verified.unsigned);
    }
    if verified.dropped_bytes > 0 {
        println!(
            "note: ignored {} bytes after the last complete record (an unfinished append, or a cut)",
            verified.dropped_bytes
        );
    }
}

fn fail(error: &Error) -> ExitCode {
    eprintln!("factlog: {}", escape(&error.to_string()));
    if error.is_integrity() {
        eprintln!(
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
