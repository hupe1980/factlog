//! Measures durable appends, one by one and in batches, and verifying on open, as a
//! stream and as a copy.
//!
//! `cargo run --release --example throughput`

#![allow(clippy::cast_precision_loss)] // rates for people to read

use std::time::Instant;

use factlog::{Fact, Journal};

fn rate(n: usize, start: Instant) -> f64 {
    n as f64 / start.elapsed().as_secs_f64()
}

fn main() -> Result<(), factlog::Error> {
    let dir = tempfile_dir();
    let mut journal = Journal::create(&dir)?;
    let body = vec![b'x'; 200];

    let n = 200;
    let start = Instant::now();
    for _ in 0..n {
        journal.append(Fact::new("bench.single", body.clone()))?;
    }
    println!("single appends:      {:>10.0} records/s", rate(n, start));

    for batch in [10, 100, 1000] {
        let rounds = 50;
        let start = Instant::now();
        for _ in 0..rounds {
            journal.append_all((0..batch).map(|_| Fact::new("bench.batch", body.clone())))?;
        }
        println!(
            "batches of {batch:>4}:     {:>10.0} records/s",
            rate(rounds * batch, start)
        );
    }

    drop(journal);
    let signed_dir = dir.with_extension("signed");
    let _ = std::fs::remove_dir_all(&signed_dir);
    let mut signed = Journal::options()
        .create(true)
        .sign_with(factlog::SigningKey::generate()?)
        .open(&signed_dir)?;
    for batch in [1, 100] {
        let rounds = if batch == 1 { 200 } else { 50 };
        let start = Instant::now();
        for _ in 0..rounds {
            signed.append_all((0..batch).map(|_| Fact::new("bench.signed", body.clone())))?;
        }
        println!(
            "signed, batches {batch:>4}: {:>10.0} records/s",
            rate(rounds * batch, start)
        );
    }
    drop(signed);
    std::fs::remove_dir_all(&signed_dir)?;
    let mut journal = Journal::open(&dir)?;

    let bulk = 200_000;
    journal.append_all((0..bulk).map(|_| Fact::new("bench.bulk", body.clone())))?;
    let records = journal.len();
    drop(journal);
    let size = std::fs::metadata(dir.join("journal.jsonl"))?.len();
    let start = Instant::now();
    let journal = Journal::open(&dir)?;
    let secs = start.elapsed().as_secs_f64();
    println!(
        "open and verify:     {:>10.0} records/s ({records} records, {:.0} MB/s)",
        records as f64 / secs,
        size as f64 / secs / 1e6
    );
    drop(journal);

    let bytes = std::fs::read(dir.join("journal.jsonl"))?;
    let start = Instant::now();
    factlog::verify(&bytes[..])?;
    println!(
        "verify a stream:     {:>10.0} records/s",
        records as f64 / start.elapsed().as_secs_f64()
    );
    let start = Instant::now();
    let copy = Journal::options().open_bytes(bytes)?;
    println!(
        "open a copy:         {:>10.0} records/s",
        records as f64 / start.elapsed().as_secs_f64()
    );
    drop(copy);
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

fn tempfile_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("factlog-throughput-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}
