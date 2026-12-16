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
    let work = tempfile::tempdir()?;
    let dir = work.path().join("plain");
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
    let signed_dir = work.path().join("signed");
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

    // JSON bodies of about the same size: with `transparency`, each top-level member
    // becomes a named field of the record's tree leaf.
    let json_dir = work.path().join("json");
    let mut json = Journal::create(&json_dir)?;
    let value = serde_json::json!({
        "id": "0f8e7d6c5b4a3928", "amount": 1234, "unit": "kWh", "status": "settled",
        "from": "2026-12-01T00:00:00Z", "to": "2026-12-01T00:15:00Z", "note": "x".repeat(60),
    });
    let facts = (0..bulk).map(|_| Fact::json("bench.json", &value));
    json.append_all(facts.collect::<Result<Vec<_>, _>>()?)?;
    drop(json);
    let start = Instant::now();
    let json = Journal::open(&json_dir)?;
    println!("open JSON bodies:    {:>10.0} records/s", rate(bulk, start));
    drop(json);
    Ok(())
}
