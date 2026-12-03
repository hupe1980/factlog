//! A transactional outbox: decide, owe, deliver, settle, and resume after a restart.
//!
//! `cargo run --example outbox`

use factlog::{Fact, Journal, Outcome};

fn main() -> Result<(), factlog::Error> {
    let dir = std::env::temp_dir().join(format!("factlog-outbox-{}", std::process::id()));
    let mut journal = Journal::options().create(true).open(&dir)?;

    // The decision and its obligations are one record.
    journal.append(
        Fact::new("seats.granted", b"3 seats for u-17".to_vec())
            .owe("mailer")
            .owe("billing"),
    )?;

    // Deliver what is owed; "billing" is down this time.
    for owed in journal.owed() {
        if owed.to() == "billing" {
            println!("billing unreachable, still owed: {}", owed.id());
            continue;
        }
        let record = journal.record(owed.seq())?;
        println!(
            "deliver to {} (key {}): {}",
            owed.to(),
            owed.id(),
            String::from_utf8_lossy(record.body())
        );
        journal.settle(&owed, Outcome::Delivered)?;
    }

    // A restart rebuilds the queue from the journal.
    drop(journal);
    let journal = Journal::open(&dir)?;
    for owed in journal.owed() {
        println!(
            "after restart, still owed to {} (key {})",
            owed.to(),
            owed.id()
        );
    }
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
