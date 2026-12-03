//! Getting started: append decided facts, fold them back, publish the head.
//!
//! `cargo run --example quickstart`

use factlog::{Fact, Journal};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Granted {
    user: String,
    seats: u32,
}

fn main() -> Result<(), factlog::Error> {
    let dir = std::env::temp_dir().join("factlog-quickstart");
    let mut journal = Journal::options().create(true).open(&dir)?;

    let fact = Granted {
        user: "u-17".into(),
        seats: 3,
    };
    journal.append(Fact::json("seats.granted", &fact)?)?;

    let mut seats = 0;
    for record in journal.records()? {
        seats += record?.json::<Granted>()?.seats;
    }
    println!("seats granted: {seats}");
    println!("head to publish: {}", journal.head());
    Ok(())
}
