//! The quickstart on an object store: the same calls, with `.await`.
//!
//! `cargo run --features object-store --example object_store` uses a fresh temporary
//! directory. For S3 or a compatible store, build the store with
//! `object_store::aws::AmazonS3Builder::from_env()` (feature `object_store/aws`) instead.

use std::sync::Arc;

use factlog::{Fact, object::ObjectJournal};
use object_store::local::LocalFileSystem;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Granted {
    seats: u32,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let work = tempfile::tempdir()?;
    let dir = work.path();
    let store = Arc::new(LocalFileSystem::new_with_prefix(dir)?);

    // Opening claims the journal: any older writer is deposed.
    let mut journal = ObjectJournal::options()
        .create(true)
        .open(store, "journals/seats")
        .await?;

    let fact = Granted { seats: 3 };
    journal.append(Fact::json("seats.granted", &fact)?).await?;

    // Between batches, spend an idle interval reducing future open costs.
    if journal.unmerged_segments() >= 2 {
        journal.merge().await?;
    }

    let mut seats = 0;
    let mut records = journal.records()?;
    while let Some(record) = records.next().await {
        seats += record?.json::<Granted>()?.seats;
    }
    println!("seats granted: {seats}");
    println!("head to publish: {}", journal.head());
    Ok(())
}
