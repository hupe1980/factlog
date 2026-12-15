//! A tamper-evident audit log for Rust.
//!
//! Append decisions as JSON Lines and replay them to rebuild state. Each record links
//! to the previous line by its SHA-256 digest. Keep a head outside the journal to
//! detect a rewritten or shortened history. Use [`Verifier::exact_head`] to check
//! a stopped backup or [`Verifier::head`] to allow later appends.
//! Enable `transparency` to prove one record offline with a signed Merkle root.
//!
//! ```
//! # fn main() -> Result<(), factlog::Error> {
//! # let dir = tempfile::tempdir()?;
//! use factlog::{Fact, Journal};
//!
//! #[derive(serde::Serialize, serde::Deserialize)]
//! struct Granted { seats: u32 }
//!
//! let mut journal = Journal::options().create(true).open(dir.path())?;
//! journal.append(Fact::json("seats.granted", &Granted { seats: 3 })?)?;
//! let head = journal.head(); // publish it outside the writer
//!
//! let mut seats = 0;
//! for record in journal.records()? {
//!     seats += record?.json::<Granted>()?.seats;
//! }
//! assert_eq!(seats, 3);
//! journal.check(&head)?; // later: nothing was cut or rewritten
//! # Ok(()) }
//! ```
//!
//! # What you get
//!
//! - **A chain anyone can check.** `prev` is the SHA-256 of the previous line's exact
//!   bytes, so `sed -n 1p journal.jsonl | sha256sum` checks a link. [`verify`] and
//!   [`Verifier`] read any stream, [`OpenOptions::open_bytes`] opens a copy; the `factlog`
//!   CLI wraps them.
//! - **A head for what a chain cannot prove.** Publish [`Journal::head`] outside the
//!   writer; [`Journal::check`] then tells a cut or rewritten tail apart.
//! - **Crash safety.** An append is durable when it returns; a file writer trims an
//!   unfinished final line on recovery. A timed-out Raft proposal can still commit.
//! - **Snapshots** bound the replay: [`Journal::snapshot`], [`Journal::latest_snapshot`],
//!   [`Journal::records_after`].
//! - **Owed deliveries.** [`Fact::owe`] stores what a decision owes in its own record;
//!   [`Journal::owed`] and [`Journal::settle`] make the journal a transactional outbox.
//! - **Signing.** [`OpenOptions::sign_with`] signs every append with Ed25519; readers that
//!   [`trust`](OpenOptions::trust) the public key never read records written without it;
//!   [`Journal::signers`] names the keys that signed. The same key signs your own
//!   messages ([`SigningKey::sign`]); none passes for a journal signature.
//! - **Erasure that holds.** Bytes that name a person go to the [`Spool`]; the record keeps
//!   a salted [`SpoolRef`]. Erase the spool entry when the bytes are no longer needed.
//!
//! # Features
//!
//! | Feature | Adds |
//! |---|---|
//! | (default) | the file [`Journal`] and everything above |
//! | `object-store` | `object::ObjectJournal`: the journal in S3, GCS, Azure or any `object_store` store, with failover by conditional writes |
//! | `transparency` | RFC 9162 proofs, signed checkpoints and witness verification |
//! | `raft` | `raft::RaftJournal`: the journal replicated by a Raft group through openraft; you bring the transport |
//!
//! Guides, the byte-exact record format and its test vectors are on the
//! [website](https://hupe1980.github.io/factlog/docs/).

#![forbid(unsafe_code)]

mod digest;
mod error;
mod fsutil;
mod head;
mod journal;
mod keys;
mod ledger;
#[cfg(feature = "object-store")]
pub mod object;
#[cfg(feature = "raft")]
pub mod raft;
mod record;
mod snapshot;
mod spool;
mod time;
#[cfg(feature = "transparency")]
pub mod transparency;
mod verify;

pub use digest::Digest;
pub use error::{Error, Reason};
pub use head::Head;
pub use journal::{Journal, OpenOptions, Records};
pub use keys::{PublicKey, Signature, SigningKey};
pub use ledger::{Outcome, Owed};
pub use record::{Fact, Record};
pub use snapshot::Snapshot;
pub use spool::{Spool, SpoolRef};
pub use verify::{Verified, Verifier, verify};

/// The largest body a record holds, in bytes (8 MiB).
pub const MAX_BODY_BYTES: usize = 8 << 20;

/// The longest line a reader accepts, in bytes including `\n` (16 MiB).
pub const MAX_LINE_BYTES: usize = 16 << 20;

/// The largest segment an object journal writes or reads, in bytes (64 MiB).
pub const MAX_SEGMENT_BYTES: usize = 64 << 20;

/// The most destinations one fact owes.
pub const MAX_OWES: usize = 16;

/// The longest destination, in bytes.
pub const MAX_DESTINATION_BYTES: usize = 64;

/// The largest chunk an object journal merges segments into, in bytes (256 MiB).
pub const MAX_CHUNK_BYTES: usize = 256 << 20;

/// The longest kind, in bytes.
pub const MAX_KIND_BYTES: usize = 128;
