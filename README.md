# factlog

[![CI](https://github.com/hupe1980/factlog/actions/workflows/ci.yml/badge.svg)](https://github.com/hupe1980/factlog/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/factlog.svg)](https://crates.io/crates/factlog)
[![docs.rs](https://img.shields.io/docsrs/factlog)](https://docs.rs/factlog)

**A tamper-evident audit log for Rust.**

Append decisions as JSON Lines, replay them to rebuild state and track pending
deliveries in the same write. Each record links to the previous line by its
SHA-256 digest. Save the final digest and sequence outside the journal to detect
changes, including a missing tail.

**[Documentation](https://hupe1980.github.io/factlog/docs/)** ·
[API reference](https://docs.rs/factlog) ·
[Record format](https://hupe1980.github.io/factlog/docs/format/)

## First journal

Use Rust 1.89 or newer. The default file backend needs no feature flags.

```sh
cargo install factlog --version 0.7.0 --locked
cargo new first-journal
cd first-journal
cargo add factlog@0.6
```

Replace `src/main.rs` with the following code.

```rust
use factlog::{Fact, Journal};

fn main() -> Result<(), factlog::Error> {
    let mut journal = Journal::create("data/journal")?;
    let head = journal.append_all([
        Fact::json("count", &3_u64)?,
        Fact::json("count", &5_u64)?.owe("export"),
    ])?;
    println!("{head}"); // Save this outside the journal.
    drop(journal);

    let reader = Journal::open_read_only("data/journal")?;
    reader.check(&head)?;
    let mut total = 0_u64;
    for record in reader.records()? {
        total += record?.json::<u64>()?;
    }
    assert_eq!(total, 8);
    assert_eq!(reader.owed().len(), 1);
    Ok(())
}
```

```sh
PUBLISHED_HEAD=$(cargo run --quiet) &&
  factlog verify data/journal --json --exact-head "$PUBLISHED_HEAD"
```

This first journal is unsigned. The head pins the exact history from the
first run. Keep it independently so a shorter, internally consistent copy
fails verification. Use `Journal::open` to resume an existing journal.

## Choose the body representation

| Input | Constructor | What the journal stores |
|---|---|---|
| Opaque bytes, including an entire JSONL line with its newline | `Fact::new` | Base64 |
| A Rust value | `Fact::json` | Serialized JSON |
| One already encoded UTF-8 JSON value | `Fact::raw_json` | The exact input inline, including interior spacing and number spelling |

Reading returns the stored body bytes. The 8 MiB limit applies
to decoded bytes or the inline JSON text. Raw JSON must fit on one line
without leading or trailing whitespace.

## Choose a backend

| | File | Object store (`object-store`) | Raft group (`raft`) |
|---|---|---|---|
| One writer by | an OS file lock | create-only writes on S3, GCS, Azure… | openraft's election |
| Takeover | restart | open on another instance | automatic after election |

With [Raft](https://hupe1980.github.io/factlog/docs/raft/), use
`append_if_head(expected, fact)` when the decision depends on what you read. Only one
nonempty append can extend that head. Success means a majority committed and the writer
applied it. After a timeout, a proposal can still commit. Retry with the
original expected head and check committed records for your operation ID.
Use `confirm_leadership(timeout)` for a fresh quorum check and
`leadership_lost(term)` to stop work. Supply an authenticated, encrypted transport.

A three-voter group tolerates one unavailable voter while the other two can
communicate. Use a separate directory per node and upgrade all members together.
[Check recovery capacity](https://hupe1980.github.io/factlog/docs/raft/#monitor-recovery-capacity)
before the full journal approaches the 1 GiB snapshot message limit.

On an [object store](https://hupe1980.github.io/factlog/docs/object-store/),
schedule `merge().await` between batches to reduce the cost of future opens.

## Audit a journal

Check the first link by hand. For a signed journal, add the trusted public key.

```sh
sed -n 1p data/journal/journal.jsonl | sha256sum     # the digest of line 1
sed -n 2p data/journal/journal.jsonl | jq -r .prev   # the same 64 hex digits
factlog verify data/journal --strict --json --key "$PUBLIC_KEY" --head "$PUBLISHED_HEAD"
```

A key requires a valid signature. Strict mode rejects unfinished lines and, with keys,
unsigned suffixes. Keep the published head independently to detect rollback.
[CLI guide](https://hupe1980.github.io/factlog/docs/cli/) covers prefix checks and exit codes.

Use `--head` for a growing journal and `--exact-head` for a stopped backup.
The [transactional outbox](https://hupe1980.github.io/factlog/docs/deliveries/)
retains deliveries until settlement. Deduplicate retries by delivery ID.

## Prove one record offline

With `transparency`, share one exact record and a detached Merkle proof.
The recipient checks the sequence, record and signed checkpoint against the
log's pinned verifier key. If their copy differs from the logged record, the
check names the changed fields.

```sh
cargo install factlog --version 0.7.0 --locked --features transparency
factlog vkey log.example < checkpoint.key | head -n 1 > log.vkey   # publish this
factlog verify-proof log.vkey 3 three.jsonl three.tlog-proof
# factlog: record differs from the logged one at /time, /json/amount
```

Every checkpoint is signed with ML-DSA-44 (post-quantum) and Ed25519 under one
origin, in the [C2SP](https://c2sp.org/tlog-cosignature) formats other
transparency tools read. Pin the ML-DSA-44 key; keep the Ed25519 key only where a
verifier cannot check ML-DSA-44 yet.
[Issue a proof and check log growth](https://hupe1980.github.io/factlog/docs/transparency/).
Keep the publisher directory outside journal backups. Independent witnesses
can cosign checkpoints to help detect conflicting views.

For an [existing append-only log](https://hupe1980.github.io/factlog/docs/transparency/#external-trees),
append each entry to `Tree` and call `publisher.checkpoint(&tree)`.
Verify the exact bytes with `verify_leaf` or `verify_leaf_proof` on an
authenticated checkpoint.

## Status

Experimental (0.7). The record format is fixed by the test vectors in `vectors/`; any
change to it is a new major version with new vectors.

- **Tested:** every [guarantee](https://hupe1980.github.io/factlog/docs/guarantees/) has a
  test that fails without it: property tests, 10 000 seeded failover simulations, drills on
  two object stores and a Raft cluster, and checkpoints and cosignatures cross-checked
  with an independent Go implementation.
- **Not yet:** no external audit and no formal verification. Record signatures inside the
  journal are Ed25519 only; only checkpoints are also post-quantum (ML-DSA-44, by an
  unaudited 0.1 crate). C2SP tlog-proof is a draft.

## Run the examples and tests

From the repository, try `cargo run --example quickstart` or `cargo run --example outbox`.
Run `just ci` for local checks and `just raft-network` for a three-voter
[Docker rehearsal](https://hupe1980.github.io/factlog/docs/raft/#three-container-rehearsal).
See [guarantees and tests](https://hupe1980.github.io/factlog/docs/guarantees/)
and the [security policy](https://github.com/hupe1980/factlog/security/policy).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
