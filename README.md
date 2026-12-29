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
cargo install factlog --locked
cargo new first-journal
cd first-journal
cargo add factlog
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

Keep the head somewhere the writer cannot change it: a shorter or rewritten copy then fails
verification. `Journal::open` resumes an existing journal.

## Choose a backend

| | File | Object store (`object-store`) | Raft group (`raft`) |
|---|---|---|---|
| One writer by | an OS file lock | create-only writes on S3, GCS, Azure… | openraft's election |
| Takeover | restart | open on another instance | automatic after election |
| Guide | [Journal](https://hupe1980.github.io/factlog/docs/journal/) | [Object store](https://hupe1980.github.io/factlog/docs/object-store/) | [Raft](https://hupe1980.github.io/factlog/docs/raft/) |

All three share the record format, signing, snapshots, the outbox and pruning. For Raft you
supply an authenticated, encrypted transport.

## Drop old records

`prune` drops the records up to a sequence and keeps your state in their place:

```rust
journal.prune(seq, &state_at_seq)?;
let snapshot = journal.latest_snapshot()?; // that state, until a newer snapshot
```

The kept records still verify against the same heads. A record in the chain confirms the
cut, so nobody else can cut the journal unnoticed, and records that still owe a delivery
stay. [Pruning guide](https://hupe1980.github.io/factlog/docs/journal/#prune)

## Audit a journal

Any link can be checked by hand, a whole journal with the CLI:

```sh
sed -n 1p data/journal/journal.jsonl | sha256sum     # the digest of line 1
sed -n 2p data/journal/journal.jsonl | jq -r .prev   # the same 64 hex digits
factlog verify data/journal --strict --key "$PUBLIC_KEY" --head "$PUBLISHED_HEAD"
```

Use `--head` for a growing journal, `--exact-head` for a stopped backup, and omit `--key` for
an unsigned one. [CLI guide](https://hupe1980.github.io/factlog/docs/cli/)

## Prove one record offline

With the `transparency` feature, share one record and a Merkle proof instead of the journal.
If the recipient's copy differs, the check names the changed fields:

```sh
factlog verify-proof log.vkey 3 three.jsonl three.tlog-proof
# factlog: record differs from the logged one at /time, /json/amount
```

Checkpoints are signed with ML-DSA-44 (post-quantum) and Ed25519 in the
[C2SP](https://c2sp.org/tlog-cosignature) formats. Independent witnesses cosign only a log
that grew, which exposes an operator who shows different histories. The same proofs work for
an [existing log](https://hupe1980.github.io/factlog/docs/transparency/#external-trees) in any format.
[Proofs and witnesses](https://hupe1980.github.io/factlog/docs/transparency/)

## Status

Experimental: no external audit and no formal verification. Every
[guarantee](https://hupe1980.github.io/factlog/docs/guarantees/) names the test that fails
without it, from property tests to 10 000 simulated failovers and drills on real stores.
Test vectors in `vectors/` fix the [record format](https://hupe1980.github.io/factlog/docs/format/).

Try `cargo run --example quickstart` or `cargo run --example outbox` in the repository, and
`just ci` for all checks. Report vulnerabilities through the
[security policy](https://github.com/hupe1980/factlog/security/policy).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
