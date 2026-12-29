+++
title = "Rust audit log FAQ"
description = "When to use factlog, how to verify backups, what signatures prove and how to combine a Rust audit log with a database or message broker."
weight = 120
[extra]
faq = true
+++

## What is a tamper-evident audit log?

A log in which a changed, inserted or removed record can be detected. factlog links each
record to the previous one by its SHA-256 digest. Compared with a digest saved elsewhere,
the log also reveals a missing end or a complete rewrite.

## When should I use factlog?

Use factlog when a Rust service must reconstruct its decisions and others must verify them
independently. It embeds as a library and stores to a file, an object-store prefix or a
Raft group.

## Is factlog ready for production?

It is experimental: no external audit, and the API can change before 1.0. The
[guarantees](@/docs/guarantees.md) name the test behind each promise and the limits.

## Can I detect a rewritten journal?

Yes, if you keep a head elsewhere. A broken link exposes a changed record, but someone with write access can
recompute the links or remove the end. [Verify](@/docs/cli.md) against a head saved outside
the writer to detect both. Use
[signatures](@/docs/signing.md) to authenticate the writer.

## Can I prove one record without sharing the others?

Yes. Use [transparency proofs](@/docs/transparency.md) and a signed checkpoint.
The disclosed line still contains its full body and metadata.

## Can the log's operator show different histories to different people?

Not to readers who require [witnesses](@/docs/transparency.md#how-do-i-detect-conflicting-views):
a witness cosigns only checkpoints that extend the last one it cosigned.

## Can a proof show which field of a record was changed?

Yes. `factlog verify-proof` on a changed copy names the changed fields, for example
`/time, /json/amount`. The proof carries one digest per field of the logged record.

## Is factlog post-quantum?

Its signed checkpoints are: each carries an ML-DSA-44 signature beside Ed25519.
Pin the [ML-DSA-44 vkey](@/docs/transparency.md#which-key-should-a-verifier-pin).
Record signatures inside the journal are Ed25519 only.

## Can I keep my existing log format?

Yes. With `transparency`, [sign an external tree](@/docs/transparency.md#external-trees)
over the exact bytes of each entry. Your application validates the log format
and stores the entries. factlog signs the tree and checks inclusion proofs.

## Can I verify a backup while the live journal grows?

Yes. Save the head at the backup boundary. Use `--exact-head` on the backup
and `--head` on the live journal to allow later appends.

## Does the journal grow forever?

Only if you let it. [`prune`](@/docs/journal.md#prune) drops the records up to a sequence
and keeps your state in their place, on every backend. The rest still verifies.

## Can I query the journal like a database?

No. The journal supports ordered replay and lookup by sequence. For ad hoc
queries, apply the records to a database and save your last applied head.

## Can I publish to a message broker?

Yes. Record an [owed delivery](@/docs/deliveries.md) in the same append.
Send it to the broker and settle it after acknowledgement. The receiver
should deduplicate retries by delivery ID.

## Can several writers append at once?

No. Each journal has one active writer. Route concurrent requests to it or use
separate journals when the histories can be ordered independently.

## Can I delete personal data?

Yes, if it never entered a record. Keep it in the [spool](@/docs/personal-data.md) and store only a salted
reference in the journal. Removing the spool entry preserves the chain.
Account for backups and other copies separately.

## Why JSON Lines and a hash chain?

Standard tools can inspect each record and hash its exact stored bytes.
Full verification reads the history in order. Enable `transparency` for compact
Merkle inclusion proofs over those same lines.

## Which platforms and Rust versions are supported?

Rust 1.89 or newer on Linux, macOS and Windows. Files are owner-only on Unix.
Test vectors fix the [record format](@/docs/format.md).
