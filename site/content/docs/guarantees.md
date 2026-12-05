+++
title = "Guarantees and security"
description = "What factlog guarantees, the test that proves each guarantee, what it does not protect, and how to report a vulnerability."
weight = 110
[extra]
nav = "Guarantees & security"
+++

Every guarantee below has a test that fails without it. The tests are in the
[repository](https://github.com/hupe1980/factlog/tree/main/tests).

## Guarantees

| Guarantee | How | Proof |
|---|---|---|
| A change before the last record is found and named | `prev` is the SHA-256 of the previous line; every open and read checks every link | property tests flip, insert and delete bytes at random |
| A cut or rewritten tail is found | `check` against a published head: *truncated* or *forked* | head tests on every backend |
| Records written without the key are never read | Ed25519 on every append; trusting readers stop at the last trusted signature | a forged, well-chained outcome at the tail, on files and object stores; signed vectors |
| A message signature never passes for a journal signature | `sign` signs behind a prefix of its own, `factlog/v1/sign\n` | a message signature over a head's bytes breaks the journal; vector `message.sig` |
| One encoding per record | a strict parser; whitespace, member order, duplicates, uppercase hex, `\r\n` are broken | canonical-encoding tests and vectors |
| An append is durable when it returns | one `fsync` per append or batch (`F_FULLFSYNC` on Apple) | crash tests at every cut point |
| A crash never blocks the next start | an unfinished line is dropped by the next writer, ignored by readers | every cut point of the last record |
| A decision and what it owes are never separated | the obligation is in the fact's own line | every cut point of an owing append |
| An owed delivery is never lost, and never owed after it was settled | outcomes are records, replayed strictly | delivery tests and simulated takeovers |
| Object store: one writer, no fork, no lost acknowledged record | create-only segments; takeover deposes the old writer; unknown outcomes are read back | 10 000 seeded runs with lost, unacknowledged and stalled writes, crashes and merging; a drill on MinIO and SeaweedFS |
| Raft: a dead leader is replaced, nothing acknowledged is lost | openraft replicates; each node applies entries deterministically | openraft's storage conformance suite; a drill that kills the leader under load |
| Raft: a dead voter is replaced, nothing acknowledged is lost | new nodes catch up as learners before openraft's joint consensus makes them voters | a test that replaces a voter under appends |
| Raft: a down voter is logged a few times and caught up at once on return | retries double to every 30 s; a returning heartbeat ends the wait | a voter stopped 8 s: at most 12 warnings, caught up within 2 s of its restart |
| Raft: a cut-off leader stops leading before a rival leads | `is_leader` uses openraft's leader lease, which followers honour before they vote | 20 partitions in a row, polled every millisecond |
| No input panics; no line is read past 16 MiB | bounded reads; no `unsafe`; no `unwrap` on input | arbitrary-bytes property tests |

## What factlog does not protect

- **A chain is not a signature, and a signature is not a trusted key.** Without signing,
  anyone who can write the storage can append records or rewrite the whole chain; without
  trusted keys, they can sign their rewrite with a key of their own. Trust keys (or check
  `signers()`), and publish heads.
- **Cuts from the end** show only against a published head: a trusting reader just ends
  at an earlier signature.
- **The signing key** writes records every reader trusts. Keep it out of the journal's
  storage.
- **Erasure** removes factlog's copy. Backups, filesystem snapshots, versioned buckets and
  folded state are yours.
- **Raft transport:** factlog does not authenticate peers. Use mutual TLS or a mesh.
- **Object stores:** factlog refuses stores that ignore conditional create, but cannot
  detect one that honours it only sometimes. Run the drill against your store.

## Engineering

- `#![forbid(unsafe_code)]`; no panic on input; Clippy pedantic with `-D warnings`.
- `cargo deny` on every build: advisories, licences, sources.
- Tests run in CI on Linux, macOS and Windows; the MSRV, Rust 1.89, is tested too.

## Reporting a vulnerability

Report privately through
[GitHub private vulnerability reporting](https://github.com/hupe1980/factlog/security/advisories/new);
please do not open a public issue. Anything that lets a changed, cut or reordered journal
verify, makes two readers see different records in the same bytes, lets two writers both
append, loses an acknowledged record, lets a message signature pass for a journal
signature, or keeps erased spool bytes readable is a vulnerability.
