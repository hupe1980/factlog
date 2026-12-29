+++
title = "Audit log guarantees and security limits"
description = "What factlog guarantees, the test that proves each guarantee, what it does not protect, and how to report a vulnerability."
weight = 110
[extra]
nav = "Guarantees & security"
+++

Every guarantee below has a test that fails without it. The tests are in the
[repository](https://github.com/hupe1980/factlog/tree/main/tests).

## Status

factlog is experimental. The record format is fixed by the test vectors in
[`vectors/`](https://github.com/hupe1980/factlog/tree/main/vectors): a change to existing
records is a [new major version](@/docs/format.md).

- **Proven by tests:** each guarantee below, through property tests, 10 000 seeded
  failover simulations, drills on MinIO, SeaweedFS and a three-node Raft cluster, and
  published vectors.
- **Interoperable:** checkpoints, vkeys and witness cosignatures (Ed25519 and ML-DSA-44)
  verify both ways with an independent Go implementation, whose witness server accepts
  factlog's requests (`scripts/interop`, in CI).
- **Limits:** no external audit and no formal verification. Record signatures inside
  the journal are Ed25519 only: a quantum attacker could forge a writer's signature, but
  not a checkpoint verified with its ML-DSA-44 key. The ML-DSA-44 implementation is the
  unaudited RustCrypto `ml-dsa` 0.1. The [C2SP tlog-proof](https://c2sp.org/tlog-proof)
  format is a draft.

## Guarantees

| Guarantee | How | Proof |
|---|---|---|
| A publisher refuses a conflicting prefix across restarts | Exclusive ownership and a verified latest checkpoint outside journal storage | Competing owner, failed replacement, corrupt state and restored journal tests |
| A [witness](@/docs/transparency.md#how-do-i-detect-conflicting-views) cosigns only what extends the last checkpoint it cosigned, and remembers it before it answers | A consistency proof against its own signed state, exclusive ownership and an atomic, synced save | forked, shortened and unproven logs, foreign keys and origins, damaged, missing and foreign state, a failed save, a second owner; the state stays byte-identical after every refusal |
| A quorum's age is never understated | the quorum-th most recent time over distinct witness names; a time from the future is refused | several witnesses and keys at every quorum; an old vector against `--max-age` |
| One witness key never counts twice | Two pinned names with one key are refused | the same key cosigning under two names |
| [Selective proofs](@/docs/transparency.md) bind exact leaf bytes to a signed prefix | RFC 9162 paths; every pinned vkey (ML-DSA-44, Ed25519) must sign | Binary leaves, stripped, flipped, truncated and re-timestamped signatures, keys in the wrong role, independent cosignatures, malformed paths, witness quorum failures, offline CLI and Raft restart tests |
| A proof names the fields a copy changed, never a field it did not | Field leaves; names are used only after the proof's field list hashes to the signed leaf | every record member and JSON member changed, added and removed; forged, truncated and oversized field lists; vector `intact.leaves` |
| A change before the last record is found and named | `prev` is the SHA-256 of the previous line; every open and read checks every link | property tests flip, insert and delete bytes at random |
| Records dropped by [pruning](@/docs/journal.md#prune) cannot be mistaken for records cut by someone else | A record in the chain, signed when the journal signs, names the digest of the line that stands for them | every bit of a pruned journal flipped; an unconfirmed, foreign or altered base on files and object stores; vectors `pruned*.jsonl` |
| A prune keeps every owed delivery and survives a crash at any step | It is refused while a dropped record owes; the old or the new journal is complete at every point | interruption at every file step, every store request and every Raft installation step; simulated prunes |
| A cut or rewritten tail is found | `check` against a published head: *truncated* or *forked* | head tests on every backend |
| Keyed audits require a signature and exclude an unsigned suffix | Ed25519 on every append; trusting readers stop at the last trusted signature | a forged, well-chained outcome at the tail, on files and object stores; signed vectors |
| A message signature never passes for a journal signature | `sign` signs behind a prefix of its own, `factlog/v1/sign\n` | a message signature over a head's bytes breaks the journal; vector `message.sig` |
| Body limits and JSON validity | Check decoded length and UTF-8 before accepting a complete record | Adjacent sizes with identical base64 width, invalid nested text and multiline serialization |
| Recovery preserves unrelated entries | Match the reserved filename and regular file type, then clean only owned candidates on failure | Collision, aborted publication and spool reopen tests |
| One encoding per record | a strict parser; whitespace, member order, duplicates, uppercase hex, `\r\n` are broken | canonical-encoding tests and vectors |
| An append is durable when it returns | one `fsync` per append or batch (`F_FULLFSYNC` on Apple) | crash tests at every cut point |
| An unfinished final line permits recovery | an unfinished line is dropped by the next writer, ignored by readers | every cut point of the last record |
| A decision and what it owes are never separated | the obligation is in the fact's own line | every cut point of an owing append |
| An owed delivery is never lost, and never owed after it was settled | outcomes are records, replayed strictly | delivery tests and simulated takeovers |
| Only the exact delivery can be settled | Compare sequence, destination and ID before writing, including at Raft application | Foreign receipts and competing outcomes across the backends |
| A stopped backup ends at the expected record | `--exact-head` verifies the complete journal | CLI tests reject extra records, missing records, forks and partial lines before exporting deliveries |
| A second writer cannot repair a running node | Take the journal lock before recovery and hold it through replacement | In-process and separate-process attempts, installation fault tests |
| Object store: one writer, no fork, no lost acknowledged record | create-only segments; takeover deposes the old writer; an unknown outcome is settled before the next write | 10 000 seeded runs with lost, late, repeated and stalled writes, crashes, merging and pruning; a drill on MinIO and SeaweedFS |
| Object store: `Error::Store` from a write means nothing was written | Only a write whose outcome is unknown returns `Error::InDoubt` | The simulation fails if a refused fact ever appears in the journal |
| Object-store maintenance preserves original slots and record order | Ordered verification, create-only chunks and bases, segments never deleted | Stall a read, reverse responses, fail or cancel at every request and retry against matching and conflicting bytes |
| Raft: a dead leader is replaced, nothing acknowledged is lost | openraft replicates; each node applies entries deterministically | openraft's storage conformance suite; a drill that isolates the leader under load |
| Raft: a dead voter is replaced, nothing acknowledged is lost | new nodes catch up as learners before openraft's joint consensus makes them voters | a test that replaces a voter under appends |
| Raft: a down voter is logged a few times and caught up at once on return | retries double to every 30 s; a returning heartbeat ends the wait | a voter stopped 8 s: at most 12 warnings, caught up within 2 s of its restart |
| Raft: no message grows with the journal | Snapshots travel in 4 MiB chunks and backlogs in batches; no message exceeds 32 MiB | a 3 GiB journal recovered with a longest message of 4.2 MB; lost, repeated and reordered chunks |
| Raft: every node prunes the same records | The cut and the state are one committed entry; each node decides by its journal alone | byte-identical journals after prunes, restarts and the recovery of a node that was away |
| Raft recovery after log purge | A fresh voter installs the snapshot and applies later entries | `just raft-tls` interrupts transfer on loopback, then checks all signed bytes and the outstanding delivery |
| Raft process restart after leader loss | The surviving majority commits one guarded append before the previous leader rejoins | `just raft-network` compares signed bytes, original head and delivery identity on three containers |
| Raft restart checks | Check the retained log sequence and purge boundary before journal rollback | `just raft-restart` exercises missing voter files, conflicting snapshots, gaps, duplicate entries and signed replay |
| Raft guarded writes | Compare the expected sequence and digest during application | Two concurrent proposals, one winner and a stale batch rejected in full |
| Raft quorum confirmation | A local ReadIndex fails on an isolated leader | A partition test also waits for leadership loss |
| Raft leadership under the [lease assumptions](@/docs/raft.md#leadership-and-fencing) | `is_leader` uses openraft's leader lease, which followers honour before they vote | 20 partitions in a row, polled every millisecond |
| Journal readers limit record lines to 16 MiB | bounded reads; no `unsafe`; no `unwrap` on input | arbitrary-bytes property tests |

## What factlog does not protect

- **Writer identity.** Pin public keys independently. Anyone with storage access
  can recompute an unsigned chain or sign a replacement with their own key.
- **Rollback.** Protect the last published head or checkpoint outside the journal.
  Restoring both copies can hide a missing suffix.
- **Conflicting views.** A signing key can sign two histories. Require
  [independent witnesses](@/docs/transparency.md#how-do-i-detect-conflicting-views)
  when readers need protection against that risk.
- **Pruned records.** A prune is the writer's word for the dropped records. Whoever must
  check them needs a copy from before, or a [checkpoint](@/docs/transparency.md) and proofs.
- **Erasure.** Account for backups, filesystem snapshots, versioned buckets and folded state.
- **Raft transport.** Authenticate peers and encrypt messages.
- **Object stores.** Verify that the store consistently enforces conditional writes.

## Reporting a vulnerability

Report suspected flaws through [GitHub private vulnerability reporting](https://github.com/hupe1980/factlog/security/advisories/new).
See the [security policy](https://github.com/hupe1980/factlog/security/policy) for scope and supported versions.
