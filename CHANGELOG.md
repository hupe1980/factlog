# Changelog

## 0.9.0 (2026-12-29)

A journal can now be shortened, on every backend, and no Raft message grows with it.

### Upgrade

- **Format:** a pruned journal starts with a base line and holds a `factlog.pruned` record
  (new `vectors/pruned*.jsonl`). Journals that were never pruned are unchanged. Readers
  before 0.9 refuse a journal once it was pruned: upgrade verifiers first.
- **Raft:** stop the whole group, upgrade every node, start it again. Node directories of
  0.8 open as they are; those of 0.4.1 and older no longer do.
- `RaftJournal::snapshot_size` and `SnapshotSize` are gone: recovery has no size limit. Use
  `size_bytes`. Transports need room for `raft::MAX_MESSAGE_BYTES` (32 MiB).
- `ObjectOptions::merge_every` is gone: call `merge` when `unmerged_segments` grows.
  `MAX_CHUNK_BYTES` is 64 MiB (was 256); longer chunks are ignored and can be deleted.
- An object journal no longer returns `Error::Poisoned`. `Error::Store` from a write means
  that nothing was written; `Error::InDoubt` that it is unknown: call `refresh`.
- Transparency: unusable keys, quorums and positions are `Error::Argument` instead of
  `Error::Invalid`. The CLI exits 2 for them, and for a witness request from another size.
- Two pinned witnesses must not share a key.

### Added

- `prune(seq, state)` on `Journal`, `ObjectJournal` and `RaftJournal` drops the records up
  to `seq` and keeps your state in their place. The chain goes on, the prune is recorded
  and signed, and nothing that is still owed can be dropped. `pruned` and `size_bytes` tell
  where a journal starts and how long it is.
- Raft recovery sends the journal in 4 MiB chunks and backlogs in several messages, resumes
  after a lost one and has no size limit.
- `ObjectJournal::refresh` lets a reader follow the journal and a writer settle an unknown
  outcome without reopening.
- `ObjectRecords` implements `Stream` and reads ahead. `ObjectJournal::record` needs one
  small range request.
- `Checkpoint::check_age` refuses a quorum that is too old or from the future.
- `factlog verify` tells how far a journal was pruned: a note, and `pruned_head` with
  `--json`.

### Changed

- A Raft append takes about 5 ms instead of 9 on the same laptop: a node syncs once per
  append, not twice.
- A returning Raft voter asks before it stands for election and no longer deposes a working
  leader.
- `ObjectJournal::merge` also merges small chunks, so any schedule ends with few objects.

### Fixed

- A Raft node whose log could not be purged, for example on a full disk, lost sight of
  its entries and could skip them. It keeps them now, and a missing entry stops the node.
- An object journal could report a write as failed that a late request still completed.
- A store client that repeats a create and is refused by its own object no longer deposes the
  writer.
- `--max-age` accepted a cosignature from the future, and one witness key under two names
  counted twice.
- A witness whose clock went back signed a time before its last one.
- A crash while a publisher or witness directory was created left one that neither opened nor
  could be created.
- Erasing a spool entry again after a failed erase makes the erasure durable.

## 0.8.0 (2026-12-21)

### Upgrade

- `factlog vkey NAME` prints the ML-DSA-44 vkey only. Add `--ed25519` for the classical one.
- Records, checkpoints, proofs and vkeys are unchanged.

### Added

- `transparency::Witness` cosigns another log's checkpoints: only what the log signed and
  what extends the last checkpoint cosigned, saved durably before the signature is
  returned. It reports a request from the wrong size (`Error::Conflict`) and a log that
  signed two histories of one size (`Error::Fork`).
- `Tree::witness_request` and `RaftJournal::witness_request` make the C2SP `add-checkpoint`
  request that any C2SP witness accepts. CLI: `prove extension` and `cosign`.
- `Checkpoint::witnessed_at` tells since when a whole quorum vouches for a checkpoint.
  CLI: `--quorum N FILE --max-age SECONDS`.
- CI checks checkpoints, cosignatures and witness requests against torchwood and its
  witness server (`just interop`). New vectors `checkpoint.cosigned` and `cosigner.vkey`.

### Fixed

- Wrong arguments to a transparency command print readable usage instead of one escaped line.
- Install commands in the docs name no version, so they cannot go stale.

## 0.7.0 (2026-12-16)

### Upgrade

- Transparency formats change; journal records, signed heads and `vectors/*.jsonl`
  do not. Re-issue checkpoints and proofs: 0.6 notes and proofs are refused.
- `Checkpoint::verify(note, &[Vkey])` and `verify_witnessed(note, log, witnesses,
  quorum)` take C2SP vkeys. Get them from `Publisher::vkeys`,
  `transparency::log_vkeys` or `factlog vkey ORIGIN < key`.
- CLI trust arguments are files of vkeys; quorums are `--quorum N WITNESS_FILE`.
  `prove inclusion` and `verify-inclusion` are removed.

### Added

- Post-quantum checkpoints: an ML-DSA-44 (FIPS 204) signature beside Ed25519, as a
  C2SP tlog-cosignature under the origin, derived from the same secret. Every pinned
  vkey must sign. Verified against torchwood (`scripts/interop`).
- Witnesses may be Ed25519 or ML-DSA-44; each name counts once, and a witness named
  by the log's origin is refused.
- Field leaves: `verify-proof` and `Checkpoint::verify_proof` name the fields a
  changed copy differs in, e.g. `/time, /json/amount`. Use `journal.tlog_proof`.
  External `Tree` leaves stay plain RFC 9162. New vector `vectors/intact.leaves`.
- A Status section in the README and on the guarantees page.

## 0.6.1 (2026-12-15)

- Sign an external Merkle tree with `Publisher::checkpoint`. The publisher
  refuses rollbacks and conflicting prefixes across restarts.
- Verify arbitrary bytes with `Checkpoint::verify_leaf` for inclusion paths
  or `Checkpoint::verify_leaf_proof` for detached C2SP proofs.
- Speed up inclusion verification by skipping unused prefix hashes.

## 0.6.0 (2026-12-15)

- Add the optional `transparency` feature for RFC 9162 inclusion and consistency
  proofs on file, object-store and Raft journals. Version 1 records and signed
  heads are unchanged.
- Sign Ed25519 checkpoints with a persistent `Publisher`. The CLI initializes
  its state directory once with `checkpoint --init` and checks each extension.
- Export a record and a detached C2SP proof with `prove record` and
  `prove detached`. Verify offline with `verify-proof` and an optional witness quorum.
- Wait for Raft storage workers during shutdown so the journal lock is released
  when the last node and reader handles are dropped.

## 0.5.0 (2026-12-15)

### Upgrade

- Upgrade all Raft voters and learners together. Stop writes and preserve each
  node directory before replacing binaries. The batch and snapshot messages
  changed. Version 1 journal records and test vectors are unchanged.
- Object-store merging is explicit by default. Schedule `merge().await` between
  batches or set `merge_every(1_000)` for the previous inline schedule.
- CLI `--key` requires a valid signature. Invalid UTF-8, multiline JSON and
  oversized decoded bodies previously accepted in some paths now fail validation.

### Audit and storage

- Add `--exact-head`, `--strict` and `--head` across CLI readers, plus
  `verify --json`, `Verifier::exact_head`, `strict` and `require_signature`.
  Validate before exporting deliveries and avoid cloning the replayed ledger.
- Preserve encoded JSON values with `Fact::raw_json`. Validate delivery IDs
  and reject repeated settlements on all backends.
- Bound object reads and merges to 16 concurrent requests and 256 MiB of
  selected payload. Add `unmerged_segments()` and reject exhausted indexes.
- Protect recovery with exclusive writer locks and limit temporary file cleanup
  to reserved names.

### Raft

- Add guarded appends, quorum confirmation, leadership loss notification
  and finite replay with `replay_after`.
- Expose snapshot size, snapshot and purge indexes. Check retained log
  continuity and snapshot coverage before journal rollback.
- Add signed upgrade, mutual TLS and three-container failover drills.

## 0.4.1 (2026-12-05)

### Changed

- Raft: the leader retries a down voter after 200 ms, doubling to every 30 s, instead of
  every 200 ms to 1 s, so an outage logs openraft's warnings a few times instead of about
  twice a second. A voter that answers heartbeats again is caught up at once.

## 0.4.0 (2026-12-05)

### Added

- `RaftJournal::snapshot(seq, state)` and `latest_snapshot()`: store your fold on a node,
  so a restart replays only what follows. Same files, signing and checks as the file
  journal's snapshots.
- `RaftJournal::set_voters(voters, timeout)`: replace a dead voter, or grow and shrink the
  group, with one call on the leader. New nodes catch up as learners before they vote.
- `RaftJournal::record(seq)` and `check(&head)`, as on the file journal.
- The `raft` module docs say how to filter openraft's vote logs, and that a node whose
  directory is lost rejoins only under a new id.

## 0.3.1 (2026-12-05)

### Fixed

- Raft: `catch_up` on a follower asks the leader for a read index (openraft's
  `ReadIndex`). It could return early on a message the leader sent before the call.
- Raft: a busy leader's appends no longer fail with `Error::TimedOut` when its
  acknowledgements are late; they give up after two election timeouts without a quorum,
  or once the node is deposed. `is_leader()` keeps the strict lease.
- Releases run the full CI (every OS, MSRV, deny, drill) before publishing.

## 0.3.0 (2026-12-05)

### Fixed

- Raft: `is_leader()` uses openraft's leader lease (the longest election timeout), which
  the followers honour before they vote. It used twice that, so a cut-off leader could
  believe it led while a rival already did.
- Raft: a restarted node re-applies its committed log when it opens, instead of after the
  next election.
- Raft: an append refused while this node was still a candidate is sent again once it wins
  the election, instead of failing with `NotLeader { leader: None }`.
- Raft: a snapshot install that fails to write keeps the node's journal open.

### Added

- `RaftJournal::follow(seq)`: a stream of every record the node applies after `seq`, then
  each new one as it commits. `records_after(seq)` reads without waiting.
- `RaftJournal::catch_up(timeout)`: waits until the node holds what the group committed.
- `RaftJournal::status()`: role, term, leader, voters, head, progress; on the leader, every
  voter's reachability, lag and last acknowledgement, and `spare()`.

### Changed (breaking)

- `RaftJournal::is_leader` and `leader` are synchronous; `head` returns `Head`.

## 0.2.1 (2026-12-05)

### Added

- `SigningKey::sign(context, message)` and `PublicKey::verify`: sign the service's own
  messages with the journal's key. The signed bytes carry a prefix of their own, so no
  message signature passes for a journal head or snapshot.
- `Signature`: 64 bytes, hex text, serde as a string. `PublicKey::from_bytes` is public.
- `Error::Signature`; the vector `vectors/message.sig`.

## 0.2.0 (2026-12-04)

### Added

- `OpenOptions::open_bytes`: open a copy of a journal from its bytes, read-only, without a
  key; it verifies like a directory open. `OpenOptions::spool` names the spool directory
  (a copy has none unless given).
- `signers()` on `Journal` and `ObjectJournal`, and `Verified::signers`: the keys that
  signed, in order of first signature. `factlog verify` prints them.

### Changed (breaking)

- `unsigned()` and `Verified::unsigned` mean the same on every reader: records after the
  last signature, read or left out. A read-only journal without trusted keys used to
  report 0.
- A read-only open ignores `sign_with`; it trusts only the keys given to `trust`.
- `Journal::dir` and `Spool::dir` return `Option<&Path>` (`None` for a copy).

## 0.1.0 (2026-12-03)

The first release.

### Journal

- `Journal`: create, open, open read-only; one writer by OS lock; `append` and
  `append_all` with one `fsync` each; `records`, `records_after` and `record`, which
  re-check every link while reading.
- The record format, version 1: JSON Lines with one canonical encoding, `prev` is the
  SHA-256 of the previous line's exact bytes. Specified on the website, with test vectors
  in `vectors/`.
- Every open verifies the chain and names the first broken record; `verify` and
  `Verifier` (published head, trusted keys) check any reader.
- `Head` (`seq:digest`) and `Journal::check`: truncated or forked.
- Crash safety: an unfinished append is dropped by the next writer and ignored by readers;
  a failed append leaves the previous head.
- Snapshots bound to the chain; the newest two are kept.
- The spool for personal data: salted references, verified reads, durable erase.
- Owner-only files and directories on Unix.

### Owed deliveries

- `Fact::owe`: the obligation is stored in the fact's own record.
- `owed`, `settle`, `settle_all`; `Owed` with a stable id; `Outcome::{Delivered,
  Abandoned}` as reserved `factlog.` records, replayed strictly.

### Signing

- `SigningKey` and `PublicKey` (Ed25519, strict verification, zeroized keys);
  `sign_with` and `trust` on every backend.
- Every signed append ends with a `factlog.signed` record; trusting readers end the
  journal at the last trusted signature (`signed_head`, `unsigned`). Signed snapshots.

### Object store (feature `object-store`)

- `object::ObjectJournal` on any `object_store` store: one create-only segment per append;
  takeover by claiming the next segment (`Error::Deposed`); unknown outcomes and cancelled
  appends resolved by reading back; stores that ignore conditional create are refused.
- Merged chunks (`merge_every`, `merge`): long-lived journals open from a few objects;
  segments are never deleted.
- A seeded multi-writer simulation and a drill against MinIO and SeaweedFS.

### Raft group (feature `raft`)

- `raft::RaftJournal` on openraft 0.10: byte-identical journals on every node, a log
  store that passes openraft's conformance suite, restarts and verified snapshot installs.
- `raft::Transport` (bytes in, bytes out), `LocalNetwork` for tests; leaders that lose
  their lease fail pending appends with `Error::TimedOut`; followers name the leader.
- A three-voter drill: the leader killed under load, takeover in about 0.6 s.

### CLI

- `factlog verify [--head] [--key]`, `head`, `owed`, `keygen`, `pubkey`.
