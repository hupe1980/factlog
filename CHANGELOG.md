# Changelog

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
