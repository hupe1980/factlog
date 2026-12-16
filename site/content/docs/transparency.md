+++
title = "Merkle proofs and post-quantum signed checkpoints in Rust"
description = "Verify a record offline, learn which field a copy changed, or sign an existing log with factlog. RFC 9162 Merkle trees, C2SP checkpoints signed with ML-DSA-44 and Ed25519, and witness cosignatures."
weight = 55
[extra]
nav = "Merkle proofs"
+++

A Merkle proof lets a recipient verify one entry without downloading the log.
Send the exact bytes and a `.tlog-proof` file containing sibling hashes and a
signed checkpoint. The recipient needs the log's verifier key (vkey) and the
expected sequence number. If the copy they hold differs from the logged
record, verification names the fields that changed.

Use the CLI for factlog records or the [Rust API for external logs](#external-trees).

```sh
cargo install factlog --version 0.7.0 --locked --features transparency
cargo add factlog@0.7.0 --features transparency
```

## How do I issue a proof?

Choose a unique origin and a dedicated key. Create the key once in a
protected directory. `factlog vkey` prints the log's two verifier keys:
ML-DSA-44 first, then Ed25519. Publish them independently of the proofs.

```sh
umask 077
factlog keygen > checkpoint.key
factlog vkey log.example < checkpoint.key > log.vkeys
head -n 1 log.vkeys > log.ml-dsa.vkey
```

For a stopped file journal, set `HEAD_6` to the independently saved head
at size six. The signer checks the exact head and rejects unfinished lines.

```sh
factlog checkpoint journal log.example "$HEAD_6" publisher --init < checkpoint.key > six.note
factlog prove record journal 3 > three.jsonl
factlog prove detached journal 3 log.ml-dsa.vkey six.note > three.tlog-proof
```

Use `--init` once. The publisher locks its state directory and saves
`publisher/latest.note` before returning a checkpoint. Keep the directory
outside journal backups. Never redirect output to the state file.

## Which key should a verifier pin?

Every checkpoint carries two signatures under the origin: an Ed25519 log
signature and an ML-DSA-44 [checkpoint cosignature](https://c2sp.org/tlog-cosignature)
(post-quantum, NIST FIPS 204). Both keys derive from the one 32-byte secret.

A trust file holds vkeys, one per line; every key in it must have signed.
Pin the ML-DSA-44 vkey. Keep the Ed25519 vkey only for a verifier that cannot
check ML-DSA-44 yet, and remove it there as soon as it can: a verifier that
accepts Ed25519 alone is only as strong as Ed25519, however many other
signatures the note carries. Trust ends when the classical key is removed,
not when the post-quantum one is added.

Any [C2SP](https://c2sp.org/signed-note) verifier reads the note. The
signatures interoperate with [torchwood](https://pkg.go.dev/filippo.io/torchwood);
`scripts/interop` checks both directions.

## How do I verify a record offline?

Preserve the final newline. The CLI prints `ok` on success. A failed check
exits with status 1. Usage and file errors exit with status 2.

```sh
factlog verify-proof log.ml-dsa.vkey 3 three.jsonl three.tlog-proof
```

If the line differs from the logged record, the proof's field list names what changed:

```text
factlog: record differs from the logged one at /time, /json/amount
```

Inclusion proves membership at the signed size. It cannot establish freshness
or the truth of a claim. The line discloses its entire body, metadata and previous
digest. Keep [personal data](@/docs/personal-data.md) out of records.

A detached proof of a journal record carries one SHA-256 digest per field.
A field with few possible values can be guessed from its digest, so share a
proof as you share its record. `Tree::tlog_proof` makes a proof without the
field list, which proves the record just the same but names nothing.

## How do I check that the log only grew?

Save the earlier note. Reuse the same publisher directory, key and origin.

```sh
factlog checkpoint journal log.example "$HEAD_9" publisher < checkpoint.key > nine.note
factlog prove consistency journal 6 9 > growth.proof
factlog verify-consistency log.ml-dsa.vkey six.note nine.note growth.proof
```

A shorter journal or conflicting prefix stops publication. After a storage
failure, reopen the publisher. Recover missing state from the latest trusted
copy. Initializing a new directory loses rollback protection.

## How do I detect conflicting views?

Require independent witnesses that retain their previous checkpoints and
verify consistency. Choose quorums whose intersection contains an honest
witness. Pass a [cosigned note](https://c2sp.org/tlog-cosignature) to
`prove detached` and add a policy to the verification command. A witness file
holds witness vkeys: Ed25519 (type 0x04) or ML-DSA-44 (type 0x06). Each witness
name counts once, whichever of its keys signed. A witness named like the log's
origin is refused: that name is the log's own.

```sh
factlog verify-proof log.ml-dsa.vkey 3 three.jsonl three.tlog-proof --quorum 2 witnesses.vkeys
```

The log's pinned keys are always required. The verifier checks witness
signatures and their timestamps. Applications decide how recent a timestamp must be.

## Rust API

Create a `Publisher` once per log with a dedicated origin, key and protected
directory. Use `Publisher::open` on restart and `Publisher::vkeys` (or
`transparency::log_vkeys`) to get the keys to publish. A local lock cannot
coordinate independent copies of the signing key or state.

Call `journal.checkpoint(&mut publisher)` to sign a journal and
`journal.tlog_proof(seq, &note)` for a proof with the field list. On
[Raft](@/docs/raft.md), this signs the node’s committed, applied prefix.
Publication performs synchronous file I/O.

```rust
use factlog::transparency::{Checkpoint, Error, Vkey};

fn check(pinned: &Vkey, seq: u64, line: &[u8], proof: &str) -> Result<(), Error> {
    let head = Checkpoint::verify(factlog::transparency::proof_note(proof)?, std::slice::from_ref(pinned))?;
    match head.verify_proof(seq, line, proof) {
        Err(Error::Altered { fields, missing }) => {
            eprintln!("changed: {fields:?}, {missing} logged fields missing");
            Err(Error::Altered { fields, missing })
        }
        other => other,
    }
}
```

| What are you verifying? | Inclusion path | Detached C2SP proof |
|---|---|---|
| A factlog record and its embedded sequence | `verify_record` | `verify_proof` |
| Exact bytes at a position | `verify_leaf` | `verify_leaf_proof` |

All four methods take a one-based sequence. The first entry is sequence 1
in Rust and index 0 in a detached proof. `Checkpoint::verify_witnessed` adds
a witness quorum.

## External trees

To sign an existing log, append each entry to a `Tree` and call
`Publisher::checkpoint`. It checks the previous prefix and saves the signed
head. Repeating the same head returns the saved note.

```rust
use factlog::transparency::{Checkpoint, Publisher, Tree, Vkey, proof_note};

fn issue(entries: &[&[u8]], publisher: &mut Publisher, seq: u64)
    -> factlog::transparency::Result<String>
{
    let mut tree = Tree::default();
    for entry in entries {
        tree.append(entry);
    }
    let head = publisher.checkpoint(&tree)?;
    tree.tlog_proof(seq, &head)
}

fn check(bytes: &[u8], seq: u64, proof: &str, pinned: &[Vkey])
    -> factlog::transparency::Result<()>
{
    let head = Checkpoint::verify(proof_note(proof)?, pinned)?;
    head.verify_leaf_proof(seq, bytes, proof)
}
```

External leaves are plain RFC 9162 leaves of the exact bytes: they have no
fields to name. Validate and persist entries before signing. Keep the tree
between publications and append only new entries. For JSON Lines, preserve
the original encoding and any newline included in the leaf. Empty and binary
leaves are valid. Limit untrusted input sizes yourself.

For a witness quorum, collect cosignatures externally. Pass the authenticated
cosigned checkpoint to `tree.tlog_proof`. The recipient calls
`Checkpoint::verify_witnessed` on `proof_note(proof)?` before verifying inclusion.

## Format and cost

Each [record](@/docs/format.md), including signatures and outcomes, is one
[RFC 9162](https://www.rfc-editor.org/rfc/rfc9162#section-2) leaf over its
field digests: `SHA-256(0x00 ‖ d₁ ‖ … ‖ dₙ)`. A field digest is
`SHA-256(u32be(len(pointer)) ‖ pointer ‖ value)`, where the value is the
member's exact text in the line and the pointer its
[JSON Pointer](https://www.rfc-editor.org/rfc/rfc6901): `/v`, `/seq`, `/term`,
`/time`, `/kind`, `/owes` (if present), `/prev`, `/body` or `/json`, then
`/json/<key>` for each top-level member of a JSON object body of at most 64
members. Inner nodes hash two child digests with a `0x01` prefix. The empty
root is SHA-256 of empty input. `vectors/intact.leaves` lists every field,
leaf and root of the test journal.

| Input | Encoding and limits |
|---|---|
| [Checkpoint](https://c2sp.org/tlog-checkpoint) | Signed note up to 128 KiB, no extension lines. Origin and witness names up to 255 UTF-8 bytes |
| [vkey](https://c2sp.org/signed-note) | `name+keyid+base64(type ‖ key)`; log types 0x01 (Ed25519) and 0x06 (ML-DSA-44), witness types 0x04 and 0x06. Trust files up to 64 KiB |
| [Detached proof](https://c2sp.org/tlog-proof) | C2SP v1, up to 136 KiB. Index equals sequence minus one. A journal proof's `extra` line holds up to 72 field digests; it is used only after it hashes to the proven leaf |
| Consistency path | `prove consistency` emits a JSON array of lowercase hex digests. CLI limit of 8 KiB |

At one million records, an inclusion path needs at most 20 hashes (640 raw
bytes); the field list adds 32 bytes per field. The ML-DSA-44 signature adds
about 3.3 KB to each note. Each CLI generation scans the journal. An open
journal retains under 64 bytes of hashes per record plus allocation overhead
and generates paths in logarithmic time. File and object journals can export
a compact index with `tree().write_index(file)`. Restore and authenticate it
with `checkpoint.read_index(file)`.

A field leaf costs about 1.5 SHA-256 blocks per field. Measured with
`cargo run --release --example throughput --features transparency` on a
laptop, a journal of byte-body records opens with its tree at about 890 000
records per second, one of seven-member JSON objects at about 580 000.
Without the feature no tree is built.
