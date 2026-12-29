+++
title = "Merkle proofs, post-quantum checkpoints and witnesses"
description = "Prove one log record offline in Rust, name the fields a copy changed and detect a forked log with C2SP witnesses and ML-DSA-44 checkpoints."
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
cargo install factlog --locked --features transparency
cargo add factlog --features transparency
```

## How do I issue a proof?

Choose a unique origin and a dedicated key. Create the key once in a
protected directory. `factlog vkey` prints the log's ML-DSA-44 verifier key.
Publish it independently of the proofs.

```sh
umask 077
factlog keygen > checkpoint.key
factlog vkey log.example < checkpoint.key > log.vkey
```

For a stopped file journal, set `HEAD_6` to the independently saved head
at size six. The signer checks the exact head and rejects unfinished lines.

```sh
factlog checkpoint journal log.example "$HEAD_6" publisher --init < checkpoint.key > six.note
factlog prove record journal 3 > three.jsonl
factlog prove detached journal 3 log.vkey six.note > three.tlog-proof
```

Use `--init` once. The publisher locks its state directory and saves
`publisher/latest.note` before returning a checkpoint. Keep the directory
outside journal backups. Never redirect output to the state file.

## Which key should a verifier pin?

Every checkpoint carries two signatures under the origin: an Ed25519 log
signature and an ML-DSA-44 [checkpoint cosignature](https://c2sp.org/tlog-cosignature)
(post-quantum, NIST FIPS 204). Both keys derive from the one 32-byte secret.

A trust file holds vkeys, one per line; every key in it must have signed.
Pin the ML-DSA-44 vkey. For a verifier that cannot check ML-DSA-44, print the
Ed25519 one with `factlog vkey log.example --ed25519`. A verifier that accepts
Ed25519 alone is only as strong as Ed25519.

Any [C2SP](https://c2sp.org/signed-note) verifier reads the note. The
signatures and witness requests are tested against
[torchwood](https://pkg.go.dev/filippo.io/torchwood), an independent Go implementation.

## How do I verify a record offline?

Preserve the final newline. The CLI prints `ok` on success. A failed check
exits with status 1. Status 2 means that nothing was judged: wrong usage, an unreadable
file, unusable keys or a position outside the log.

```sh
factlog verify-proof log.vkey 3 three.jsonl three.tlog-proof
```

If the line differs from the logged record, the proof's field list names what changed:

```text
factlog: record differs from the logged one at /time, /json/amount
```

Inclusion proves membership at the signed size, not the truth of a claim. For
freshness, [require recent witnesses](#how-fresh-is-a-checkpoint). The line
discloses its entire body, metadata and previous digest. Keep [personal data](@/docs/personal-data.md) out of records.

A detached proof of a journal record carries one SHA-256 digest per field.
A field with few possible values can be guessed from its digest, so share a
proof as you share its record. `Tree::tlog_proof` makes a proof without the
field list, which proves the record just the same but names nothing.

## How do I check that the log only grew?

Save the earlier note. Reuse the same publisher directory, key and origin.

```sh
factlog checkpoint journal log.example "$HEAD_9" publisher < checkpoint.key > nine.note
factlog prove consistency journal 6 9 > growth.proof
factlog verify-consistency log.vkey six.note nine.note growth.proof
```

A shorter journal or conflicting prefix stops publication. After a storage
failure, reopen the publisher. Recover missing state from the latest trusted
copy. Initializing a new directory loses rollback protection.

A [pruned](@/docs/journal.md#prune) journal still proves every record it holds, and growth
from any size at or after the cut. Prune no further than the checkpoints your verifiers and
witnesses hold: growth from an older one returns `Error::Pruned`.

## How do I detect conflicting views?

A signing key can sign two histories, one for each reader. An independent
[witness](https://c2sp.org/tlog-witness) remembers the last checkpoint it
cosigned and cosigns the next one only if it extends that. A verifier that
requires a quorum of witnesses sees the history they all saw.

The log asks, starting from the size the witness last cosigned (0 at first):

```sh
factlog prove extension journal 0 log.vkey nine.note > request
```

The witness runs elsewhere, with its own key and state directory:

```sh
factlog keygen > witness.key
factlog vkey w1.example < witness.key > w1.vkey                                  # publish this
factlog cosign w1.example log.vkey w1-state request --init < witness.key > w1.sig
```

Append the signature lines of all witnesses to the note, in any order, and use
it like any other note:

```sh
cat nine.note w1.sig w2.sig > witnessed.note
cat w1.vkey w2.vkey > witnesses.vkeys
factlog verify-checkpoint log.vkey witnessed.note --quorum 2 witnesses.vkeys --max-age 86400
```

Use `--init` once per log. If the request starts from another size, the witness
names the right one. If the log signed two histories of one size, it says so:
keep both notes, they prove it.

The request is a standard C2SP message, so a public witness takes it unchanged:

```sh
curl --data-binary @request https://witness.example/add-checkpoint > w2.sig
```

Protect the witness's state directory like the publisher's: a witness that
forgets can be made to vouch for a second history. It trusts the first
checkpoint it sees, so start it early. Choose quorums whose intersection
contains an honest witness.

## How fresh is a checkpoint?

An old checkpoint stays valid forever, so a log could withhold newer records.
Each cosignature carries the time at which the witness vouched for the
checkpoint as the latest it knew. `--max-age SECONDS` rejects a note unless the
whole quorum signed within that time. It also rejects a time more than five minutes
ahead of your clock. Cosigning an unchanged log again, from its own size, renews the time;
the latest one counts. In Rust, call `Checkpoint::check_age` or read `Checkpoint::witnessed_at`.

A witness refuses to sign while its clock is behind its last cosignature.

## Which witness keys count?

A witness file holds witness vkeys: ML-DSA-44 (type 0x06) or Ed25519 (type
0x04). Each name counts once, whichever of its keys signed, and two names must not
share a key. A witness named like the log's origin is refused: that name is the log's own. The log's pinned
keys are always required. Every `verify-` command takes `--quorum`;
`verify-consistency` applies the maximum age to the newer note.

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

Use `verify_record` and `verify_proof` only for logs of factlog records. For other leaves
use the `leaf` methods: a leaf is not marked as one kind or the other.

To run a witness, create a `Witness` once per log and answer requests. Transport
is yours: the request and the returned line are the body and the response of a
C2SP `add-checkpoint` call.

```rust
use factlog::transparency::{Error, Witness};

fn answer(witness: &mut Witness, request: &str) -> (u16, String) {
    match witness.cosign(request) {
        Ok(line) => (200, line),
        Err(Error::Conflict { cosigned }) => (409, format!("{cosigned}\n")),
        Err(Error::Journal(_) | Error::Argument(_) | Error::PublicationUncertain) =>
            (500, String::new()), // our own state or clock: look, then reopen
        Err(refused) => (422, refused.to_string()),
    }
}
```

The log makes requests with `journal.tree().witness_request(old, &note)`, on Raft with
`journal.witness_request(old, &note)`. A C2SP server also answers 400, 403 and 404 for
malformed requests, bad signatures and unknown logs.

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

For a witness quorum, make a request with `tree.witness_request` and append the
signature lines to the note. Pass the authenticated cosigned checkpoint to
`tree.tlog_proof`. The recipient calls `Checkpoint::verify_witnessed` on `proof_note(proof)?` before verifying inclusion.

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
| [Witness request](https://c2sp.org/tlog-witness) | C2SP `add-checkpoint` body, up to 132 KiB and 63 proof hashes. The answer is one signature line, about 3.3 KB |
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
laptop, a journal of byte-body records opens with its tree at about 840 000
records per second, one of seven-member JSON objects at about 560 000.
Without the feature no tree is built. A witness cosigns in about 9 ms, of which
8 ms is the durable save, whatever the size of the log.
