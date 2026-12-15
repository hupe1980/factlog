+++
title = "Merkle proofs and signed checkpoints in Rust"
description = "Verify a record offline or sign an existing log with factlog. Use RFC 9162 Merkle trees, C2SP checkpoints and witness signatures to check inclusion and growth."
weight = 55
[extra]
nav = "Merkle proofs"
+++

A Merkle proof lets a recipient verify one entry without downloading the log.
Send the exact bytes and a `.tlog-proof` file containing sibling hashes and a
signed checkpoint. The recipient needs a trusted origin, public key and
expected sequence number.

Use the CLI for factlog records or the [Rust API for external logs](#external-trees).

```sh
cargo install factlog --version 0.6.1 --locked --features transparency
cargo add factlog@0.6.1 --features transparency
```

## How do I issue a proof?

Choose a unique origin and a dedicated Ed25519 key. Create the key once in
a protected directory. Distribute the public key independently.

```sh
umask 077
factlog keygen > checkpoint.key
factlog pubkey < checkpoint.key > checkpoint.pub
```

For a stopped file journal, set `HEAD_6` to the independently saved head
at size six. The signer checks the exact head and rejects unfinished lines.

```sh
KEY=$(cat checkpoint.pub)
factlog checkpoint journal log.example "$HEAD_6" publisher --init < checkpoint.key > six.note
factlog prove record journal 3 > three.jsonl
factlog prove detached journal 3 log.example "$KEY" six.note > three.tlog-proof
```

Use `--init` once. The publisher locks its state directory and saves
`publisher/latest.note` before returning a checkpoint. Keep the directory
outside journal backups. Never redirect output to the state file.

## How do I verify a record offline?

Preserve the final newline. The CLI prints `ok` on success. A failed check
exits with status 1. Usage and file errors exit with status 2.

```sh
KEY=$(cat checkpoint.pub)
factlog verify-proof log.example "$KEY" 3 three.jsonl three.tlog-proof
```

Inclusion proves membership at the signed size. It cannot establish freshness
or the truth of a claim. The line discloses its entire body, metadata and previous
digest. Keep [personal data](@/docs/personal-data.md) out of records.

## How do I check that the log only grew?

Save the earlier note. Reuse the same publisher directory, key and origin.

```sh
factlog checkpoint journal log.example "$HEAD_9" publisher < checkpoint.key > nine.note
factlog prove consistency journal 6 9 > growth.proof
factlog verify-consistency log.example "$KEY" six.note nine.note growth.proof
```

A shorter journal or conflicting prefix stops publication. After a storage
failure, reopen the publisher. Recover missing state from the latest trusted
copy. Initializing a new directory loses rollback protection.

## How do I detect conflicting views?

Require independent witnesses that retain their previous checkpoints and
verify consistency. Choose quorums whose intersection contains an honest
witness. Pass a [cosigned note](https://c2sp.org/tlog-cosignature) to
`prove detached` and add a policy to the verification command.

```sh
factlog verify-proof log.example "$KEY" 3 three.jsonl three.tlog-proof \
  --quorum 2 first.example "$FIRST_KEY" second.example "$SECOND_KEY"
```

The log signature is always required. The verifier checks witness signatures
and their timestamps. Applications decide how recent a timestamp must be.

## Rust API

Create a `Publisher` once per log with a dedicated origin, key and protected
directory. Use `Publisher::open` on restart. A local lock cannot coordinate
independent copies of the signing key or state.

Call `journal.checkpoint(&mut publisher)` to sign a journal. On
[Raft](@/docs/raft.md), this signs the node’s committed, applied prefix.
Publication performs synchronous file I/O.

| What are you verifying? | Inclusion path | Detached C2SP proof |
|---|---|---|
| A factlog record and its embedded sequence | `verify_record` | `verify_proof` |
| Exact bytes at a position | `verify_leaf` | `verify_leaf_proof` |

All four methods take a one-based sequence. The first entry is sequence 1
in Rust and index 0 in a detached proof.

## External trees

To sign an existing log, append each entry to a `Tree` and call
`Publisher::checkpoint`. It checks the previous prefix and saves the signed
head. Repeating the same head returns the saved note.

```rust
use factlog::{PublicKey, transparency::{Checkpoint, Publisher, Tree, proof_note}};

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

fn check(bytes: &[u8], seq: u64, proof: &str, key: PublicKey)
    -> factlog::transparency::Result<()>
{
    let head = Checkpoint::verify(proof_note(proof)?, "log.example", key)?;
    head.verify_leaf_proof(seq, bytes, proof)
}
```

Validate and persist entries before signing. Keep the tree between publications
and append only new entries. For JSON Lines, preserve the original encoding
and any newline included in the leaf. Empty and binary leaves are valid.
Limit untrusted input sizes yourself.

For a witness quorum, collect cosignatures externally. Pass the authenticated
cosigned checkpoint to `tree.tlog_proof`. The recipient calls
`Checkpoint::verify_witnessed` on `proof_note(proof)?` before verifying inclusion.

## Format and cost

Each [record](@/docs/format.md), including signatures and outcomes, is one
[RFC 9162](https://www.rfc-editor.org/rfc/rfc9162#section-2) leaf.
Hash the exact line including LF with a `0x00` prefix. Hash each pair of
child digests with a `0x01` prefix. The empty root is SHA-256 of empty input.

| Input | Encoding and limits |
|---|---|
| [Checkpoint](https://c2sp.org/tlog-checkpoint) | Signed note up to 128 KiB. Origin and witness names up to 255 UTF-8 bytes |
| [Detached proof](https://c2sp.org/tlog-proof) | C2SP v1 draft, up to 132 KiB. Index equals sequence minus one. Unauthenticated `extra` data is ignored |
| Separate paths | `prove inclusion` and `prove consistency` emit JSON arrays of lowercase hex digests. CLI limit of 8 KiB |

At one million records, an inclusion path needs at most 20 hashes (640 raw
bytes). Each CLI generation scans the journal. An open journal retains
under 64 bytes of hashes per record plus allocation overhead and generates
paths in logarithmic time. File and object journals can export a compact
index with `tree().write_index(file)`. Restore and authenticate it with
`checkpoint.read_index(file)`.
