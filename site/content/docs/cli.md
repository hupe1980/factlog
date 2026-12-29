+++
title = "Verify an audit log from the command line"
description = "Verify a Rust audit log, check a saved head, list pending deliveries and validate individual records with the factlog CLI."
weight = 90
[extra]
nav = "CLI and auditing"
+++

```sh
cargo install factlog --locked
```

For individual records, signed checkpoints, growth proofs and witnesses, see
[transparency commands](@/docs/transparency.md). Install the CLI with `--features transparency`.

## How do I verify a backup?

Compare the stopped copy with a head saved independently of the writer.
For a signed journal, supply the trusted public key.

```sh
factlog verify data/journal --exact-head "$PUBLISHED_HEAD" --key "$PUBLIC_KEY"
```

Omit `--key` for unsigned journals. Use `--head` instead of `--exact-head`
when later appends are allowed.

## Core commands

```text
factlog verify <JOURNAL> [--json] [OPTIONS]
factlog head <JOURNAL> [OPTIONS]
factlog owed <JOURNAL> [OPTIONS]
factlog keygen
factlog pubkey < <KEY FILE>
```

`JOURNAL` is a journal directory, its `journal.jsonl`, or `-` for standard input.

| Command | Does |
|---|---|
| `verify` | Checks every link and signature. With `--head`, that the journal still holds a published head (not truncated, not forked). |
| `head` | Prints the head as `seq:digest`, to publish it. |
| `owed` | Lists the deliveries still owed: sequence, destination, kind, id. |
| `keygen` | Prints a new signing key. Keep it secret. |
| `pubkey` | Prints the public key of the signing key on standard input. |

## Verification options

All three readers apply the requested checks before printing records, heads
or deliveries. Use one anchor per command.

| Option | Requirement |
|---|---|
| `--head SEQ:DIGEST` | The accepted history contains this head. Later appends are allowed. |
| `--exact-head SEQ:DIGEST` | The complete input ends at this head. Implies `--strict`. |
| `--strict` | No torn final line or, with trusted keys, unsigned tail. |
| `--key PUBLIC_KEY` | Require a valid signature. Repeat to allow additional signers. |

Without strict mode a torn final line is ignored. With keys, every signer must
be allowed and the accepted prefix ends at the last trusted signature.
Without keys, unsigned records are allowed and signatures are still checked.

In Rust, use `Verifier::new().trust(key).require_signature().exact_head(head).verify(reader)`.
Use `.head(head)` for a growing journal.

## Automation

```sh
factlog verify - --json --strict --key "$PUBLIC_KEY" --head "$PUBLISHED_HEAD" < journal.jsonl
```

For a parsed command, `--json` writes one newline-terminated object to stdout.
Version 1 includes `version`, `verdict` (`pass`, `fail`, `error`), `reason`,
`accepted_head`, `pruned_head`, `signed_head`, `trusted_signature`, `unsigned_records` and
`dropped_bytes`. `pruned_head` is the last record the writer [pruned](@/docs/journal.md#prune).
Heads use `seq:digest`. Unavailable heads and counts are null.
A failed check has no accepted head. Only a successful keyed check can report
`trusted_signature: true`. Reasons are `ok`, `unsigned`, `incomplete`, `untrusted`,
`broken`, `unconfirmed`, `truncated`, `forked`, `extended`, `pruned` and `io`. A valid
extension fails only an exact check. `unconfirmed` means that the first records are missing
and no accepted record says that the writer dropped them. `pruned` means that the head you
gave is older than the first record kept: compare a newer one. Reports omit paths, record
contents and keys. Usage errors go to stderr. Check the exit code even if output is incomplete.

| Exit code | Means |
|---|---|
| 0 | accepted prefix or complete input, as requested |
| 1 | integrity, signature, completeness or published-head check failed |
| 2 | nothing was judged: usage or I/O error, or a head older than the pruned records |

To export outstanding deliveries from a validated backup, run

```sh
factlog owed data/journal --exact-head "$PUBLISHED_HEAD" --key "$PUBLIC_KEY"
```

`pubkey` accepts a 64-digit hexadecimal secret with an optional LF or CRLF.

## Without factlog

The format is plain JSON Lines, so an auditor needs nothing but standard tools:

```sh
# Check the link from line 1 to line 2.
sed -n 1p journal.jsonl | sha256sum
sed -n 2p journal.jsonl | jq -r .prev

# Check every link.
prev=$(printf '0%.0s' $(seq 64)); n=0
while IFS= read -r line; do
  n=$((n + 1))
  [ "$(printf '%s' "$line" | jq -r .prev)" = "$prev" ] || echo "broken at $n"
  prev=$(printf '%s\n' "$line" | sha256sum | cut -d' ' -f1)
done < journal.jsonl
echo "head $n:$prev"

# Read JSON bodies in place.
jq -c 'select(.json) | .json' journal.jsonl
```

In a [pruned journal](@/docs/format.md#pruned-journals), line 1 is the base: start with
`prev` set to its `digest`, continue at line 2, and compare the SHA-256 of line 1 with the
`base` in the `factlog.pruned` record.

The full rules are in the [record format](@/docs/format.md), with test vectors for other
implementations.
