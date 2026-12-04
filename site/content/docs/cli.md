+++
title = "CLI and auditing"
description = "Verify a factlog journal from the command line or with standard tools: verify, head, owed, keygen and pubkey, exit codes, and checking links with sha256sum and jq."
weight = 90
+++

```sh
cargo install factlog
```

## Commands

```text
factlog verify <JOURNAL> [--head <SEQ:DIGEST>] [--key <PUBLIC KEY>]...
factlog head <JOURNAL> [--key <PUBLIC KEY>]...
factlog owed <JOURNAL> [--key <PUBLIC KEY>]...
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

`--key` trusts signatures by that public key (repeat it for several); the journal then
ends at the last trusted signature, and records after it are not read. Without `--key`
every signature is still checked, and `verify` names the signers so you can judge them.

| Exit code | Means |
|---|---|
| 0 | intact (and holds the published head) |
| 1 | broken, truncated or forked: do not fold or extend it |
| 2 | usage or I/O error |

```console
$ factlog verify data/journal --head 1:68e2f0ba… --key 2152f8d1…
ok: 6 records, head 6:4596cc45…
ok: holds the published head 1:68e2f0ba…
ok: signed by a trusted key up to 6:4596cc45…
signer: 2152f8d1…
```

Output never contains raw control characters from a journal or a path.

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

The full rules are in the [record format](@/docs/format.md), with test vectors for other
implementations.
