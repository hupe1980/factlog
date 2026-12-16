+++
title = "Sign and verify records with Ed25519"
description = "Authenticate journal writers, pin trusted keys and rotate signing keys without losing access to earlier records."
weight = 50
[extra]
nav = "Signing"
+++

## Why sign

A writer with storage access can recompute the chain or append a forged
delivery outcome. Pin the writer's public key to accept only signed history.
Keep a [published head](@/docs/cli.md) to detect rollback.

## Keys

```sh
factlog keygen > journal.key                 # the writer's secret: keep it out of the journal's storage
factlog pubkey < journal.key > journal.pub   # give this to readers
```

Keys are Ed25519, 32 bytes as 64 hex digits. A `SigningKey` never prints its secret, and
it is zeroized when dropped.

## Sign and trust

```rust
use factlog::{Journal, PublicKey, SigningKey};

let key: SigningKey = std::fs::read_to_string("journal.key")?.trim().parse()?;
let mut journal = Journal::options().create(true).sign_with(key.clone()).open("data/journal")?;

let public: PublicKey = std::fs::read_to_string("journal.pub")?.trim().parse()?;
let reader = Journal::options().read_only(true).trust(public).open("data/journal")?;
assert_eq!(reader.unsigned(), 0);
```

- **Every append ends with a signature record** over the new head, in the same write.
  Because a head commits to every record before it, one signature covers the whole
  journal up to it. Signing costs nothing measurable next to the `fsync`.
- **Every reader verifies every signature** against the key it names; a signature that
  does not verify breaks the journal. `signers()` lists the keys, in order of first
  signature.
- **Without trusted keys a signature proves integrity, not origin:** whoever rewrites a
  copy can sign it with a key of their own. Compare `signers()` with the keys you expect,
  or trust them.
- **A reader that trusts keys** ends the journal at the last signature by a trusted key.
  Records after it were written by no trusted writer: they are not read, not in the head,
  and owed deliveries are as of that point. A signature by any other key breaks the
  journal.
- **`unsigned()` counts the records after the last signature** on every reader: those it
  left out, and those it read without trusted keys.
- Snapshots are signed too; trusting readers skip any that are not.

## Crashes, downgrades, adoption

- A crash between a batch and its signature leaves records no one acknowledged. The next
  signing writer drops them and reports them in `unsigned()`.
- **Once signed, always signed:** a writer without a key refuses to open a signed
  journal, so no unsigned record is ever acknowledged in it.
- A writer with a key that opens an unsigned journal signs its head, vouching for the
  history it verified.

## Several writers, rotation

Give each instance its own key and `trust` the others': every signature names its key,
so every record is attributable. To rotate, trust the old and the new public key, switch
writers to the new key, then drop the old one from readers once its records are behind a
published head you keep.

## Sign your own messages

The journal's key also signs the service's own messages (reports, receipts), so the
service holds one secret and peers trust one public key (use a separate key if the
messages and the journal have different readers: whoever trusts the key trusts both):

```rust
let signature = key.sign("report.v1", &report);   // a factlog::Signature
public.verify("report.v1", &report, &signature)?; // Error::Signature if not
```

- The **context** names the kind of message. A signature verifies only under its own
  context, for its own message.
- No message signature passes for a journal head or snapshot: the signed bytes carry a
  [prefix of their own](@/docs/format.md#message-signatures). Peers without factlog
  verify with any Ed25519 library over those bytes.
- `PublicKey` and `Signature` convert to and from raw bytes (`as_bytes`, `to_bytes`,
  `from_bytes`), print and parse as hex, and serialize as strings.

## Post-quantum

Record signatures are Ed25519. A future quantum computer could forge them. The signed
[checkpoints](@/docs/transparency.md#which-key-should-a-verifier-pin) of the
`transparency` feature carry an ML-DSA-44 signature beside the Ed25519 one, derived
from the same secret. A verifier that pins the ML-DSA-44 key keeps that evidence
when Ed25519 falls: every record under the checkpoint stays bound to its root.

## What signing does not do

A trusting reader stops at the last trusted signature, so records **cut** from the end
are not detected by signatures alone. Publish heads and
[check](@/docs/how-it-works.md#what-a-chain-cannot-prove) against them.
