+++
title = "Signing"
description = "Sign every append with Ed25519 so readers never see records written without the key; key handling, trusted readers, crash and downgrade behaviour, rotation."
weight = 50
+++

## Why sign

A chain proves that nothing was changed, not **who** wrote it. Anyone who can write the
journal's storage can append well-chained records: a forged fact, or a forged outcome
that silently drops an owed delivery. Signing closes that.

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
let mut journal = Journal::options().create(true).sign_with(key).open("data/journal")?;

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

## What signing does not do

A trusting reader stops at the last trusted signature, so records **cut** from the end
are not detected by signatures alone. Publish heads and
[check](@/docs/how-it-works.md#what-a-chain-cannot-prove) against them.
