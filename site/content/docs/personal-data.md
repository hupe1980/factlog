+++
title = "Erase personal data from an audit log"
description = "Store sensitive bytes in a separate spool. A salted reference lets you erase the spool entry while keeping the journal verifiable."
weight = 60
[extra]
nav = "Personal data"
+++

## How can I erase data without breaking the chain?

Put identifying bytes in the spool. Store only the salted reference in
the journal, snapshots and replayed state.

```rust
let person = journal.spool().put(b"Ada Lovelace, ada@example.org")?;
journal.append(Fact::new("contact.added", person.to_string()))?;

let bytes = journal.spool().get(&person)?;      // Some(…) until erased
journal.spool().erase(&person)?;                 // the journal still verifies
```

Each entry gets 32 random bytes of salt. Its reference is the SHA-256 digest
of the salt and entry. Storing the same bytes twice produces different references.
`get` checks the digest before returning any bytes. After `erase`, the journal
still verifies and `get` returns `None`.

## Where can copies remain?

Check backups, filesystem snapshots and any application state that retained
the original bytes, including the state you give to [`prune`](@/docs/journal.md#prune).
For versioned buckets, disable versioning on the spool prefix or expire old versions
separately.
