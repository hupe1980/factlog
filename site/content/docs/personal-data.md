+++
title = "Personal data"
description = "Keep bytes that name a person out of an immutable journal: the spool stores them under a salted reference, and erasing an entry leaves a journal that still verifies."
weight = 60
+++

## The problem with immutable logs

A journal is never rewritten; that is what makes it evidence. But privacy law gives
people a right to erasure, and a name or an e-mail address in a record would outlive it.
Encrypting each record with one service key does not help: destroying the key erases
everyone.

## The spool

Put the bytes that name a person in the **spool** beside the journal, and keep only the
reference in the record:

```rust
let person = journal.spool().put(b"Ada Lovelace, ada@example.org")?;
journal.append(Fact::new("contact.added", person.to_string()))?;

let bytes = journal.spool().get(&person)?;      // Some(…) until erased
journal.spool().erase(&person)?;                 // the journal still verifies
```

- The reference is the SHA-256 of **32 random bytes of salt** and the entry. A plain hash
  of an e-mail address can be reversed by hashing guesses; this one says nothing once the
  entry and its salt are gone, and equal bytes put twice get different references.
- `get` returns the bytes only if they still hash to the reference; a changed entry is
  reported as corrupt, never returned.
- `erase` deletes the entry durably. The record keeps proving what was decided and when.

## What stays yours

factlog erases its own copy. Copies elsewhere are yours to handle:

- **Folded state and snapshots:** keep the reference in your state, not the bytes, and
  look the bytes up when you need them.
- **Backups and filesystem snapshots** of the journal directory.
- **Versioned buckets:** on an object store, an erased entry survives as an old version.
  Disable versioning for the spool prefix, or expire noncurrent versions.
