+++
title = "Owed deliveries"
description = "A transactional outbox built into the journal: a decided fact and the deliveries it owes are written together, resumed after restarts and takeovers, and deduplicated by a stable id."
weight = 40
[extra]
nav = "Owed deliveries (outbox)"
+++

## The dual-write problem

A service decides something, saves it, and must tell another system: send an e-mail,
post to a ledger, notify a partner. Save first and crash before sending, and the message
is lost. Send first and crash before saving, and the receiver acted on a decision that
does not exist. This is the classic dual write; the usual cure is a *transactional
outbox*: store the message in the same transaction as the decision, and deliver it later.

factlog builds the outbox into the journal: **a fact names the deliveries it owes, in its
own record**. The decision and the obligation are one write, so there is no moment where
one exists without the other.

## What counts as the same delivery?

Keep the `Owed` value until the receiver confirms delivery. Both `Delivered` and
`Abandoned` must match the outstanding sequence, destination and delivery ID.
The ID binds the original record digest to the destination. A replica with identical
history can use the same receipt after failover. A different record at the same
position cannot settle it.

`settle_all` preserves input order. One missing, duplicated or mismatched delivery
rejects the whole batch. Raft checks again in committed order, so only one racing
settlement can write an outcome. Refresh `owed()` before retrying.

## Owe, deliver, settle

```rust
use factlog::{Fact, Outcome};

journal.append(Fact::json("seats.granted", &granted)?.owe("mailer").owe("billing"))?;

// On every start, and on a timer:
for owed in journal.owed() {
    let record = journal.record(owed.seq())?;
    match send(owed.to(), owed.id(), record.body()) {      // your transport
        Ok(()) => journal.settle(&owed, Outcome::Delivered)?,
        Err(e) if e.is_permanent() => journal.settle(&owed, Outcome::Abandoned)?,
        Err(_) => continue,                                 // owed again next time
    };
}
```

- `journal.owed()` lists what is owed, oldest first: the owing record, the destination,
  its kind and an **id**.
- `settle` appends an outcome record (`factlog.delivered` or `factlog.abandoned`); the
  delivery is no longer owed, after any restart. `settle_all` settles many in one write.
- A fact owes up to 16 destinations, each 1 to 64 bytes of `A-Z a-z 0-9 . _ : / -`.

## At least once, deduplicated by id

A delivery made just before a crash, but not yet settled, is owed again after the restart
or takeover. That is the only safe choice: factlog cannot know whether your transport's
last call arrived. So delivery is **at least once**, and the receiver deduplicates on
`owed.id()`: the SHA-256 of the owing record's digest and the destination. It is the same
on every instance, after every restart, in every copy of the journal; send it as an
`Idempotency-Key`.

## The queue is the journal

Outcomes are records, so the queue is rebuilt by replaying the journal: on the file
journal, on an object store after a takeover, and on every node of a Raft group. The
journal also keeps the history: when each delivery was owed, and when it was delivered
or abandoned.

factlog is strict about it. Callers cannot append `factlog.` kinds, and a journal that
holds an outcome for something that was not owed is broken at that record, so every
reader rebuilds the same queue. Folds usually skip
[`record.is_reserved()`](https://docs.rs/factlog/latest/factlog/struct.Record.html#method.is_reserved)
records.

```sh
factlog owed data/journal       # seq, destination, kind and id of each owed delivery
```
