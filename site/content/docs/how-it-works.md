+++
title = "How it works"
description = "The ideas behind factlog: decided facts instead of commands, a SHA-256 hash chain anyone can check, published heads, signatures, and failover without a replication protocol of its own."
weight = 20
+++

## Facts, not commands

Many services keep a log of **commands** (“reserve seats for u-17”) and rebuild their
state by executing them again. Replaying a command decides again, against today's rules,
prices and clocks. Fix a rule, and last year's books change.

factlog keeps **decided facts** (“3 seats were granted to u-17 at 10:02, at this price”).
A fact carries everything the fold needs; folding never decides. A dispute from years ago
replays exactly as it ran, and correcting a rule changes only what you decide next.

factlog never interprets your bodies: a record is a kind and bytes. Your fold gives them
meaning.

## The chain

The journal is a file of JSON lines, one record per line:

```json
{"v":1,"seq":2,"term":1,"time":"2026-12-01T10:02:00.000Z","kind":"seats.granted","prev":"3f66a443…","json":{"user":"u-17","seats":3}}
```

`prev` is the SHA-256 of the previous line's exact bytes, including its newline. Change
any byte of a record, and the next record's `prev` no longer matches: the chain breaks,
and the journal refuses to open, naming the first broken record. Because the digest
covers the stored bytes, checking a link needs no special encoding knowledge, just
`sha256sum`. Every record has exactly [one valid encoding](@/docs/format.md), so two
readers can never disagree on what a line says.

## What a chain cannot prove

A chain shows that nothing **before** the last record changed. It cannot show that
nothing was **cut** from the end, or that the last record itself is unchanged: no later
link covers it. A journal missing its last record looks exactly like one that was never
longer, which is also what a crash mid-write leaves.

So factlog gives you the **head**, the last sequence number and digest. Publish it where
the writer cannot rewrite it, and [`check`](https://docs.rs/factlog/latest/factlog/struct.Journal.html#method.check)
against it later: a shorter journal is *truncated*, a different record at that position
is *forked*.

A chain is also not a signature. Anyone who can write the file can append well-chained
records, or rewrite the whole chain. [Signing](@/docs/signing.md) closes the first;
publishing heads closes the second.

## State, snapshots and the fold

Your service folds records into its state on start. A
[snapshot](@/docs/journal.md#snapshots) stores your folded state at a head, so a start
replays only what follows it. A snapshot is a cache: the journal stays the record.

## One writer, three ways to fail over

| | File | Object store | Raft group |
|---|---|---|---|
| One writer by | an OS file lock | create-only writes the store decides | the Raft election |
| Survives | crashes of the process | the death of the writing instance | the death of a node or the network splitting |
| Takeover | restart | open on another instance | automatic |

factlog has **no replication protocol of its own**. Home-made failover is where systems
lose acknowledged writes or keep writing after being replaced. On an object store, a
create-only conditional write decides the one writer; in a Raft group, openraft does. See
[Object store](@/docs/object-store.md) and [Raft](@/docs/raft.md).

## Personal data and erasure

A journal is never rewritten, so a name or an e-mail address in a record would outlive
any request to erase it. factlog keeps such bytes in a **spool** beside the journal and
puts a salted reference in the record. Erasing the entry leaves a journal that still
verifies and still proves what was decided. See [Personal data](@/docs/personal-data.md).
