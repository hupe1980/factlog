+++
title = "How a hash chain makes an audit log tamper-evident"
description = "See how SHA-256 links, published heads and Ed25519 signatures expose changed records and missing history."
weight = 20
[extra]
nav = "How it works"
+++

## What does factlog store?

Store the decision and the values needed to rebuild state. For example, record
the number of seats granted and the agreed price. Replay can then use that
price even after the pricing rules change.

## The chain

The journal is a file of JSON lines, one record per line:

```json
{"v":1,"seq":2,"term":1,"time":"2026-12-01T10:02:00.000Z","kind":"seats.granted","prev":"3f66a443…","json":{"seats":3}}
```

`prev` is the SHA-256 of the previous line's exact bytes, including its newline. Change
any byte of a record, and the next record's `prev` no longer matches: the chain breaks,
and the journal refuses to open, naming the first broken record. Because the digest
covers the stored bytes, checking a link needs no special encoding knowledge, just
`sha256sum`. Every record has exactly [one valid encoding](@/docs/format.md), so two
readers can never disagree on what a line says.

## What a chain cannot prove

A chain detects a change that leaves the next link inconsistent. It cannot show that
nothing was **cut** from the end, or that the last record itself is unchanged: no later
link covers it. A journal missing its last record looks exactly like one that was never
longer, which is also what a crash mid-write leaves.

So factlog gives you the **head**, the last sequence number and digest. Publish it where
the writer cannot rewrite it, and [`check`](https://docs.rs/factlog/latest/factlog/struct.Journal.html#method.check)
against it later: a shorter journal is *truncated*, a different record at that position
is *forked*.

Anyone with write access can recompute the chain. [Trust a signing key](@/docs/signing.md)
to authenticate the writer. Use a [Merkle proof](@/docs/transparency.md) to
verify one record against a signed checkpoint without replaying the journal.

## State, snapshots and the fold

Your service folds records into its state on start. A
[snapshot](@/docs/journal.md#snapshots) stores your folded state at a head, so a start
replays only what follows it. A snapshot is a cache: the journal stays the record.

When old records are no longer needed, [prune](@/docs/journal.md#prune) them: your state
takes their place in the first line of the journal, and a record in the chain confirms that
the writer did it. What follows verifies as before.

## One writer, three ways to fail over

| | File | Object store | Raft group |
|---|---|---|---|
| One writer by | an OS file lock | create-only writes the store decides | the Raft election |
| Survives | crashes of the process | the death of the writing instance | one of three nodes down with a connected majority |
| Takeover | restart | open on another instance | automatic |

On an object store, a
create-only conditional write decides the one writer; in a Raft group, openraft does. See
[Object store](@/docs/object-store.md) and [Raft](@/docs/raft.md).

## Personal data and erasure

A record is never changed, so a name or an e-mail address in a record would outlive
any request to erase it. factlog keeps such bytes in a **spool** beside the journal and
puts a salted reference in the record. Erasing the entry leaves a journal that still
verifies and still proves what was decided. See [Personal data](@/docs/personal-data.md).
