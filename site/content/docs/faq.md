+++
title = "FAQ"
description = "When to use factlog and when not to; how it compares with databases, message brokers, event-store servers and Merkle-tree transparency logs."
weight = 120
+++

## When should I use factlog?

When a service makes decisions that must be provable later: grants, prices, approvals,
interventions, settlements. factlog keeps them as an embedded, append-only record that
your service folds into state and that anyone can verify, with failover when you need it.

## When should I not?

- You need ad-hoc queries over history: fold the journal into a database and query that.
- You need many independent writers appending at once: factlog has one writer per
  journal; use one journal per writer or per aggregate.
- You need to delete or rewrite records: a journal never forgets. Keep personal data in
  the [spool](@/docs/personal-data.md).

## How is it different from a database table?

A table is mutable: anyone with write access can change a row, and nothing shows it.
A journal is append-only and chained, so a change before the last record breaks the
chain, and a published head catches cuts. Many services use both: the journal is the
record, the table is a fold of it.

## From a message broker or stream?

Brokers move messages between services; they are not built as evidence, and a consumer
cannot verify that a stream was not altered. factlog is the record of what your service
decided; [owed deliveries](@/docs/deliveries.md) hand facts to a broker or an API at least
once.

## From an event-store server?

Event-store servers are databases you operate, query and scale. factlog is a library
inside your service with no server to run: a file, a bucket prefix, or a Raft group of
your own instances. It focuses on verifiability: a byte-exact format, a hash chain anyone
can check, and signatures.

## From a Merkle-tree transparency log?

Merkle-tree logs are built for very large public logs: they prove that one entry is
included, or that one version extends another, without downloading everything. factlog
uses a plain hash chain, sized for one service's decisions, that a `sha256sum` and `jq`
can check end to end.

## Why JSON Lines?

Because `jq`, `grep` and `sha256sum` should be enough to audit a journal. The digest
covers the stored bytes, so readers never need a canonical JSON encoder; factlog still
accepts exactly one encoding per record, so every reader agrees on what a line says.

## Can I change the format?

Version 1 is fixed by its [specification](@/docs/format.md) and test vectors. A format
change is a new version and a new major version of the crate.

## Which Rust version, which platforms?

Rust 1.89 or newer, on Linux, macOS and Windows. Owner-only file permissions apply
on Unix.
