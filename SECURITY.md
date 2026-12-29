# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through
[GitHub private vulnerability reporting](https://github.com/hupe1980/factlog/security/advisories/new).
Please do not open a public issue. You will get an acknowledgement within five working days.

A vulnerability is anything that lets a changed, cut or reordered journal verify, makes two
readers see different records in the same bytes, lets two writers both append, loses an
acknowledged record, passes off records cut from the start as pruned by the writer, drops a
record that still owes a delivery, lets a message signature pass for a journal signature, or keeps
erased spool bytes readable. Please also report acceptance of a forged checkpoint,
invalid Merkle proof or insufficient witness quorum, and a witness that cosigns a history
conflicting with one it already cosigned.

## Scope

factlog's guarantees, and what it does not protect (unsigned journals, cut tails without a
published head, the signing key, copies outside factlog, the Raft transport), are described
in [Guarantees and security](https://hupe1980.github.io/factlog/docs/guarantees/).

## Supported versions

Until 1.0, only the latest release receives fixes.
