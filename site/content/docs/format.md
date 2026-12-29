+++
title = "Audit log file format: hash-chained JSON Lines"
description = "Format version 1, byte for byte. Check canonical JSON Lines, SHA-256 links, signatures and object-store segments against the factlog test vectors."
weight = 100
[extra]
nav = "Record format"
+++

This page fixes the bytes of a factlog journal, so that anyone can write a checker
without reading factlog's code. The [test vectors](https://github.com/hupe1980/factlog/tree/main/vectors)
are part of this specification; where they and this text disagree, that is a bug to
report.

**Stability:** a change to the bytes or meaning of an existing record is a new format
version and a new major version of the crate. A new reserved kind is a new minor version;
a reader that does not know it refuses the journal.

## The journal file

A journal is one file, `journal.jsonl`, in UTF-8: records, one per line, each terminated
by a single `\n` (0x0A). There is no header and no trailer. Only a
[pruned journal](#pruned-journals) starts with another line, its base.

Bytes after the last `\n` are an **unfinished append** (a crash mid-write), not a record.
Readers ignore them and should report how many there were; a writer removes them before
it appends. A record is acknowledged only after its whole line, including the `\n`, is on
stable storage. No line, including its `\n`, is longer than **16 MiB** (16 777 216 bytes).

## A record

Each line is a JSON object with exactly these members, in exactly this order, with no
whitespace between tokens:

```text
{"v":1,"seq":<seq>,"term":<term>,"time":"<time>","kind":"<kind>","prev":"<prev>","body":"<base64>"}
{"v":1,"seq":<seq>,"term":<term>,"time":"<time>","kind":"<kind>","prev":"<prev>","json":<json>}
{"v":1,"seq":<seq>,"term":<term>,"time":"<time>","kind":"<kind>","owes":["<to>",…],"prev":"<prev>",…}
```

| Member | Rule |
|---|---|
| `v` | The format version: `1`. |
| `seq` | 1 for the first record, then each record one more. A decimal integer without sign or leading zeros, at most 2⁶⁴−1. |
| `term` | The writer session, a decimal integer ≥ 1, never lower than the previous record's. A file writer uses one more than the last record's term; an object-store writer `max(last term + 1, claimed segment)`; a Raft group the Raft term of the entry. |
| `time` | When the record was appended, by the writer's clock: `YYYY-MM-DDTHH:MM:SS.mmmZ` (UTC, exactly 24 characters), a valid date from 1970 to 9999, seconds 00–59. Time is information, not an order: it may go backwards. |
| `kind` | 1 to 128 bytes of `A-Z a-z 0-9 . _ : / -`. Kinds starting with `factlog.` are reserved (below). |
| `owes` | Optional, present only when the record owes deliveries: 1 to 16 destinations, each 1 to 64 bytes of the kind characters, no two alike, in the writer's order. |
| `prev` | The digest of the previous line (below) as 64 lowercase hex digits; 64 zeros for `seq` 1. |
| `body` | The body bytes in base64 (RFC 4648 §4, standard alphabet, padded, canonical: unused bits are zero). |
| `json` | The body bytes, exactly one JSON value (RFC 8259) without leading or trailing whitespace. |

A record has exactly one of `body` and `json`. The body is at most **8 MiB** (decoded
bytes for `body`, raw bytes for `json`); either way a reader hands the caller the body
bytes, and `json` only lets people read it in place.

Exactly one encoding of a record is valid. A line that a JSON parser would read as the
same object but is written differently (whitespace, member order, escapes, uppercase hex,
a duplicate or unknown member, a leading zero, `\r\n`) is broken.

## The chain

The **digest** of a line is the SHA-256 of its exact bytes **including** its `\n`.
Readers hash the bytes they read; they never re-encode a record to hash it.

A journal is intact when every line is a valid record and, for every line *k* > 1,
`prev` of line *k* equals the digest of line *k*−1. The **head** is the `seq` and digest
of the last record, or `0` and 64 zeros for an empty journal.

A checker reports the **first** line that fails any rule on this page. A change to line
*k* shows at *k* (it no longer parses) or at *k*+1 (its digest no longer matches). A
change to the last line, or records cut from the end, cannot show in the chain alone:
compare with a head published earlier.

```sh
sed -n 1p journal.jsonl | sha256sum     # the digest of line 1 (shasum -a 256 on macOS)
sed -n 2p journal.jsonl | jq -r .prev   # the same 64 hex digits
```

## Heads

A head is written `<seq>:<digest>`, for example
`6:4596cc456308ee1d941906a8f1680b885b5f43f1a3c744f92c077fa4a062bd14`. Compared with a
head published earlier, a journal is:

| Journal | Result |
|---|---|
| holds record `seq` with that digest | **ok** (it may have grown since) |
| ends before `seq` | **truncated** |
| holds record `seq` with another digest | **forked** |

## Reserved kinds

`factlog.delivered`, `factlog.abandoned`, `factlog.signed` and `factlog.pruned` are the
only valid kinds starting with `factlog.`; any other is broken. Reserved records have a
`json` body and no `owes`.

### Owed deliveries

A record with `owes` owes one delivery to each destination. An **outcome** record settles
one:

```text
{…,"kind":"factlog.delivered","prev":"…","json":{"seq":<owing record>,"to":"<destination>"}}
{…,"kind":"factlog.abandoned","prev":"…","json":{"seq":<owing record>,"to":"<destination>"}}
```

- The body is exactly `{"seq":N,"to":"…"}`, without whitespace.
- It must settle a delivery owed at that point: owed by an earlier record and not settled
  yet. Anything else is broken at the outcome record.
- Replaying yields the deliveries still owed. Each has an **identity**: the SHA-256 of the
  owing record's 32-byte digest, the byte `/` and the destination, as 64 lowercase hex
  digits.

### Signatures

```text
{…,"kind":"factlog.signed","prev":"…","json":{"key":"<public key>","sig":"<signature>"}}
```

- `key` is a 32-byte Ed25519 public key and `sig` a 64-byte signature, lowercase hex
  (64 and 128 digits); the body has exactly these two members, without whitespace.
- The signed message is the 16 bytes `factlog/v1/head\n`, the sequence of the record
  **before** the signature as 8 bytes big-endian, and that record's 32-byte digest (0 and
  zeros for an empty journal). The chain commits every earlier record, so one signature
  covers the journal up to it.
- Every reader verifies every signature against the key it names (RFC 8032, rejecting
  small-order keys and non-canonical signatures); one that does not verify is broken.
- A reader that **trusts** keys also refuses signatures by other keys, and ends the
  journal at the last signature record, the **signed head**. It does not read the records
  after it, and owed deliveries are as of the signed head.

The test key of the vectors is 32 bytes of `0x42`; its public key is in
[`vectors/signed.pub`](https://github.com/hupe1980/factlog/blob/main/vectors/signed.pub). Never use it for anything else.

### Pruned journals

A writer may drop the records up to a sequence *N*. The first line of the journal is then
a **base** that stands for them:

```text
{"v":1,"base":<N>,"digest":"<digest>","term":<term>,"tree":["<root>",…],"owed":[{"seq":<seq>,"to":"<to>","kind":"<kind>","id":"<identity>"},…],"state":"<base64>"}
```

| Member | Rule |
|---|---|
| `base` | *N*, the last dropped record, at least 1. |
| `digest`, `term` | That record's digest and term. The next line is record *N*+1, and its `prev` is this digest. |
| `tree` | The roots of the complete subtrees of the [Merkle tree](@/docs/transparency.md#format-and-cost) of records 1 to *N*, largest first: one for each 1 bit of *N*. |
| `owed` | The deliveries owed after record *N*, ordered by `seq`, then `to`, each with its identity. |
| `state` | Bytes of the writer's choice, at most 8 MiB decoded: its state after record *N*. |

A record further on **confirms** the base. Its body names *N* and the SHA-256 of the whole
base line, including its `\n`:

```text
{…,"kind":"factlog.pruned","prev":"…","json":{"seq":<N>,"base":"<sha256>"}}
```

- Like a record, a base has exactly one valid encoding and at most 16 MiB.
- `seq` in a `factlog.pruned` record is at least 1 and below the record's own sequence.
- A journal that starts with a base is broken unless a `factlog.pruned` record in the
  accepted part names both its *N* and its digest. With trusted keys that record must be
  covered by a trusted signature. A checker reports the first kept record.
- A base anywhere but in the first line is broken. A `factlog.pruned` record in a journal
  that still holds the records it names changes nothing: a crash came before the rewrite.
- A head published before *N* can be neither confirmed nor refuted.

A reader learns from the base what it would have learned from the dropped records, and
trusts it exactly as far as the record that confirms it.

### Message signatures

`SigningKey::sign(context, message)` signs, with pure Ed25519, the 16 bytes
`factlog/v1/sign\n`, the length of the context in bytes as 8 bytes big-endian, the context
(UTF-8) and the message. Verify it over the same bytes, strictly as above; its prefix keeps
it from passing for a head or snapshot signature. [`vectors/message.sig`](https://github.com/hupe1980/factlog/blob/main/vectors/message.sig)
holds one by the test key, with the signed bytes.

## Beside the journal

These files live in the same directory. They are not part of the chain.

| Path | Holds |
|---|---|
| `LOCK` | Locked by the one writer. Empty. |
| `snapshots/<seq, 20 digits>.snap` | `{"v":1,"seq":<seq>,"digest":"<record digest at seq>","state":"<sha256 of state>"}` and `\n`, then the state bytes. A signing writer adds `,"key":"…","sig":"…"` after `state`, signing `factlog/v1/snapshot\n`, the sequence (8 bytes big-endian), the head digest and the state digest. Valid only if the journal holds that digest at `seq`. |
| `spool/<reference>` | 32 bytes of random salt, then the entry. The reference is the SHA-256 of the whole file, as 64 lowercase hex digits. Deleted on erase. |
| `base.next` | A base about to become the first line. The next writer finishes or removes it. |
| `*/.tmp-*` | Writes in progress; removed by the next writer. |

## Object stores

An object journal keeps the same lines in numbered **segments**,
`<prefix>/segments/<n, 20 digits>.jsonl` for n = 1, 2, 3, …

- A segment holds zero or more complete records, ends with `\n` (or is empty), and is at
  most 64 MiB. It is written once, create-only (`If-None-Match: *`), and never changed.
- The journal is the concatenation of the segments in number order, after the base if
  there is one; every rule above applies to it. Numbers are contiguous from 1: a missing
  number is broken.
- An empty segment is a writer's **claim**: a writer that opens the journal writes one at
  the next number, so no older writer can write after it.
- A **chunk**, `<prefix>/chunks/<first, 20 digits>-<last, 20 digits>.jsonl`, holds the
  concatenation of segments first..last (at most 64 MiB; a reader ignores a longer one),
  written once, create-only. It is a copy for faster reading and may disappear when a
  longer one replaces it. A reader may take any chunks that do not overlap and read
  segments where no chunk does; either way the chain must verify across what it reads.
- A **base object**,
  `<prefix>/bases/<last>-<N>-<term>-<sha256>.jsonl` (three numbers of 20 digits, then the
  digest of its first line), holds the base for record *N* and every kept record up to the
  end of segment `last`. It takes the place of segments 1 to `last`. The `factlog.pruned`
  record that confirms it has the term in the name. Of several confirmed bases the one with
  the highest *N* counts.
- After a prune, segments 1 to `last` are overwritten with empty objects. They are never
  deleted: a delayed create must not reuse their numbers. An empty object with the same
  name ending in `.swept` says that this is done.
- A signature record is the last record of its segment or chunk; records after the last
  signature within one segment or chunk are broken.
- Snapshots (`<prefix>/snapshots/…`) and spool entries (`<prefix>/spool/…`) have the same
  bytes as in a directory. Objects under the prefix with other names are ignored.

## Raft nodes

A node of a Raft group keeps its journal in `<dir>/journal/journal.jsonl`, in exactly this
format, and every node's file is the same bytes: each entry's records carry the entry's
Raft term and the time the leader stamped on it. `<dir>/raft/` holds the node's
consensus state; it is not part of the format.

## Test vectors

[`vectors/MANIFEST`](https://github.com/hupe1980/factlog/blob/main/vectors/MANIFEST) lists every journal file and what a checker must say about it (its header describes the others):
intact journals with their heads, a pruned journal, unfinished appends, and one file per
way a journal can break. [`vectors/intact.heads`](https://github.com/hupe1980/factlog/blob/main/vectors/intact.heads) lists the head after each record of
`intact.jsonl`. A conforming checker agrees with every line of both.

The transparency vectors fix the proof formats: [`vectors/intact.leaves`](https://github.com/hupe1980/factlog/blob/main/vectors/intact.leaves)
lists each record's [fields](@/docs/transparency.md#format-and-cost), their digests and
leaves, and the tree root; `checkpoint.note` and `checkpoint.vkeys` are a checkpoint of
`intact.jsonl` with its two vkeys; `record-3.tlog-proof` is a detached proof with its field
list; `checkpoint.witnessed` and `witness.vkeys` hold cosignatures written by an
independent implementation, `checkpoint.cosigned` and `cosigner.vkey` one by a factlog witness.
