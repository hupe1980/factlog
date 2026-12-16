+++
title = "factlog · Tamper-evident audit log for Rust"
description = "Embed a tamper-evident audit log in Rust. Verify SHA-256 chains, prove records offline and name what a copy changed, or sign an existing log with RFC 9162 Merkle proofs and post-quantum ML-DSA-44 checkpoints."
+++

```rust
use factlog::{Fact, Journal};

let mut journal = Journal::create("data/journal")?;
let head = journal.append_all([
    Fact::json("count", &3_u64)?,
    Fact::json("count", &5_u64)?.owe("export"),
])?;

// Keep this head outside the writer.
println!("{head}");
drop(journal);

// Reopen and check the recorded history.
let reader = Journal::open_read_only("data/journal")?;
reader.check(&head)?;
assert_eq!(reader.owed().len(), 1);
```
