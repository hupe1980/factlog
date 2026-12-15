+++
title = "factlog · Tamper-evident audit log for Rust"
description = "Append decisions to a SHA-256 hash chain, verify signed JSON Lines and track pending deliveries with factlog. Use local files, object storage or Raft."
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
