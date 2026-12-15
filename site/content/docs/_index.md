+++
title = "Documentation"
description = "Guides and reference for factlog: the journal, owed deliveries, signing, personal data, object-store and Raft failover, the CLI and the record format."
sort_by = "weight"
template = "docs-section.html"
page_template = "docs-page.html"
insert_anchor_links = "right"
+++

factlog stores a tamper-evident audit log in JSON Lines. Append decisions,
track deliveries and verify a saved head with the Rust API or the CLI.

New here? Start with [Getting started](@/docs/getting-started.md), then read
[How it works](@/docs/how-it-works.md) for the ideas behind it. The API reference is on
[docs.rs](https://docs.rs/factlog).
