+++
title = "Documentation"
description = "Guides and reference for factlog: the journal, owed deliveries, signing, personal data, object-store and Raft failover, the CLI and the record format."
sort_by = "weight"
template = "docs-section.html"
page_template = "docs-page.html"
insert_anchor_links = "right"
+++

factlog is a Rust library. A service appends the facts it decided to a journal and folds
them back into its state on start. Every record carries the SHA-256 of the line before
it, so anyone can verify a journal without trusting the service that wrote it.

New here? Start with [Getting started](@/docs/getting-started.md), then read
[How it works](@/docs/how-it-works.md) for the ideas behind it. The API reference is on
[docs.rs](https://docs.rs/factlog).
