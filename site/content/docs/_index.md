+++
title = "Rust audit log documentation"
description = "Learn how to append, replay and verify a Rust audit log with factlog. Guides for Merkle proofs, witnesses, signing, the outbox and Raft."
sort_by = "weight"
template = "docs-section.html"
page_template = "docs-page.html"
insert_anchor_links = "right"
+++

factlog stores a tamper-evident audit log in JSON Lines. Append decisions,
track deliveries and verify a saved head with the Rust API or CLI. To disclose
one record, use a [Merkle proof](@/docs/transparency.md). For an existing
log, [sign an external tree](@/docs/transparency.md#external-trees).

New here? Start with [Getting started](@/docs/getting-started.md), then read
[How it works](@/docs/how-it-works.md) for the ideas behind it. The API reference is on
[docs.rs](https://docs.rs/factlog).
