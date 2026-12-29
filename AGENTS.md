# AGENTS.md

## Build and test

```sh
just ci        # fmt, clippy, tests (all features), MSRV, cargo deny, docs, website
just drill     # failover drill on MinIO and SeaweedFS (Docker)
```

`just` lists every recipe: the simulation (`just simulate`, `just replay <seed>`), the
Raft drill, benchmarks, examples and the website (`just site`).

`vectors/` and `site/content/docs/format.md` fix the record format. `just bless`
regenerates the vectors; a diff there is a format change.

## Rules

- factlog knows no domain and no stack: no profile, platform or product names in code,
  docs or tests.
- Never weaken the chain: a change to existing records is a new major version, a new reserved
  kind that older readers refuse a new minor version. Both need new test vectors.
- No replication protocol of our own: object store or openraft only.
- Bytes that name a person never go into a record; only their digest does.
- `#![forbid(unsafe_code)]`; no `unwrap` or `expect` outside tests (clippy denies them).

## Website

`site/` is a Zola 0.23 site (landing page and docs): `just site` to preview, `just site-build`
to check internal links. Keep it in step with the code: API names, limits and
measured numbers.

## Release

Set the version in `Cargo.toml` and turn `## x.y.z (unreleased)` in `CHANGELOG.md` into
`## x.y.z`, then push the tag `vx.y.z`. `.github/workflows/release.yml` runs the full CI, checks, publishes
to crates.io by trusted publishing (environment `crates-io`, no stored token) and creates
the GitHub release from the changelog entry.

## Never

- Publish, tag or push without the maintainer's confirmation.
