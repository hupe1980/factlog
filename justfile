# factlog tasks. `just` lists them; `just ci` runs what CI runs.

msrv := "1.89"

# List the recipes.
default:
    @just --list --unsorted

# Format the code.
fmt:
    cargo fmt

# Clippy with and without the optional backends, warnings as errors.
lint:
    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo clippy --all-targets --all-features -- -D warnings

# Run the tests, with and without the optional backends.
test:
    cargo test --locked
    cargo test --locked --all-features

# Run the tests on the minimum supported Rust version.
msrv:
    cargo +{{msrv}} test --locked --all-features

# Check advisories, licences and sources of every dependency.
deny:
    cargo deny check

# Build the API docs, warnings as errors.
doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

# Everything CI checks, except the store drill.
ci: lint test msrv deny doc site-build

# The failover drill against MinIO and SeaweedFS (needs Docker).
drill:
    scripts/drill.sh

# The object-store simulation with more seeds (default 10 000).
simulate runs="10000":
    FACTLOG_SIM_RUNS={{runs}} cargo test --release --features object-store --test simulation -- --nocapture

# Replay one simulation seed.
replay seed:
    FACTLOG_SIM_SEED={{seed}} cargo test --features object-store --test simulation -- --nocapture

# The Raft failover drill: kill the leader under load.
raft-drill:
    cargo test --release --features raft --test raft_drill -- --nocapture

# Rewrite the test vectors. A diff there is a format change: a new major version.
bless:
    FACTLOG_BLESS=1 cargo test --test vectors
    git diff --stat -- vectors

# Measure append and verify throughput on this machine.
bench:
    cargo run --release --example throughput

# Run an example, e.g. `just example outbox` or `just example raft raft`.
example name features="":
    cargo run --example {{name}} {{ if features == "" { "" } else { "--features " + features } }}

# Preview the website at http://127.0.0.1:1111.
site:
    cd site && zola serve

# Build the website (checks internal links).
site-build:
    cd site && zola build

# Check every link on the website, external ones included (needs network).
site-check:
    cd site && zola check

# Check what `cargo publish` would upload, without uploading.
package:
    cargo package --list
    cargo package
