#!/bin/sh
# Check factlog's checkpoint vectors against filippo.io/torchwood and Go's crypto/mldsa.
# Needs Go 1.26 or later. Run from anywhere: scripts/interop/run.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
vectors="$here/../../vectors"
cd "$here"
secret=$(printf '42%.0s' $(seq 32))
go run . derive "$secret" log.example > "${TMPDIR:-/tmp}/factlog-derived.vkeys"
diff -u "$vectors/checkpoint.vkeys" "${TMPDIR:-/tmp}/factlog-derived.vkeys"
echo "ok: Go derives the same vkeys from the test key"
go run . verify "$vectors/checkpoint.note" "$vectors/checkpoint.vkeys"
# vectors/checkpoint.witnessed and witness.vkeys hold cosignatures torchwood made over
# checkpoint.note (ML-DSA-44 seed 0x05…, Ed25519 seed 0x06…); `cargo test` verifies them.
# To remake them after a format change:
#   go run . cosign ../../vectors/checkpoint.note w1.example 0505…05 mldsa
#   go run . cosign ../../vectors/checkpoint.note w2.example 0606…06 ed25519
