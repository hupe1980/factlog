#!/bin/sh
# Check factlog's checkpoint vectors against filippo.io/torchwood and Go's crypto/mldsa.
# Needs Go 1.26 or later. Run from anywhere: scripts/interop/run.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
vectors="$here/../../vectors"
cd "$here"
work=$(mktemp -d /tmp/factlog-interop.XXXXXX) # short: it holds a Unix socket
pids=
cleanup() {
  for pid in $pids; do kill "$pid" 2>/dev/null || true; done
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

secret=$(printf '42%.0s' $(seq 32))
go run . derive "$secret" log.example > "$work/derived.vkeys"
diff -u "$vectors/checkpoint.vkeys" "$work/derived.vkeys"
echo "ok: Go derives the same vkeys from the test key"
go run . verify "$vectors/checkpoint.note" "$vectors/checkpoint.vkeys"
go run . verify "$vectors/checkpoint.cosigned" "$vectors/cosigner.vkey"
echo "ok: torchwood accepts the cosignature of a factlog witness"

# An independent C2SP witness server accepts factlog's requests, first contact and growth.
version=$(go list -m -f '{{.Version}}' filippo.io/torchwood)
for tool in litewitness liteagent witnessctl; do
  GOBIN="$work" go install "filippo.io/torchwood/cmd/$tool@$version"
done
(cd "$here/../.." && cargo build --quiet --locked --features transparency)
target=$(cd "$here/../.." && cargo metadata --no-deps --format-version 1 |
  sed 's/.*"target_directory":"\([^"]*\)".*/\1/')
factlog="$target/debug/factlog"
cd "$work"
./witnessctl add-log -origin log.example
./witnessctl add-key -origin log.example -key "$(head -n 1 "$vectors/checkpoint.vkeys")"
./witnessctl gen-witness-key -name lite.example -key-file w.pem > lite.vkey 2> key.log
fingerprint=$(grep -o 'SHA256:[A-Za-z0-9+/]*' key.log)
wait_for() { # COMMAND: until it succeeds, at most 10 s
  for _ in $(seq 100); do
    if "$@" 2> /dev/null; then return; fi
    sleep 0.1
  done
  cat ./*.log >&2
  exit 1
}
./liteagent -listen=agent.sock -key-file=w.pem 2> agent.log &
pids=$!
wait_for test -S agent.sock
./litewitness -listen=127.0.0.1:7384 -ssh-agent=agent.sock -name=lite.example \
  -key="$fingerprint" 2> witness.log &
pids="$pids $!"
wait_for curl -s -o /dev/null http://127.0.0.1:7384/

echo "$secret" > log.key
head -n 1 "$vectors/checkpoint.vkeys" > log.vkey
submit() { # OLD_SIZE LINES [--init]: checkpoint the first LINES records and have them cosigned
  rm -rf journal && mkdir journal
  head -n "$2" "$vectors/intact.jsonl" > journal/journal.jsonl
  "$factlog" checkpoint journal log.example "$("$factlog" head journal)" log ${3:-} \
    < log.key > note
  "$factlog" prove extension journal "$1" log.vkey note > request
  status=$(curl -s -o response -w '%{http_code}' --data-binary @request \
    http://127.0.0.1:7384/add-checkpoint)
}
accepted() {
  test "$status" = 200 || { echo "litewitness: HTTP $status" >&2; cat response >&2; exit 1; }
  cat note response > witnessed
  "$factlog" verify-checkpoint log.vkey witnessed --quorum 1 lite.vkey --max-age 600
}
submit 0 3 --init
accepted
submit 3 6
accepted
submit 3 6 # already at 6: 409 with the size to start from
test "$status" = 409 && test "$(cat response)" = 6
echo "ok: litewitness cosigns first contact and growth, and names the size after a conflict"

# vectors/checkpoint.witnessed and witness.vkeys hold cosignatures torchwood made over
# checkpoint.note (ML-DSA-44 seed 0x05…, Ed25519 seed 0x06…); `cargo test` verifies them.
# To remake them after a format change:
#   go run . cosign ../../vectors/checkpoint.note w1.example 0505…05 mldsa
#   go run . cosign ../../vectors/checkpoint.note w2.example 0606…06 ed25519
