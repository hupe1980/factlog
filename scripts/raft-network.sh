#!/usr/bin/env bash
# Build the test harness offline, then run each voter in its own network namespace.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
image=rust:1.93-slim-bookworm
user="$(id -u):$(id -g)"
network="factlog-${work##*.}"
bridge=
voters=()
cleanup() {
    local rc=$? container
    for container in "${voters[@]:-}"; do
        [[ -n $container ]] || continue
        if ((rc)); then docker logs "$container" >&2 || true; fi
        docker rm -f "$container" >/dev/null || true
    done
    if [[ -n $bridge ]]; then docker network rm "$bridge" >/dev/null || true; fi
    rm -r -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

echo "Building the locked Linux test harness"
mkdir "$work/out"
cargo vendor --quiet --locked --versioned-dirs "$work/vendor" >/dev/null
COPYFILE_DISABLE=1 tar -cf - Cargo.toml Cargo.lock README.md src tests examples vectors -C "$work" vendor |
    docker run --rm -i --network none --user "$user" -v "$work/out:/out" \
        -e CARGO_HOME=/tmp/cargo -e CARGO_PROFILE_TEST_DEBUG=0 -w /tmp "$image" sh -ec '
        tar --warning=no-unknown-keyword -xf -
        mkdir .cargo
        printf "%s\n" "[source.crates-io]" "replace-with = \"vendor\"" "[source.vendor]" "directory = \"vendor\"" >.cargo/config.toml
        cargo test --quiet --locked --offline --features raft --test raft_tls --no-run -j 3
        cp "$(find target/debug -type f -executable -name "raft_tls-*")" /out/runner
        FACTLOG_TEST_KEYS=/out /out/runner --exact --ignored network::credentials
    '

out="$work/out"
bridge=$(docker network create --internal "$network")
start_voter() {
    local id=$1
    voters[id]=$(docker run -d --network "$network" --network-alias "node-$id" \
        --user "$user" --cap-drop ALL --read-only -v "$out/runner:/runner:ro" \
        -v "$out/$id:/node" -w /node -e FACTLOG_TEST_VOTER="$id" "$image" \
        /runner --ignored --exact network::voter --nocapture)
}

# Wait for an atomic report from any of the specified voters.
wait_report() {
    local name=$1 id deadline=$((SECONDS+30))
    shift
    while ((SECONDS < deadline)); do
        for id in "$@"; do
            if [[ -f $out/$id/$name ]]; then reporting=$id; return; fi
            if [[ $(docker inspect -f '{{.State.Running}}' "${voters[$id]}") != true ]]; then
                echo "Voter $id stopped before $name" >&2
                return 1
            fi
        done
        sleep 0.1
    done
    echo "Timed out waiting for $name on voters $*" >&2
    return 1
}

start_voter 2
start_voter 1
wait_report purged 1 2
echo "Voter $reporting purged its log. Starting the empty third voter."
start_voter 3
for id in 1 2 3; do
    wait_report ready "$id"
    cmp "$out/1/ready" "$out/$id/ready"
done
echo "Recovered head and pending delivery: $(cat "$out/1/ready")"
touch "$out"/{1,2,3}/elect
wait_report leader 1 2 3
leader=$reporting
echo "Killing confirmed leader $leader"
docker kill "${voters[$leader]}" >/dev/null
for id in 1 2 3; do
    if ((id != leader)); then touch "$out/$id/advance"; fi
done
for id in 1 2 3; do
    if ((id != leader)); then wait_report "done" "$id"; fi
done
echo "Both survivors applied the extension. Restarting voter $leader."
touch "$out/$leader/restart"
docker start "${voters[$leader]}" >/dev/null
wait_report "done" "$leader"
touch "$out"/{1,2,3}/stop
for id in 1 2 3; do
    [[ $(docker wait "${voters[$id]}") == 0 ]]
    docker logs "${voters[$id]}" 2>&1 | grep -E '^(late voter|survivor|restarted voter)' || true
    cmp "$out/1/done" "$out/$id/done"
    cmp "$out/1/data/journal/journal.jsonl" "$out/$id/data/journal/journal.jsonl"
done
echo "All three signed journals match. Final head and pending delivery: $(cat "$out/1/done")"
