#!/usr/bin/env bash
# The failover drill (tests/drill.rs) against MinIO and SeaweedFS in Docker.
#
#   scripts/drill.sh            start both stores, run the drill, remove the containers
#   KEEP=1 scripts/drill.sh     leave the containers running
set -euo pipefail

MINIO_IMAGE="${MINIO_IMAGE:-cgr.dev/chainguard/minio:latest}"
MC_IMAGE="${MC_IMAGE:-cgr.dev/chainguard/minio-client:latest}"
SEAWEEDFS_IMAGE="${SEAWEEDFS_IMAGE:-chrislusf/seaweedfs:latest}"
export AWS_ACCESS_KEY_ID=factlog AWS_SECRET_ACCESS_KEY=factlog-secret FACTLOG_DRILL_BUCKET=factlog

cleanup() {
  [ -n "${KEEP:-}" ] || docker rm -f factlog-minio factlog-seaweedfs >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker run -d --name factlog-minio -p 9000:9000 \
  -e MINIO_ROOT_USER="$AWS_ACCESS_KEY_ID" -e MINIO_ROOT_PASSWORD="$AWS_SECRET_ACCESS_KEY" \
  "$MINIO_IMAGE" server /data >/dev/null
docker run -d --name factlog-seaweedfs -p 8333:8333 "$SEAWEEDFS_IMAGE" server -s3 >/dev/null

wait_for() { # name url
  for _ in $(seq 1 60); do
    curl -s -o /dev/null "$2" && return 0
    sleep 1
  done
  echo "drill: $1 did not start" >&2
  docker logs "factlog-$1" >&2 || true
  exit 1
}
wait_for minio http://127.0.0.1:9000/minio/health/live
wait_for seaweedfs http://127.0.0.1:8333/

docker run --rm --network container:factlog-minio \
  -e MC_HOST_local="http://$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY@127.0.0.1:9000" \
  "$MC_IMAGE" mb --ignore-existing local/factlog >/dev/null
for _ in $(seq 1 30); do
  curl -sf -X PUT http://127.0.0.1:8333/factlog >/dev/null && break
  sleep 1
done

FACTLOG_DRILL="minio=http://127.0.0.1:9000;seaweedfs=http://127.0.0.1:8333" \
  cargo test --release --locked --features object-store,transparency --test drill -- --ignored --nocapture
