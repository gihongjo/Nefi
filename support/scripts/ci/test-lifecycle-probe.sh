#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$ROOT_DIR"
PROBE=support/tools/connection-lifecycle
tmp_dir="$(mktemp -d)"
trap 'rm -r "$tmp_dir"' EXIT

echo "[ci] lifecycle probe evidence checks (no BPF load/attach)"
linux_files=("$PROBE/probe.go" "$PROBE/main_linux.go" "$PROBE/identity_linux.go" "$PROBE/cost_linux.go"
             "$PROBE/inflight_linux.go" "$PROBE/probe_test.go" "$PROBE/main_linux_test.go")
go test "$PROBE/btf-inspect/main.go" "$PROBE/btf-inspect/main_test.go"
if [ "$(go env GOOS)" = linux ]; then
  go test "${linux_files[@]}"
else
  go test "$PROBE/probe.go" "$PROBE/probe_test.go"
fi

for arch in amd64 arm64; do
  echo "[ci] lifecycle probe Linux $arch compile (not execution evidence)"
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o "$tmp_dir/probe-test-$arch" \
    "${linux_files[@]}"
done
