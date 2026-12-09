#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="v0.7.2"
BPF_SOURCE="internal/ebpf/tcp_unified.bpf.o"
BPF_EMBED="internal/bpfobject/tcp_unified.bpf.o"
OUTPUT="dist/monitor-agent-${VERSION}-linux-amd64"

export CGO_ENABLED=0
export GOOS=linux
export GOARCH=amd64
export GOAMD64=v1

echo "[BUILD] Network Monitor Agent ${VERSION}"

echo "[1/6] Checking BPF object"

test -s "$BPF_SOURCE"

if [[ internal/ebpf/tcp_unified.bpf.c -nt "$BPF_SOURCE" || \
      internal/ebpf/vmlinux.h -nt "$BPF_SOURCE" ]]; then
    echo "[ERROR] BPF object is older than its source files"
    echo "[ERROR] Recompile BPF before building the agent"
    exit 1
fi

echo "[2/6] Synchronizing embedded BPF object"

mkdir -p internal/bpfobject dist

cp "$BPF_SOURCE" "$BPF_EMBED"

cmp "$BPF_SOURCE" "$BPF_EMBED"

echo "[3/6] Running tests"

go test ./...

echo "[4/6] Building static binary"

go build \
    -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o "$OUTPUT" \
    ./cmd/monitor-agent

echo "[5/6] Verifying binary"

file "$OUTPUT"

file "$OUTPUT" | grep -q 'statically linked'

echo "[6/6] Generating checksum"

(
    cd dist
    sha256sum "$(basename "$OUTPUT")" \
        > "$(basename "$OUTPUT").sha256"
)

echo
echo "[OK] Release build completed"

ls -lh "$OUTPUT" "${OUTPUT}.sha256"

cat "${OUTPUT}.sha256"
