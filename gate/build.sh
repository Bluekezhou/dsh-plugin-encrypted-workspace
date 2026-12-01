#!/usr/bin/env bash
# Build bin/gocryptfs-gate: gocryptfs v2.7.0 plus the pidgate process filter.
# All Go caches and the downloaded toolchain live under /var/tmp (workspace rule).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT="$HERE/../bin/gocryptfs-gate"
VERSION=v2.7.0
WORK=${DSH_GATE_WORK:-/var/tmp/dsh-plugin-encrypted-workspace-go}
export GOPATH="$WORK/gopath" GOMODCACHE="$WORK/gopath/pkg/mod" GOCACHE="$WORK/gocache"
export GOTOOLCHAIN=${GOTOOLCHAIN:-go1.26.11} GOFLAGS=-mod=mod CGO_ENABLED=0
GO=${GO:-$(command -v go || echo /home/bluecake/tools/go/bin/go)}
mkdir -p "$WORK"
SRC_MOD=$("$GO" mod download -json "github.com/rfjakob/gocryptfs/v2@$VERSION" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["Dir"])')
SRC="$WORK/src-$VERSION"
rm -rf -- "${SRC:?}"
cp -r -- "$SRC_MOD" "$SRC"
chmod -R u+w -- "$SRC"
mkdir -p "$SRC/internal/pidgate"
cp -- "$HERE"/pidgate/*.go "$SRC/internal/pidgate/"
(cd "$SRC" && git apply -p1 "$HERE/gocryptfs-$VERSION.patch")
(cd "$SRC" && "$GO" vet ./internal/pidgate/ &&
  "$GO" build -tags without_openssl -trimpath \
    -ldflags "-X main.GitVersion=$VERSION-pidgate" -o "$OUT.tmp" .)
mv -f -- "$OUT.tmp" "$OUT"
"$OUT" -version
