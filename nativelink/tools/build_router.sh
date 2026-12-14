#!/bin/sh
set -eu
NR_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
NR_GO=${NATIVELINK_GO:-go}
NR_OUTPUT=${1:-"$NR_ROOT/build/router"}
mkdir -p "$NR_OUTPUT"
NR_OUTPUT=$(CDPATH= cd -- "$NR_OUTPUT" && pwd)
cd "$NR_ROOT/router"
"$NR_GO" test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$NR_GO" build -trimpath -buildvcs=false \
  -gcflags=all=-l \
  -ldflags '-s -w -X main.version=0.2.0-dev' \
  -o "$NR_OUTPUT/nativelink" ./cmd/nativelink
cp -R "$NR_ROOT/router/overlay" "$NR_OUTPUT/overlay"
mkdir -p "$NR_OUTPUT/overlay/usr/ikuai/bin"
cp "$NR_OUTPUT/nativelink" "$NR_OUTPUT/overlay/usr/ikuai/bin/nativelink"
cp "$NR_ROOT/router/settings.example.json" "$NR_OUTPUT/settings.example.json"
printf '%s\n' "Built NativeLink router service and overlay: $NR_OUTPUT"
