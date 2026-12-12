#!/usr/bin/env bash
# Builds the SDK to WebAssembly and copies wasm_exec.js from the same Go toolchain, because the
# JavaScript loader must match the compiler version that produced the .wasm.
#
# Usage: wasm/build.sh [output-dir]      (default: wasm/dist)
#        wasm/build.sh --test            (runs the wasm package tests under Node.js)
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
goroot="$(go env GOROOT)"
# Go 1.24 moved the WASM support files from misc/wasm to lib/wasm.
wasmlib="$goroot/lib/wasm"
[ -d "$wasmlib" ] || wasmlib="$goroot/misc/wasm"

if [ "${1:-}" = "--test" ]; then
	cd "$root"
	GOOS=js GOARCH=wasm go test -count=1 -exec="$wasmlib/go_js_wasm_exec" ./wasm
	exit 0
fi

out="${1:-$root/wasm/dist}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
version="$(git -C "$root" describe --tags --always --dirty 2>/dev/null || echo dev)"

cd "$root"
GOOS=js GOARCH=wasm go build -ldflags "-X main.sdkVersion=$version" -o "$out/uledger-sdk.wasm" ./wasm
cp "$wasmlib/wasm_exec.js" "$out/wasm_exec.js"
echo "built $out/uledger-sdk.wasm ($version, $(go env GOVERSION))"
