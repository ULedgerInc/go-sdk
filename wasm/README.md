# WebAssembly build

This package compiles the SDK to WebAssembly for the TypeScript SDK. Loading the module registers a
global `uledger` object whose functions create and load wallets, sign and verify messages, sign
transactions and sign the proof of possession a delegated wallet creation needs.

Every function returns `{ success, error, data }`. The module keeps no state between calls, so the
JavaScript side holds the wallet, private key included, and passes it back for each signature.

## Build

```bash
wasm/build.sh                 # writes wasm/dist/uledger-sdk.wasm and wasm/dist/wasm_exec.js
wasm/build.sh path/to/output  # writes both files somewhere else
```

Ship the two files together. `wasm_exec.js` is the loader that comes with the Go toolchain, and it
only works with a `.wasm` built by the same Go version, so copy both from one build. The script
stamps the module with `git describe`, which `getSDKInfo()` reports as its version.

## Test

The package only compiles for `GOOS=js GOARCH=wasm`, so `go build ./...` and `go test ./...` skip
it. Run its tests under Node.js with:

```bash
wasm/build.sh --test
```

## Clock

Transactions carry a signed timestamp from the local clock, and nodes reject one more than 60
seconds old or 30 seconds ahead. A machine whose clock is far off will see its transactions
rejected at submission.
