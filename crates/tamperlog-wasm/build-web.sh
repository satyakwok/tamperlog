#!/bin/sh
# Build the browser verifier into crates/tamperlog-wasm/web/pkg.
# Needs the wasm32-unknown-unknown target and wasm-bindgen-cli 0.2.130.
set -eu
cd "$(dirname "$0")/../.."
cargo build --release -p tamperlog-wasm --target wasm32-unknown-unknown
wasm-bindgen --target web --no-typescript --out-dir crates/tamperlog-wasm/web/pkg \
  target/wasm32-unknown-unknown/release/tamperlog_wasm.wasm
