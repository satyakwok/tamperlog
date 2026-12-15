# tamperlog in the browser

[tamperlog](../../README.md) verification compiled to WebAssembly, and a
static page that verifies an export and its anchors file by drag and drop.
Everything runs in the page: files and keys never leave the machine. The
page's Content-Security-Policy only allows loading its own files.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130
crates/tamperlog-wasm/build-web.sh
python3 -m http.server -d crates/tamperlog-wasm/web 8000   # open http://127.0.0.1:8000
```

From JavaScript:

```js
import init, { verify } from "./pkg/tamperlog_wasm.js";
await init();
const report = JSON.parse(verify(exportText, anchorsText, "1:<64 hex chars>", undefined));
if (report.result !== "ok") throw new Error(JSON.stringify(report));
```

`verify(export_text, anchors_text, keys_spec, min_epoch)` returns the same
JSON as `tamperlog verify --json`. Pass `""` for no anchors or no keys.

`node crates/tamperlog-wasm/tests/browser.mjs` checks the page in headless
Chrome on the shared vectors.
