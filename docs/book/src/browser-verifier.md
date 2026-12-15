<!-- llms: Verify an export and its anchors in the browser; nothing is uploaded. -->

# Browser verifier

[Open the verifier](verify/index.html).

Drop an export file and its anchors file, paste the keys, and the page shows the verdict and the same JSON as `tamperlog verify --json`.

It runs in your browser. Files and keys are read on your machine and never uploaded.
The page is static: its Content-Security-Policy only allows loading its own files, and it sends no requests after loading.
Save the page to verify offline.

## For an auditor

1. Get the export (`chain.jsonl`) and the anchors (`anchors.jsonl`) from separate people: the anchors from whoever keeps them away from the database.
2. Get the keys over a separate channel. A keyed chain cannot be checked without them: the page reports `key_epoch_unknown`.
3. Open the page, drop both files, paste the keys, read the verdict.

## From JavaScript

The verifier is `tamperlog-wasm`, built with wasm-bindgen:

```js
import init, { verify } from "./pkg/tamperlog_wasm.js";
await init();
const report = JSON.parse(verify(exportText, anchorsText, "1:<64 hex chars>", undefined));
if (report.result !== "ok") throw new Error(JSON.stringify(report));
```

`verify(export_text, anchors_text, keys_spec, min_epoch)` takes `""` for no anchors or no keys.
Build it with `crates/tamperlog-wasm/build-web.sh`.
