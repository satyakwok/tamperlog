// Headless browser test of the verifier page, with no dependencies beyond
// Node 22 and Chrome. It serves web/, loads vector files into the page as a
// user would (file picker and drag and drop), and checks the verdict shown.
// It also records every request the page makes: only its own files.
//
//   node crates/tamperlog-wasm/tests/browser.mjs [path-to-chrome]

import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join, resolve } from "node:path";

const here = resolve(import.meta.dirname, "..");
const web = join(here, "web");
const vectors = join(here, "..", "tamperlog", "tests", "vectors", "verify");
const files = join(vectors, "files");
const cases = JSON.parse(readFileSync(join(vectors, "cases.json"), "utf8"));
const chrome = process.argv[2] ?? process.env.CHROME ?? "google-chrome";

const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".wasm": "application/wasm" };
const server = createServer((req, res) => {
  const path = new URL(req.url, "http://x").pathname;
  const file = join(web, path === "/" ? "index.html" : path);
  if (!file.startsWith(web)) return res.writeHead(403).end();
  try {
    const body = readFileSync(file);
    res.writeHead(200, { "content-type": types[extname(file)] ?? "application/octet-stream" }).end(body);
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const origin = `http://127.0.0.1:${server.address().port}`;

const profile = mkdtempSync(join(tmpdir(), "tamperlog-chrome-"));
const proc = spawn(chrome, [
  "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
  `--user-data-dir=${profile}`, "--remote-debugging-port=0", "about:blank",
], { stdio: ["ignore", "ignore", "pipe"] });
const wsUrl = await new Promise((ok, fail) => {
  let err = "";
  proc.stderr.on("data", (d) => {
    err += d;
    const m = err.match(/DevTools listening on (ws:\/\/\S+)/);
    if (m) ok(m[1]);
  });
  proc.on("exit", () => fail(new Error(`chrome exited: ${err}`)));
});

const ws = new WebSocket(wsUrl);
await new Promise((r) => ws.addEventListener("open", r));
let nextId = 1;
const pending = new Map();
const listeners = [];
ws.addEventListener("message", (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) {
    const { ok, fail } = pending.get(msg.id);
    pending.delete(msg.id);
    msg.error ? fail(new Error(JSON.stringify(msg.error))) : ok(msg.result);
  } else if (msg.method) {
    listeners.forEach((l) => l(msg));
  }
});
const send = (method, params = {}, sessionId) =>
  new Promise((ok, fail) => {
    const id = nextId++;
    pending.set(id, { ok, fail });
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });

const { targetId } = await send("Target.createTarget", { url: "about:blank" });
const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
const page = (method, params) => send(method, params, sessionId);
const requests = [];
listeners.push((m) => {
  if (m.method === "Network.requestWillBeSent" && m.sessionId === sessionId) {
    requests.push(`${m.params.request.method} ${m.params.request.url}`);
  }
});
await page("Network.enable");
await page("Page.enable");
await page("Runtime.enable");
await page("DOM.enable");

const evaluate = async (expression) => {
  const r = await page("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails));
  return r.result.value;
};
const waitFor = async (expression, ms = 10000) => {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await evaluate(expression)) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`timed out waiting for ${expression}`);
};

async function open() {
  await page("Page.navigate", { url: `${origin}/` });
  await waitFor("document.body && document.body.dataset.ready === 'true'");
}

async function pick(selector, path) {
  const { root } = await page("DOM.getDocument", {});
  const { nodeId } = await page("DOM.querySelector", { nodeId: root.nodeId, selector });
  await page("DOM.setFileInputFiles", { nodeId, files: [path] });
}

let failures = 0;
// Compare as JSON with object keys sorted, so member order does not matter.
const canon = (v) =>
  JSON.stringify(v, (_, x) =>
    x && typeof x === "object" && !Array.isArray(x)
      ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1)))
      : x);
const check = (name, got, want) => {
  const ok = canon(got) === canon(want);
  console.log(`${ok ? "ok  " : "FAIL"} ${name}: ${JSON.stringify(got)}${ok ? "" : ` (want ${JSON.stringify(want)})`}`);
  if (!ok) failures++;
};

const shown = () =>
  evaluate(`({ result: document.getElementById("result").dataset.result,
               row: document.getElementById("result").dataset.rowId,
               text: document.getElementById("verdict").textContent })`);

// Through the file pickers.
for (const name of ["ok_keyed", "broken_payload_edited", "truncated_tail_deleted", "key_epoch_unknown"]) {
  const c = cases.find((x) => x.name === name);
  await open();
  await evaluate(`document.getElementById("keys").value = ${JSON.stringify(c.keys ?? "")}`);
  if (c.anchors) await pick("#anchors-file", join(files, c.anchors));
  await pick("#export-file", join(files, c.export));
  await waitFor(`document.getElementById("result").dataset.result !== "none"`);
  const s = await shown();
  check(`${name} (file picker)`, [s.result, s.row], [c.expected.result, String(c.expected.row_id ?? "")]);
  if (name === "broken_payload_edited") check("broken text", s.text, "BROKEN at row 3: payload hash mismatch");
  if (name === "ok_keyed") check("ok text", s.text.startsWith("OK: 5 rows"), true);
  if (name === "truncated_tail_deleted") check("truncated text", s.text.startsWith("TRUNCATED: anchored row 5"), true);
}

// Through drag and drop, with the file contents passed in from here.
for (const name of ["ok_keyed", "broken_payload_edited", "truncated_tail_deleted"]) {
  const c = cases.find((x) => x.name === name);
  await open();
  const exportText = readFileSync(join(files, c.export), "utf8");
  const anchorsText = c.anchors ? readFileSync(join(files, c.anchors), "utf8") : "";
  await evaluate(`(() => {
    document.getElementById("keys").value = ${JSON.stringify(c.keys ?? "")};
    const drop = (id, text, fileName) => {
      const dt = new DataTransfer();
      dt.items.add(new File([text], fileName));
      document.getElementById(id).dispatchEvent(new DragEvent("drop", { dataTransfer: dt, bubbles: true, cancelable: true }));
    };
    if (${JSON.stringify(anchorsText)}) drop("anchors-drop", ${JSON.stringify(anchorsText)}, "anchors.jsonl");
    drop("export-drop", ${JSON.stringify(exportText)}, "chain.jsonl");
  })()`);
  await waitFor(`document.getElementById("result").dataset.result !== "none"`);
  // Anchors are read asynchronously too; wait for the final verdict.
  await waitFor(`document.getElementById("result").dataset.result === ${JSON.stringify(c.expected.result)}`, 3000).catch(() => {});
  const s = await shown();
  check(`${name} (drag and drop)`, [s.result, s.row], [c.expected.result, String(c.expected.row_id ?? "")]);
}

// The same JSON as the CLI for every shared case, through the page's module.
await open();
for (const c of cases) {
  const exportText = readFileSync(join(files, c.export), "utf8");
  const anchorsText = c.anchors ? readFileSync(join(files, c.anchors), "utf8") : "";
  const got = await evaluate(`import("./pkg/tamperlog_wasm.js").then((m) =>
    JSON.parse(m.verify(${JSON.stringify(exportText)}, ${JSON.stringify(anchorsText)},
      ${JSON.stringify(c.keys ?? "")}, ${c.min_epoch ?? "undefined"})))`);
  // The CLI-only --chain check is not part of the page.
  if (c.chain) continue;
  const strip = (o) => Object.fromEntries(Object.entries(o).filter(([k]) => k !== "message"));
  check(`json ${c.name}`, strip(got), strip(c.expected));
}

check("the page's own files were requested", requests.some((r) => r.endsWith("_bg.wasm")), true);
const foreign = requests.filter((r) => !r.startsWith(`GET ${origin}/`));
check("requests only for the page's own files", foreign, []);

const exited = new Promise((r) => proc.on("exit", r));
await send("Browser.close").catch(() => proc.kill());
await exited;
ws.close();
server.close();
// Helper processes may still be writing to the profile; removal is best effort.
await new Promise((r) => setTimeout(r, 300));
try {
  rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
} catch {}
if (failures) {
  console.log(`${failures} failed`);
  process.exit(1);
}
console.log("all passed");
