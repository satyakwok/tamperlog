// Everything here runs locally. The only requests are for this page's own
// files (enforced by the Content-Security-Policy in index.html).
import init, { verify, version } from "./pkg/tamperlog_wasm.js";

const state = { exportText: null, anchorsText: "" };
const $ = (id) => document.getElementById(id);

function textOf(r) {
  switch (r.result) {
    case "ok":
      return `OK: ${r.checked} row${r.checked === 1 ? "" : "s"}${r.last_hash ? `, last hash ${r.last_hash}` : ""}`;
    case "broken":
      return "row_id" in r ? `BROKEN at row ${r.row_id}: ${r.message}` : `BROKEN: ${r.message}`;
    case "truncated":
      return `TRUNCATED: anchored row ${r.row_id} (hash ${r.event_hash}) is missing`;
    case "key_epoch_unknown":
      return `KEY EPOCH UNKNOWN: row ${r.row_id} uses epoch ${r.epoch}; add its key`;
    default:
      return `Error: ${r.message}`;
  }
}

function run() {
  if (state.exportText === null) return;
  const raw = $("min-epoch").value.trim();
  const minEpoch = raw === "" ? undefined : Number(raw);
  const report = JSON.parse(verify(state.exportText, state.anchorsText, $("keys").value.trim(), minEpoch));
  const box = $("result");
  box.dataset.result = report.result;
  box.dataset.rowId = report.row_id ?? "";
  $("verdict").textContent = textOf(report);
  $("json").textContent = JSON.stringify(report, null, 2);
  $("details").hidden = false;
  if (report.result === "ok" && !state.anchorsText) {
    $("verdict").textContent += ". No anchors: deleted rows at the end would not show.";
  }
}

async function load(file, which) {
  const text = await file.text();
  if (which === "export") {
    state.exportText = text;
    $("export-name").textContent = file.name;
  } else {
    state.anchorsText = text;
    $("anchors-name").textContent = file.name;
  }
  run();
}

function wire(which) {
  const drop = $(`${which}-drop`);
  const input = $(`${which}-file`);
  input.addEventListener("change", () => input.files[0] && load(input.files[0], which));
  drop.addEventListener("dragover", (e) => {
    e.preventDefault();
    drop.classList.add("over");
  });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => {
    e.preventDefault();
    drop.classList.remove("over");
    const file = e.dataTransfer.files[0];
    if (file) load(file, which);
  });
}

// A file dropped outside a drop zone must not make the browser open it.
window.addEventListener("dragover", (e) => e.preventDefault());
window.addEventListener("drop", (e) => e.preventDefault());

await init();
wire("export");
wire("anchors");
$("keys").addEventListener("input", run);
$("min-epoch").addEventListener("input", run);
$("version").textContent = `tamperlog ${version()}.`;
document.body.dataset.ready = "true";
