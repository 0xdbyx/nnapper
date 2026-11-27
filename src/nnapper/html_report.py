"""A self-contained, streamed HTML view of a ReportStore snapshot.

Rows remain in inert newline-delimited JSON until requested by the viewer. The
browser renders a bounded window of a real HTML table; copying walks the data,
not the visible DOM, and therefore includes every matching row.
"""
from __future__ import annotations

from html import escape
import json
import math
from pathlib import Path


_ORDER = ("targets", "ports", "scripts", "port_summary", "attempts", "sources")
_LABELS = {"targets": "Targets", "ports": "Ports & services", "scripts": "NSE output",
           "port_summary": "Port-state summaries", "attempts": "Attempts", "sources": "Source IP history"}
_ESSENTIAL = {
    "targets": ("target_ip", "target_hostnames", "target_status", "service_status", "tcp_coverage", "udp_coverage",
                "open_tcp_ports", "open_udp_ports", "udp_open_filtered", "udp_unclassified", "error"),
    "ports": ("target_ip", "protocol", "port", "state", "service", "product", "version", "phase", "attempt_status", "xml_status"),
    "scripts": ("target_ip", "protocol", "port", "script_id", "script_scope", "script_output", "phase", "attempt_status", "xml_status"),
    "port_summary": ("target_ip", "state", "count", "reason", "phase", "attempt_status", "xml_status"),
    "attempts": ("target_ip", "phase", "attempt_status", "xml_status", "started_at", "ended_at", "returncode", "error", "command"),
    "sources": ("event", "family", "source_ip", "source_status", "source_checked_at", "provider", "error"),
}
_NOTES = {
    "targets": "Coverage and open ports by target.",
    "ports": "Validated port findings.",
    "scripts": "Validated NSE output.",
    "port_summary": "Nmap state counts.",
    "attempts": "Command and retry history.",
    "sources": "Observed public IP history.",
}

_STYLE = r"""
:root{color-scheme:dark;font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;font-size:16px;color:#ececee;background:#161618;--surface:#202023;--line:#444449;--muted:#b4b4bb;--row-height:144px}
*{box-sizing:border-box}body{margin:0}button,input,select,textarea{font:inherit}button,select,input{min-height:44px;border:1px solid #5a5a62;border-radius:7px;background:#26262b;color:inherit;padding:.6rem .8rem}
button{cursor:pointer;font-weight:600}button:hover{background:#36363d}button:disabled{opacity:.55;cursor:wait}button.primary{background:#e4dfb5;border-color:#e4dfb5;color:#202020}button.primary:hover{background:#f0eccd}
:focus-visible{outline:3px solid #e4dfb5;outline-offset:3px}input[type=checkbox]{width:20px;min-height:20px;accent-color:#d7d2ab}input::placeholder{color:#92929b}
main{max-width:1800px;padding:32px clamp(16px,3vw,48px) 44px;margin:auto}header{margin-bottom:24px}.brand{font-weight:750;letter-spacing:-.04em;font-size:1.5rem}.eyebrow{color:var(--muted);margin:.35rem 0 1rem}
h1{font-size:clamp(1.8rem,3vw,2.7rem);line-height:1.16;letter-spacing:-.035em;margin:.3rem 0 1.2rem;overflow-wrap:anywhere}h2{font-size:1.35rem;margin:0;line-height:1.3}p{line-height:1.55}a{color:inherit}
.metadata{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,240px),1fr));gap:14px 30px;margin:0}.metadata>div{min-width:0}.metadata dt{color:var(--muted);margin-bottom:4px}.metadata dd{margin:0;white-space:pre-wrap;overflow-wrap:anywhere}
.notice{border-left:3px solid #a8a8ae;background:#202023;padding:15px 18px;margin:22px 0 0}.notice p{margin:0}.notice p+p{margin-top:8px}.notice strong{color:#f1e7ab}.extra-meta{margin-top:16px}summary{cursor:pointer;padding:8px 0;font-weight:600}
.panel{border:1px solid var(--line);border-radius:12px;background:var(--surface);overflow:hidden}.toolbar{padding:22px;display:flex;gap:18px;align-items:flex-end;flex-wrap:wrap}.field{display:flex;flex-direction:column;gap:8px;min-width:150px;flex:0 1 auto}.field.wide{flex:1 1 300px}.field.sheet{flex:0 1 270px}.field select,.field input{width:100%}.field label{font-weight:600}.field[hidden]{display:none}
.view-heading{display:flex;flex-wrap:wrap;gap:16px;align-items:center;justify-content:space-between;padding:0 22px 16px}.view-heading .intro{flex:1 1 450px;min-width:0}.table-note{color:var(--muted);margin:8px 0 0;max-width:95ch}.actions{display:flex;align-items:center;flex-wrap:wrap;gap:12px}.check{display:flex;align-items:center;gap:9px;min-height:44px}.scope{padding:0 22px 15px;color:var(--muted);margin:0;overflow-wrap:anywhere}
.table-scroll{height:65vh;min-height:340px;max-height:850px;overflow:auto;position:relative;scrollbar-gutter:stable;border-top:1px solid var(--line);border-bottom:1px solid var(--line);background:#1c1c1f;overscroll-behavior:contain;overflow-anchor:none}
table{border-collapse:separate;border-spacing:0;table-layout:fixed;min-width:100%;font-size:1rem}thead{position:sticky;top:0;z-index:2}th{background:#303035;color:#f0f0f2;text-align:left;vertical-align:top;padding:16px 12px;border-right:1px solid #45454c;border-bottom:1px solid #5d5d65;overflow-wrap:anywhere;font-weight:650}td{border-right:1px solid #38383e;border-bottom:1px solid #3c3c42;padding:12px;vertical-align:top}.data-row{height:var(--row-height)}.data-row td{height:var(--row-height)}.data-row:nth-child(even){background:#222226}.data-row:hover{background:#2b2b30}.cell{max-height:112px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.45;scrollbar-width:thin}.cell.long{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:1rem}.muted{color:var(--muted)}.spacer td{padding:0;border:0}.empty td{height:180px;padding:28px;color:var(--muted);text-align:center}
.badge{display:inline-block;padding:3px 7px;border:1px solid #55555d;border-radius:5px;white-space:normal;overflow-wrap:anywhere}.badge.open,.badge.complete{color:#c5e0c8;border-color:#637a67;background:#2b3830}.badge.uncertain{color:#f0dda6;border-color:#8d805c;background:#383326}.badge.failed{color:#f0bcba;border-color:#8b6666;background:#392c2e}.row-detail{min-width:70px}.table-footer{display:flex;flex-wrap:wrap;justify-content:space-between;gap:12px;padding:16px 22px;min-height:58px;color:var(--muted)}.table-footer p{margin:0}.help{color:var(--muted);margin:18px 2px 0}.help strong{color:#e5e5e9}noscript{display:block;padding:22px;border:1px solid #8d805c;margin-bottom:24px}
dialog{background:#222226;color:inherit;border:1px solid #6c6c74;border-radius:12px;padding:0;max-width:min(1100px,94vw);width:1100px;max-height:88vh}dialog::backdrop{background:#000a}dialog[open]{display:grid;grid-template-rows:auto minmax(0,1fr) auto}.dialog-heading,.dialog-footer{padding:18px 22px;display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}.dialog-heading{border-bottom:1px solid var(--line)}.dialog-body{padding:20px 22px;overflow:auto;min-height:0}.full-row{margin:0;display:grid;grid-template-columns:minmax(160px,230px) minmax(0,1fr);gap:14px 20px}.full-row dt{color:var(--muted);overflow-wrap:anywhere}.full-row dd{margin:0;white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.5}.full-row dd.code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}.copy-text{width:100%;min-height:240px;max-height:50vh;resize:vertical;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:1rem;white-space:pre;background:#161618;color:inherit;border:1px solid #62626a;border-radius:6px;padding:12px}.copy-hint{margin-top:0}
@media(max-width:700px){main{padding-top:22px}.toolbar{padding:16px;gap:16px}.field,.field.sheet,.field.wide{flex:1 1 100%;min-width:0}.view-heading{padding:0 16px 16px}.scope{padding:0 16px 14px}.actions{width:100%;justify-content:space-between}.table-scroll{height:60vh}.table-footer{padding:16px}.full-row{grid-template-columns:minmax(0,1fr);gap:6px}.full-row dd{margin-bottom:16px}.dialog-heading,.dialog-footer,.dialog-body{padding:16px}}
"""

_SCRIPT = r"""
const NNAPPER_REPORT = (() => {
  "use strict";
  const ROW_HEIGHT = 144, MAX_RENDERED_ROWS = 24, OVERSCAN = 3, CACHE_ROWS = 48;
  function spreadsheetValue(value) {
    if (value === null || value === undefined) return "";
    if (typeof value === "number") return String(value);
    const text = String(value);
    // Match exports._csv_value, including Python whitespace U+0085.
    return /^[\t\r\n]/.test(text) || /^[\s\u0085]*[=+@-]/u.test(text) ? "'" + text : text;
  }
  function tsvCell(value) {
    const text = spreadsheetValue(value);
    return /[\t\r\n"]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
  }
  function createData(text, count) {
    const offsets = new Uint32Array(count + 1), cache = new Map();
    let offset = 0;
    for (let row = 0; row < count; row++) {
      offsets[row] = offset;
      const end = text.indexOf("\n", offset);
      if (end < 0) throw new Error("The embedded row data is incomplete.");
      offset = end + 1;
    }
    offsets[count] = offset;
    return {count, row(index) {
      if (!Number.isInteger(index) || index < 0 || index >= count) throw new Error("Invalid row index.");
      if (cache.has(index)) return cache.get(index);
      const value = JSON.parse(text.slice(offsets[index], offsets[index + 1]));
      cache.set(index, value);
      if (cache.size > CACHE_ROWS) cache.delete(cache.keys().next().value);
      return value;
    }};
  }
  function matches(row, columns, filters) {
    const get = key => {const i = columns.findIndex(column => column.key === key); return i < 0 ? "" : row[i];};
    if (filters.protocol && columns.some(column => column.key === "protocol") && get("protocol") !== filters.protocol) return false;
    if (filters.state && columns.some(column => column.key === "state") && get("state") !== filters.state) return false;
    if (filters.evidence && columns.some(column => column.key === "attempt_status")) {
      const complete = get("attempt_status") === "complete" && get("xml_status") === "complete";
      if (filters.evidence === "complete" ? !complete : complete) return false;
    }
    return !filters.query || row.some(value => value !== null && String(value).toLocaleLowerCase().includes(filters.query));
  }
  async function filterRows(data, columns, filters, yieldWork = async () => {}, cancelled = () => false) {
    if (!filters.query && !filters.protocol && !filters.state && !filters.evidence) return null;
    const indices = [];
    for (let index = 0; index < data.count; index++) {
      if (matches(data.row(index), columns, filters)) indices.push(index);
      if (index % 250 === 249) {await yieldWork(); if (cancelled()) return null;}
    }
    return indices;
  }
  async function toTSV(data, columns, indices, yieldWork = async () => {}, progress = () => {}) {
    const total = indices === null ? data.count : indices.length;
    const parts = [columns.map(column => tsvCell(column.label)).join("\t")];
    for (let position = 0; position < total; position++) {
      const row = data.row(indices === null ? position : indices[position]);
      parts.push(columns.map(column => tsvCell(row[column.index])).join("\t"));
      if (position % 250 === 249) {progress(position + 1, total); await yieldWork();}
    }
    return parts.join("\r\n") + "\r\n";
  }
  function windowRange(total, scrollTop, viewport, header = 0) {
    const visible = Math.max(0, Math.floor(Math.max(0, scrollTop - header) / ROW_HEIGHT));
    const start = Math.min(Math.max(0, total - 1), Math.max(0, visible - OVERSCAN));
    const count = Math.min(MAX_RENDERED_ROWS, Math.ceil(viewport / ROW_HEIGHT) + OVERSCAN * 2);
    return [start, Math.min(total, start + count)];
  }
  return {ROW_HEIGHT, MAX_RENDERED_ROWS, spreadsheetValue, tsvCell, createData, matches, filterRows, toTSV, windowRange};
})();

if (typeof document !== "undefined") (() => {
  "use strict";
  const $ = id => document.getElementById(id), core = NNAPPER_REPORT;
  const manifest = JSON.parse($("report-manifest").textContent);
  const sheetSelect = $("sheet"), query = $("search"), protocol = $("protocol"), state = $("state"), evidence = $("evidence");
  const scroller = $("table-scroll"), table = $("report-table"), body = table.tBodies[0], head = table.tHead;
  const countText = number => number.toLocaleString(), yieldWork = () => new Promise(resolve => setTimeout(resolve, 0));
  let current, indices = null, columns = [], generation = 0, loading = true, copying = false, scheduled = false, debounce;
  for (const sheet of manifest.sheets) {
    const option = document.createElement("option"); option.value = sheet.key;
    option.textContent = sheet.label + " (" + countText(sheet.count) + ")"; sheetSelect.append(option);
    sheet.columns.forEach((column, index) => column.index = index);
  }
  function getData(sheet) {
    if (!sheet.data) {
      const node = $("data-" + sheet.key);
      sheet.data = core.createData(node.textContent, sheet.count);
      node.remove();
    }
    return sheet.data;
  }
  function selectedColumns() {
    return current.columns.filter(column => $("all-columns").checked || current.essential.includes(column.key));
  }
  function totalRows() {return indices === null ? current.count : indices.length;}
  function updateScope() {
    const total = totalRows();
    $("copy-scope").textContent = countText(total) + (total === 1 ? " row · " : " rows · ") + columns.length + " columns";
    $("copy").textContent = "Copy table (" + countText(total) + (total === 1 ? " row)" : " rows)");
    $("copy").disabled = loading || copying;
  }
  function makeHeaders() {
    columns = selectedColumns();
    const row = document.createElement("tr"), detail = document.createElement("th");
    detail.scope = "col"; detail.textContent = "Full row"; row.append(detail);
    let width = 13;
    const colgroup = document.createElement("colgroup"), first = document.createElement("col");
    first.style.width = "13ch"; colgroup.append(first);
    for (const column of columns) {
      const th = document.createElement("th"); th.scope = "col"; th.textContent = column.label; row.append(th);
      const col = document.createElement("col"), size = Math.min(70, Math.max(12, column.width));
      col.style.width = size + "ch"; colgroup.append(col); width += size;
    }
    table.querySelector("colgroup").replaceWith(colgroup);
    head.replaceChildren(row); table.style.width = width + "ch";
  }
  function spacer(height) {
    const row = document.createElement("tr"); row.className = "spacer"; row.setAttribute("aria-hidden", "true");
    const cell = document.createElement("td"); cell.colSpan = columns.length + 1; cell.style.height = Math.max(0, height) + "px";
    row.append(cell); return row;
  }
  function stateClass(value) {
    return value === "open|filtered" ? "uncertain" : value === "open" ? "open" : value === "complete" ? "complete" :
      ["failed", "error", "malformed", "cancelled"].includes(value) ? "failed" : "";
  }
  function showDetails(rowIndex) {
    const row = getData(current).row(rowIndex), fields = $("full-row"); fields.replaceChildren();
    $("detail-title").textContent = current.label + " · source row " + countText(rowIndex + 1);
    for (const column of current.columns) {
      const term = document.createElement("dt"), value = document.createElement("dd");
      term.textContent = column.label; value.textContent = row[column.index] === null || row[column.index] === "" ? "—" : String(row[column.index]);
      if (["script_output", "script_data", "command"].includes(column.key)) value.className = "code";
      fields.append(term, value);
    }
    $("details").showModal();
  }
  function render() {
    scheduled = false;
    if (!current || loading) return;
    const total = totalRows(), fragment = document.createDocumentFragment();
    if (!total) {
      const row = document.createElement("tr"), cell = document.createElement("td"); row.className = "empty";
      cell.colSpan = columns.length + 1; cell.textContent = current.count ? "No rows match these filters. Clear the filters to view this table." : "No rows were recorded in this table for this snapshot.";
      row.append(cell); fragment.append(row); body.replaceChildren(fragment);
      $("visible").textContent = "0 matching rows · " + countText(current.count) + " total"; return;
    }
    const [start, end] = core.windowRange(total, scroller.scrollTop, scroller.clientHeight, head.offsetHeight);
    fragment.append(spacer(start * core.ROW_HEIGHT));
    for (let position = start; position < end; position++) {
      const rowIndex = indices === null ? position : indices[position], values = getData(current).row(rowIndex);
      const row = document.createElement("tr"); row.className = "data-row";
      const first = document.createElement("td"), button = document.createElement("button");
      button.type = "button"; button.textContent = "View"; button.className = "row-detail";
      button.setAttribute("aria-label", "View all fields for source row " + (rowIndex + 1));
      button.addEventListener("click", () => showDetails(rowIndex)); first.append(button); row.append(first);
      for (const column of columns) {
        const cell = document.createElement("td"), content = document.createElement("div"); content.className = "cell";
        const value = values[column.index];
        content.textContent = value === null || value === "" ? "—" : String(value);
        if (value === null || value === "") content.classList.add("muted");
        if (["script_output", "script_data", "command"].includes(column.key)) content.classList.add("long");
        if (["state", "attempt_status", "target_status", "xml_status"].includes(column.key)) {
          const badge = document.createElement("span"); badge.className = "badge " + stateClass(value); badge.textContent = content.textContent; content.replaceChildren(badge);
        }
        content.tabIndex = 0; cell.append(content); row.append(cell);
      }
      fragment.append(row);
    }
    fragment.append(spacer((total - end) * core.ROW_HEIGHT)); body.replaceChildren(fragment);
    $("visible").textContent = "Rows " + countText(start + 1) + "–" + countText(end) + " / " + countText(total);
  }
  function scheduleRender() {if (!scheduled) {scheduled = true; requestAnimationFrame(render);}}
  async function applyFilters() {
    const token = ++generation; loading = true; $("copy").disabled = true;
    $("visible").textContent = "Preparing table…"; body.replaceChildren();
    try {
      await yieldWork();
      if (token !== generation) return;
      const filters = {query: query.value.trim().toLocaleLowerCase(), protocol: protocol.disabled ? "" : protocol.value,
        state: state.disabled ? "" : state.value, evidence: evidence.disabled ? "" : evidence.value};
      const found = await core.filterRows(getData(current), current.columns, filters, yieldWork, () => token !== generation);
      if (token !== generation) return;
      indices = found; loading = false; scroller.scrollTop = 0; makeHeaders(); updateScope(); render();
    } catch (error) {
      if (token !== generation) return;
      $("visible").textContent = "This report could not load its table: " + error.message;
    }
  }
  function selectSheet() {
    current = manifest.sheets.find(sheet => sheet.key === sheetSelect.value);
    $("table-title").textContent = current.label; $("table-note").textContent = current.note;
    protocol.disabled = !current.columns.some(column => column.key === "protocol");
    state.disabled = !current.columns.some(column => column.key === "state");
    evidence.disabled = !current.columns.some(column => column.key === "attempt_status");
    scroller.scrollLeft = 0; applyFilters();
  }
  async function copyTable() {
    if (loading || copying) return;
    copying = true; $("copy").disabled = true;
    const sheet = current, selected = columns.slice(), matching = indices, count = totalRows();
    $("copy-status").textContent = "Preparing all " + countText(count) + " filtered rows…";
    try {
      const text = await core.toTSV(getData(sheet), selected, matching, yieldWork,
        (done, total) => {$("copy-status").textContent = "Preparing " + countText(done) + " / " + countText(total) + " rows…";});
      let copied = false;
      try {if (navigator.clipboard && navigator.clipboard.writeText) {await navigator.clipboard.writeText(text); copied = true;}} catch (_) {}
      if (!copied) {
        const area = $("copy-text"); area.value = text;
        $("copy-title").textContent = sheet.label + " · " + countText(count) + (count === 1 ? " filtered row" : " filtered rows");
        $("copy-dialog").showModal(); area.focus(); area.select();
        try {copied = document.execCommand("copy");} catch (_) {}
        if (copied) $("copy-dialog").close();
      }
      $("copy-status").textContent = copied ? "Copied " + countText(count) + (count === 1 ? " row." : " rows.") : "Clipboard blocked. Select text in the copy window.";
    } catch (error) {$("copy-status").textContent = "Could not prepare the table: " + error.message;}
    finally {copying = false; updateScope();}
  }
  sheetSelect.addEventListener("change", selectSheet);
  for (const input of [protocol, state, evidence]) input.addEventListener("change", applyFilters);
  query.addEventListener("input", () => {clearTimeout(debounce); debounce = setTimeout(applyFilters, 180);});
  $("clear").addEventListener("click", () => {clearTimeout(debounce); query.value = ""; protocol.value = ""; state.value = ""; evidence.value = ""; applyFilters();});
  $("all-columns").addEventListener("change", () => {makeHeaders(); updateScope(); render();});
  $("copy").addEventListener("click", copyTable);
  $("close-details").addEventListener("click", () => $("details").close());
  $("close-copy").addEventListener("click", () => $("copy-dialog").close());
  $("select-copy").addEventListener("click", () => {$("copy-text").focus(); $("copy-text").select();});
  $("copy-dialog").addEventListener("close", () => {$("copy-text").value = "";});
  scroller.addEventListener("scroll", scheduleRender, {passive: true});
  window.addEventListener("resize", scheduleRender);
  selectSheet();
})();
"""

_VIEW = """
<noscript>This offline report needs JavaScript to display its tables. All report data is embedded in this file; it does not make network requests.</noscript>
<section class="panel" aria-labelledby="table-title">
 <div class="toolbar">
  <div class="field sheet"><label for="sheet">Table</label><select id="sheet"></select></div>
  <div class="field wide"><label for="search">Search</label><input id="search" type="search" placeholder="IP, port, service…" autocomplete="off"></div>
  <div class="field"><label for="protocol">Protocol</label><select id="protocol"><option value="">All protocols</option><option value="tcp">TCP</option><option value="udp">UDP</option></select></div>
  <div class="field"><label for="state">Port state</label><select id="state"><option value="">All states</option><option value="open">open</option><option value="open|filtered">open|filtered (uncertain)</option><option value="closed">closed</option><option value="filtered">filtered</option><option value="unfiltered">unfiltered</option><option value="closed|filtered">closed|filtered</option><option value="unknown">unknown</option></select></div>
  <div class="field"><label for="evidence">Evidence</label><select id="evidence"><option value="">All</option><option value="complete">Validated</option><option value="other">Other</option></select></div>
  <button id="clear" type="button">Clear filters</button>
 </div>
 <div class="view-heading"><div class="intro"><h2 id="table-title">Targets</h2><p id="table-note" class="table-note"></p></div>
  <div class="actions"><label class="check"><input id="all-columns" type="checkbox">All columns</label><button id="copy" class="primary" type="button" disabled>Copy table</button></div>
 </div>
 <p id="copy-scope" class="scope">Copy filtered rows with headings.</p>
 <div id="table-scroll" class="table-scroll" tabindex="0" role="region" aria-labelledby="table-title">
  <table id="report-table" aria-describedby="table-note copy-scope"><colgroup></colgroup><thead></thead><tbody></tbody></table>
 </div>
 <div class="table-footer"><p id="visible" role="status" aria-live="polite">Preparing table…</p><p id="copy-status" role="status" aria-live="polite"></p></div>
</section>
<p class="help"><strong>View</strong>: full row · <strong>All columns</strong>: more fields · <strong>Copy</strong>: all filtered rows.</p>
<dialog id="details" aria-labelledby="detail-title"><div class="dialog-heading"><h2 id="detail-title">Full row</h2><button id="close-details" type="button">Close</button></div><div class="dialog-body"><dl id="full-row" class="full-row"></dl></div></dialog>
<dialog id="copy-dialog" aria-labelledby="copy-title"><div class="dialog-heading"><h2 id="copy-title">Copy table</h2></div><div class="dialog-body"><p class="copy-hint">Select the text to copy manually.</p><textarea id="copy-text" class="copy-text" readonly aria-label="Complete filtered table as tab-separated values"></textarea></div><div class="dialog-footer"><button id="select-copy" type="button">Select all text</button><button id="close-copy" type="button">Done</button></div></dialog>
"""


def _json_text(value) -> str:
    """Escape HTML raw-text terminators without changing parsed JSON values."""
    return (json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def write_html_report(path: Path | str, report_store, *, title="Nnapper scan report", metadata=None,
                      target_id: int | None = None) -> dict:
    """Stream one offline HTML report, retaining all schema columns and values.

    ``target_id`` has the same scope as ``ReportStore.rows``. The returned small
    dictionary describes row counts; no report data is accumulated in Python.
    """
    # Local import permits ReportStore.write to import this writer in turn.
    from .exports import SCHEMAS, _clean_text

    def cell_value(value):
        if value is None:
            return None
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return value if not isinstance(value, float) or math.isfinite(value) else _clean_text(value)
        return _clean_text(value)

    def display(value):
        if isinstance(value, (dict, list, tuple)):
            value = json.dumps(value, ensure_ascii=False, default=str)
        return escape(_clean_text("" if value is None else value), quote=True)

    job = getattr(report_store, "job", {})
    snapshot = getattr(report_store, "snapshot_at", "")
    base_metadata = {"Job": job.get("id", ""), "Status at export": job.get("status", "unknown"),
                     "Snapshot (UTC)": snapshot, "Scope": "All targets" if target_id is None else f"Target {target_id}"}
    supplied_metadata = dict(metadata or {})
    for key in tuple(supplied_metadata):
        if str(key).casefold() == "scope":
            base_metadata["Scope"] = supplied_metadata.pop(key)
    descriptors = []
    path = Path(path)
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write('<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
                     '<meta name="viewport" content="width=device-width,initial-scale=1">'
                     '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'; connect-src \'none\'">')
        stream.write("<title>" + display(title) + "</title><style>" + _STYLE + "</style></head><body><main>")
        stream.write('<header><div class="brand">nnapper</div><p class="eyebrow">Offline scan report</p><h1>' + display(title) + '</h1><dl class="metadata">')
        for key, value in base_metadata.items():
            stream.write("<div><dt>" + display(key) + "</dt><dd>" + display(value) + "</dd></div>")
        stream.write("</dl>")
        if supplied_metadata:
            stream.write('<details class="extra-meta"><summary>Report context</summary><dl class="metadata">')
            for key, value in supplied_metadata.items():
                stream.write("<div><dt>" + display(key) + "</dt><dd>" + display(value) + "</dd></div>")
            stream.write("</dl></details>")
        stream.write('<div class="notice"><p>Current findings only. Earlier runs remain under Attempts and in originals.</p>'
                     '<p>UDP <strong>open|filtered</strong> is uncertain.</p></div></header>')
        stream.write(_VIEW)
        for kind in (*_ORDER, *(kind for kind in SCHEMAS if kind not in _ORDER)):
            if kind not in SCHEMAS:
                continue
            schema = SCHEMAS[kind][2]
            descriptor = {"key": kind, "label": _LABELS.get(kind, SCHEMAS[kind][0]), "note": _NOTES.get(kind, ""),
                          "essential": list(_ESSENTIAL.get(kind, [column[0] for column in schema])),
                          "columns": [{"key": key, "label": label, "width": width, "type": value_type}
                                      for key, label, width, value_type in schema], "count": 0}
            stream.write('<script type="application/x-ndjson" id="data-' + escape(kind, quote=True) + '">')
            for row in report_store.rows(kind, target_id):
                stream.write(_json_text([cell_value(row.get(column[0])) for column in schema]) + "\n")
                descriptor["count"] += 1
            stream.write("</script>\n")
            descriptors.append(descriptor)
        stream.write('<script type="application/json" id="report-manifest">' + _json_text({"sheets": descriptors}) + "</script>\n")
        stream.write("<script>" + _SCRIPT + "</script></main></body></html>\n")
    return {"format": "nnapper-html-v1", "rows": {sheet["key"]: sheet["count"] for sheet in descriptors},
            "copy_scope": "All filtered rows and selected columns, with headings"}
