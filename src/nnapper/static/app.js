(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  const ROW = 72, HEADER = 48, TILE_ROW = 150, BATCH_PAGE = 200, PORT_CHIPS = 48;
  const SOURCE_PAGE = 100, SOURCE_HEADER = 60;
  const state = {
    token: "", session: null, jobs: [], job: null, jobId: null, jobGeneration: 0,
    downloads: new Set(),
    runnerSettings: null, lastRunnerAt: 0,
    targets: [], filtered: [], visible: [], selectedId: null, target: null, targetGeneration: 0,
    activeTab: "ports", actionBusy: false, targetsBusy: false, targetsDirty: true, lastTargetsAt: 0, lastJobsAt: 0,
    pickerSignature: "", pickerOptions: new Map(),
    batchPages: new Map(), batchPending: new Map(), batchTotal: 0, batchColumns: 3,
    batchTop: 0, batchReset: true,
    attempts: [], attemptTotal: 0, consoleOffset: 0, consoleBusy: false, consolePhase: "", consoleGeneration: 0,
    consoleFollow: true, consoleAdjusting: false, consoleTop: 0, textCache: new Map(), textPending: new Map(),
    serviceAttempts: [], serviceTotal: 0, serviceBusy: false, serviceError: "", serviceExpanded: new Set(), serviceCopyNotes: new Map(),
    sourcePages: new Map(), sourcePending: new Map(), sourceTotal: 0, sourceRevision: null, sourceRow: 0, sourceError: "",
    savedDNS: new Map(), savedDNSJob: null, savedDNSReady: false, savedDNSBusy: false, savedDNSError: "",
    preview: null, previewId: null, previewSignature: "", previewBusy: false, previewGeneration: 0,
    previewReviewed: false, reviewedSelectionKey: "", previewSelectionValid: true,
    dnsRecords: [], dnsTargetIPs: new Set(), dnsSelections: new Map(), dnsRow: 0, selectedBatch: null, fileName: "", pollBusy: false
  };
  const collator = new Intl.Collator(undefined, { numeric: true });
  const frame = fn => requestAnimationFrame(fn);
  const number = n => Number.isFinite(Number(n)) ? Number(n) : 0;
  const fmt = n => number(n).toLocaleString();
  const statusText = value => ({
    ready: "Ready", running: "Running", pausing: "Pausing queue", paused: "Paused", cancelling: "Stopping processes", cancelled: "Cancelled",
    complete: "Complete", complete_with_errors: "Finished with gaps", failed: "Unresolved", queued: "Queued",
    retry: "Retry queued", service: "Service / NSE", down: "Host down", waiting: "Waiting",
    not_requested: "Not requested", blocked: "Blocked", stale: "Results outdated", skipped: "Skipped", skipped_no_open_ports: "No open ports", aborted: "Aborted", paused: "Paused",
    timeout: "Timed out", interrupted: "Interrupted", cooldown: "Waiting for scheduled start"
  }[String(value || "")] || String(value || "Waiting").replaceAll("_", " "));
  function tone(value) {
    const s = String(value || "");
    if (s === "complete") return "complete";
    if (["running", "service", "pausing", "cancelling"].includes(s)) return "running";
    if (["retry", "timeout", "complete_with_errors", "interrupted", "down", "cooldown", "paused"].includes(s)) return "warning";
    if (["failed", "blocked", "aborted"].includes(s)) return "failed";
    return "";
  }
  function badge(node, status) { node.className = "badge " + tone(status); node.textContent = statusText(status); }
  // Indicate active work without changing the validated completed-port percentage.
  function progressActivity(node, active, baseClass = "progress-track") {
    node.className = baseClass + (active ? " scan-active" : "");
    node.setAttribute("aria-busy", String(!!active));
  }
  function el(tag, cls, text) { const node = document.createElement(tag); if (cls) node.className = cls; if (text !== undefined) node.textContent = text; return node; }
  function terminal(status) { return ["complete", "failed", "cancelled", "aborted", "timeout", "interrupted", "skipped"].includes(status); }
  function clearOldUiSelections() {
    try {
      localStorage.removeItem("nnapper-job");
      for (let index = localStorage.length - 1; index >= 0; index--) {
        const key = localStorage.key(index);
        if (key && key.startsWith("nnapper-target-")) localStorage.removeItem(key);
      }
    } catch (_) { /* Storage may be blocked by browser policy. */ }
  }
  function dateValue(value) { if (typeof value === "number") return new Date(value < 1e12 ? value * 1000 : value); return new Date(value); }
  function timestamp(value) {
    if (!value) return "Not started";
    const date = dateValue(value); if (Number.isNaN(date.getTime())) return String(value);
    const pad = n => String(n).padStart(2, "0");
    const zone = -date.getTimezoneOffset(), sign = zone >= 0 ? "+" : "-", abs = Math.abs(zone);
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())} ${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`;
  }
  function showMessage(message, error = false) { const box = $("global-message"); box.textContent = message || ""; box.className = "notice" + (error ? " error" : ""); box.hidden = !message; }
  function setupError(message) { $("setup-error").textContent = message || ""; $("setup-error").hidden = !message; }
  function connected(ok, message) {
    const indicator = $("connection-state"), missingNmap = ok && state.session?.nmap_available === false;
    indicator.className = "connection" + (ok ? "" : " error");
    indicator.textContent = message || (ok ? missingNmap ? "Connected · Nmap not installed" : "Connected" : "Connection interrupted");
    indicator.title = ok
      ? "Connected to Nnapper on this machine." + (missingNmap ? " Nmap is not installed." : "")
      : "Cannot reach Nnapper on this machine. Check that ./nnapper is still running.";
  }
  function runtimeError(id, text) { const node = $(id), value = String(text || ""); if (node.textContent !== value) node.textContent = value; node.hidden = !value; }
  async function session() {
    const response = await fetch("/api/session", { cache: "no-store", credentials: "same-origin" });
    if (!response.ok) throw new Error("Cannot connect to the local Nnapper server.");
    state.session = await response.json(); state.token = state.session.token; connected(true);
    if (!state.token) throw new Error("The local server did not provide a session token.");
  }
  async function api(path, options = {}) {
    const headers = { "X-Nnapper-Token": state.token };
    const request = { method: options.method || "GET", headers, cache: "no-store", credentials: "same-origin" };
    if (options.body !== undefined) { headers["Content-Type"] = "application/json"; request.body = JSON.stringify(options.body); }
    const response = await fetch(path, request);
    if (!response.ok) {
      let message = `Request failed (${response.status}).`;
      try { const data = await response.json(); message = data.error || data.message || message; } catch (_) {}
      const error = new Error(message); error.status = response.status; throw error;
    }
    return response.status === 204 ? {} : response.json();
  }
  async function loadRunnerSettings() {
    const info = await api("/api/scheduler");
    state.runnerSettings = info;
    state.lastRunnerAt = Date.now();
    if (document.activeElement !== $("global-workers")) $("global-workers").value = String(info.global_workers);
    const active = Math.max(0, Number(info.active_workers) || 0);
    const limit = Math.max(1, Number(info.global_workers) || 1);
    $("global-workers-status").textContent = `${active} of ${limit} workers active · ${info.running_jobs} running job${info.running_jobs===1?"":"s"}`;
  }
  async function saveRunnerSettings() {
    const count = Number($("global-workers").value);
    if (!Number.isInteger(count) || count < 1 || count > 64) { showMessage("Global workers must be between 1 and 64.",true); return; }
    const button = $("save-global-workers"); button.disabled = true;
    try {
      await api("/api/scheduler", {method:"POST",body:{global_workers:count}});
      await loadRunnerSettings(); showMessage("Global worker limit saved for all running jobs.");
    } catch (error) { showMessage(error.message,true); }
    finally { button.disabled = false; }
  }
  const jobPath = () => "/api/jobs/" + encodeURIComponent(state.jobId);
  const targetPath = () => jobPath() + "/targets/" + encodeURIComponent(state.selectedId);
  async function download(path, filename, button) {
    if (state.downloads.has(button.id)) return;
    const previous = button.textContent;
    state.downloads.add(button.id);
    button.disabled = true;
    try {
      showMessage("");
      button.textContent = "Processing…";
      button.className = (button.className ? button.className + " " : "") + "download-processing";
      button.setAttribute("aria-busy", "true");
      const task = await api("/api/export-tasks", {method: "POST", body: {path}});
      if (!/^[a-f0-9]{32}$/.test(String(task.id || ""))) throw new Error("The server returned an invalid export request.");
      const started = Date.now();
      let status = task;
      while (status.status !== "ready") {
        if (status.status === "failed") throw new Error(status.error || "Export preparation failed.");
        if (!["queued", "preparing"].includes(status.status)) throw new Error("Unexpected export status.");
        if (Date.now() - started > 30 * 60 * 1000) throw new Error("Export preparation took too long. Check the scan results or try a smaller IP package.");
        await new Promise(resolve => setTimeout(resolve, 750));
        status = await api("/api/export-tasks/" + task.id);
      }
      const readyPath = "/api/export-tasks/" + task.id + "/download";
      const ticket = await api("/api/download-ticket", {method: "POST", body: {path: readyPath}});
      if (typeof ticket.url !== "string" || !ticket.url.startsWith(readyPath + "?ticket=")) {
        throw new Error("The server did not return a valid prepared-download link.");
      }
      const suggestedName = typeof status.filename === "string" && status.filename.endsWith(".zip")
        ? status.filename : filename;
      if (!suggestedName) throw new Error("The export did not provide a download filename.");
      const link = el("a"); link.href = ticket.url; link.download = suggestedName;
      document.body.appendChild(link); link.click(); link.remove();
    } catch (error) {
      showMessage("Download failed: " + error.message, true);
    } finally {
      state.downloads.delete(button.id);
      button.textContent = previous;
      button.className = button.className.replace(/(?:^|\s)download-processing(?=\s|$)/g, " ").trim();
      button.setAttribute("aria-busy", "false");
      button.disabled = false;
      renderControls();
    }
  }

  function jobDisplayName(job) { return String(job?.name || "").trim() || String(job?.id || ""); }
  function jobLabel(job) { const when = job.created_at ? dateValue(job.created_at).toLocaleString() : String(job.id); return `${job.demo ? "Test data · " : ""}${jobDisplayName(job)} - ${when} · ${statusText(job.status)}`; }
  function renderJobs() {
    const select = $("job-select"), signature = state.jobs.map(j => `${j.id}:${j.status}:${j.name || ""}`).join("|");
    if (select.dataset.signature !== signature) {
      select.replaceChildren();
      if (!state.jobs.length) { const option = el("option", null, "No jobs yet"); option.value = ""; select.appendChild(option); }
      state.jobs.forEach(job => { const option = el("option", null, jobLabel(job)); option.value = String(job.id); select.appendChild(option); });
      select.dataset.signature = signature;
    }
    select.value = state.jobId == null ? "" : String(state.jobId); select.disabled = !state.jobs.length;
    const selectedJob = state.jobs.find(job => String(job.id) === String(state.jobId));
    select.title = selectedJob ? jobLabel(selectedJob) : "";
    $("empty-job").hidden = !!state.jobId; $("job-workspace").hidden = !state.jobId;
    if (!state.jobId) $("game-scan-status").textContent = "No scan selected";
  }
  function openJobNameEditor() {
    if (!state.jobId || state.actionBusy || state.job?.demo) return;
    const editor = $("job-name-editor");
    editor.value = jobDisplayName(state.job);
    $("job-heading").hidden = true;
    editor.hidden = false;
    editor.focus(); editor.select();
  }
  function closeJobNameEditor() {
    $("job-name-editor").hidden = true;
    $("job-heading").hidden = false;
  }
  async function commitJobName() {
    const editor = $("job-name-editor");
    if (editor.hidden || editor.disabled || !state.jobId) return;
    const originalId = String(state.jobId), name = editor.value.trim();
    if (name.length > 80) { showMessage("Job name is limited to 80 characters.", true); return; }
    if (name === jobDisplayName(state.job)) { closeJobNameEditor(); return; }
    editor.disabled = true;
    try {
      const result = await api("/api/jobs/" + encodeURIComponent(originalId) + "/name", {method:"POST", body:{name}});
      const index = state.jobs.findIndex(j => String(j.id) === originalId);
      if (index >= 0) state.jobs[index] = {...state.jobs[index], name: result.job.name};
      if (String(state.jobId) === originalId) state.job = {...state.job, name: result.job.name};
      renderJobs(); renderJob(); closeJobNameEditor();
    } catch (error) { showMessage(error.message, true); }
    finally { editor.disabled = false; }
  }
  function renderControls() {
    const status = state.job && state.job.status, busy = state.actionBusy;
    $("new-scan-button").disabled = busy;
    $("preview-plan").disabled = busy || state.previewBusy || !state.previewSelectionValid;
    $("pause-job").hidden = ["paused", "ready", "cancelling"].includes(status);
    $("pause-job").disabled = busy || status !== "running";
    $("pause-job").textContent = status === "pausing" ? "Waiting for active jobs…" : "Pause queue";
    $("resume-job").hidden = !["paused", "ready"].includes(status); $("resume-job").disabled = busy;
    $("resume-job").textContent = status === "ready" ? "Start job" : "Resume queue";
    $("cancel-job").disabled = busy || !["ready", "running", "pausing", "paused"].includes(status);
    $("cancel-job").textContent = status === "cancelling" ? "Stopping processes…" : "Cancel job";
    $("stop-udp-job").hidden = !state.job?.protocols?.includes("udp") || !["running", "paused", "ready"].includes(state.job?.status);
    $("download-job").disabled = !state.jobId || busy || state.downloads.has("download-job");
    $("rerun-job").disabled = !state.jobId || busy || !!state.job?.demo;
    $("delete-job").disabled = !state.jobId || busy || ["running", "pausing", "cancelling"].includes(status) || !!state.job?.summary?.active_processes;
    $("download-target").disabled = state.selectedId == null || !state.jobId || state.downloads.has("download-target");
  }
  function addCount(value, description) { const span = el("span"); span.append(el("strong", null, value), document.createTextNode(" " + description)); $("summary-counts").appendChild(span); }
  function sourceResult(observation, family, pending = false) {
    if (!observation) return { value: pending ? "Checking…" : "Not recorded", note: "", title: "", changed: false };
    if (pending || observation.status === "checking") return { value: "Checking…", note: "", title: "The current check has not finished.", changed: false };
    const result = (observation.results || []).find(item => Number(item.family) === family);
    if (!result && observation.status !== "interrupted") return { value: "Not requested", note: "", title: `No IPv${family} lookup was requested for this check.`, changed: false };
    const ok = result?.status === "ok" && typeof result.ip === "string" && result.ip;
    const changed = !!ok && result.changed === true;
    const note = ok ? changed ? "Different IP observed" : "" : observation.status === "interrupted" ? "Check interrupted" : "Lookup failed";
    const details = [result?.checked_at ? "Checked " + timestamp(result.checked_at) : "", result?.provider ? "Provider: " + result.provider : "", result?.error || ""].filter(Boolean);
    if (changed) details.push("Different from the previous successful observation for this address family; the exact change time is unknown.");
    return { value: ok ? result.ip : "Unknown", note, title: details.join(" · "), changed };
  }
  function sourceStatus(observation, pending = false) {
    if (pending || observation?.status === "checking") return { label: "Checking", cls: "running" };
    if (!observation) return { label: "Not recorded", cls: "" };
    if (observation.status === "interrupted") return { label: "Interrupted", cls: "warning" };
    const results = (observation.results || []).filter(item => [4, 6].includes(Number(item.family)));
    const success = results.filter(item => item.status === "ok" && item.ip).length;
    if (!results.length) return { label: "Unknown", cls: "warning" };
    return success === results.length ? { label: "Recorded", cls: "complete" } : success ? { label: "Partial lookup", cls: "warning" } : { label: "Lookup failed", cls: "failed" };
  }
  function sourceContext() { return `${state.jobGeneration}:${state.jobId}:${state.sourceRevision}`; }
  function sourceRowHeight() { const width = $("source-history-scroll").clientWidth; return width < 640 ? 240 : width < 1000 ? 160 : 112; }
  function resetSourceHistory() {
    state.sourcePages.clear(); state.sourcePending.clear(); state.sourceTotal = 0; state.sourceRevision = null; state.sourceRow = 0; state.sourceError = "";
    $("source-history-scroll").scrollTop = 0; $("source-history-rows").replaceChildren();
    $("source-history-range").textContent = ""; $("source-history-loading").textContent = "";
  }
  function renderSourceIP() {
    const info = state.job?.source_ip, latest = info?.latest, pending = !!info?.pending || latest?.status === "checking";
    const total = Math.max(0, number(info?.total));
    const revision = JSON.stringify([total, pending, latest?.id, latest?.status, latest?.requested_at, latest?.completed_at, latest?.results]);
    if (revision === state.sourceRevision) return;
    for (const family of [4, 6]) {
      const result = sourceResult(latest, family, pending), value = $("source-ip-v" + family), note = $("source-ip-v" + family + "-note");
      value.textContent = result.value; value.title = result.title; note.textContent = result.note; note.title = result.title;
      note.className = result.changed ? "badge warning" : "small muted";
    }
    const status = sourceStatus(latest, pending), statusNode = $("source-ip-status"); statusNode.textContent = status.label; statusNode.className = "badge " + status.cls;
    const checked = pending ? latest?.requested_at : latest?.completed_at || latest?.requested_at;
    $("source-ip-checked").textContent = checked ? (pending ? "Check started " : latest.completed_at ? "Checked " : "Check requested ") + timestamp(checked) : "No observations saved for this scan";
    const delta = total - state.sourceTotal, viewport = $("source-history-scroll");
    if (state.sourceRevision !== null && delta > 0 && viewport.scrollTop > SOURCE_HEADER) viewport.scrollTop += delta * sourceRowHeight();
    state.sourceTotal = total; state.sourceRevision = revision; state.sourcePages.clear(); state.sourcePending.clear(); state.sourceError = "";
    renderSourceHistory();
    $("source-history-count").textContent = `${fmt(state.sourceTotal)} ${state.sourceTotal === 1 ? "check" : "checks"}`;
  }
  function sourceCell(row, height, text, cls = "") {
    const cell = el("td"), content = el("div", "source-cell " + cls, text); content.style.height = (height - 18) + "px"; cell.appendChild(content); row.appendChild(cell); return content;
  }
  function renderSourceHistory() {
    if (!$("source-history-details").open) return;
    const viewport = $("source-history-scroll"), rows = $("source-history-rows"), height = sourceRowHeight();
    if (state.sourceRow && state.sourceRow !== height) viewport.scrollTop = viewport.scrollTop / state.sourceRow * height;
    state.sourceRow = height;
    viewport.scrollTop = Math.min(viewport.scrollTop, Math.max(0, state.sourceTotal * height + SOURCE_HEADER - viewport.clientHeight));
    const start = Math.max(0, Math.floor(Math.max(0, viewport.scrollTop - SOURCE_HEADER) / height) - 3);
    const end = Math.min(state.sourceTotal, start + Math.min(64, Math.ceil((viewport.clientHeight || 352) / height) + 7));
    const pages = new Set(); rows.replaceChildren();
    const spacer = count => { if (!count) return; const row = el("tr", "source-spacer"), cell = el("td"); row.setAttribute("aria-hidden", "true"); cell.colSpan = 5; cell.style.height = count * height + "px"; row.appendChild(cell); rows.appendChild(row); };
    spacer(start);
    for (let index = start; index < end; index++) {
      const page = Math.floor(index / SOURCE_PAGE), cached = state.sourcePages.get(page), item = cached?.items[index % SOURCE_PAGE]; pages.add(page);
      const row = el("tr", "source-history-row"); row.dataset.index = String(index); row.style.height = height + "px";
      if (!item) {
        const cell = el("td", "muted", cached ? "Saved check unavailable" : "Loading saved check…"); cell.colSpan = 5; row.appendChild(cell);
      } else {
        row.dataset.observationId = String(item.id);
        const time = sourceCell(row, height, timestamp(item.completed_at || item.requested_at), "source-time");
        time.title = item.completed_at ? "Check completed " + timestamp(item.completed_at) : "Check requested " + timestamp(item.requested_at);
        if (item.status === "checking") time.appendChild(el("span", "small muted", "Requested"));
        const event = { start: "Start", resume: "Resume", periodic: "Periodic", finish: "Finish", cancel: "Cancel", failed: "Failed" }[item.event] || String(item.event || "Unknown");
        sourceCell(row, height, event);
        for (const family of [4, 6]) {
          const result = sourceResult(item, family), cell = sourceCell(row, height, undefined), value = el("span", "mono", result.value); value.title = result.title; cell.appendChild(value);
          if (result.note) { const note = el("span", result.changed ? "badge warning" : "small muted", result.changed ? "Changed" : result.note); note.title = result.title; cell.appendChild(note); }
        }
        const status = sourceStatus(item); sourceCell(row, height, undefined).appendChild(el("span", "badge " + status.cls, status.label));
      }
      rows.appendChild(row);
    }
    spacer(state.sourceTotal - end);
    if (!state.sourceTotal) { const row = el("tr"), cell = el("td", "empty-row", "No source-IP observations saved for this scan."); cell.colSpan = 5; row.appendChild(cell); rows.appendChild(row); }
    $("source-history-range").textContent = state.sourceTotal ? `${fmt(start + 1)}–${fmt(end)} of ${fmt(state.sourceTotal)} checks · scroll for older history` : "Not recorded";
    $("source-history-count").textContent = `${fmt(state.sourceTotal)} ${state.sourceTotal === 1 ? "check" : "checks"}`;
    const error = $("source-history-error"); error.textContent = state.sourceError; error.hidden = !state.sourceError;
    $("source-history-loading").textContent = state.sourcePending.size ? "Loading…" : "";
    for (const page of pages) if (!state.sourcePages.has(page) && !state.sourcePending.has(page)) void loadSourcePage(page);
  }
  async function loadSourcePage(page) {
    if (!state.jobId || !$("source-history-details").open || state.sourcePages.has(page) || state.sourcePending.has(page)) return;
    const context = sourceContext(), id = String(state.jobId), request = {}, path = jobPath() + `/source-ip-history?offset=${page * SOURCE_PAGE}&limit=${SOURCE_PAGE}`;
    state.sourcePending.set(page, request); $("source-history-loading").textContent = "Loading…";
    try {
      const data = await api(path);
      if (context !== sourceContext()) return;
      if (data.job_id != null && String(data.job_id) !== id) throw new Error("The saved history did not match the selected scan.");
      const total = Math.max(0, number(data.total));
      if (total !== state.sourceTotal) { state.sourcePages.clear(); state.sourceTotal = total; }
      state.sourcePages.set(page, { items: Array.isArray(data.items) ? data.items : [] });
      const center = Math.floor(Math.max(0, $("source-history-scroll").scrollTop - SOURCE_HEADER) / sourceRowHeight() / SOURCE_PAGE);
      for (const cached of state.sourcePages.keys()) if (Math.abs(cached - center) > 1) state.sourcePages.delete(cached);
    } catch (error) {
      if (context !== sourceContext()) return;
      state.sourcePages.set(page, { items: [], failed: true }); state.sourceError = "Could not load saved source-IP history. Collapse and reopen History to retry. " + error.message;
    } finally {
      if (state.sourcePending.get(page) === request) state.sourcePending.delete(page);
      if (context === sourceContext()) renderSourceHistory();
    }
  }
  function toggleSourceHistory() {
    if (!$("source-history-details").open) return;
    for (const [page, cached] of state.sourcePages) if (cached.failed) state.sourcePages.delete(page);
    state.sourceError = ""; renderSourceHistory();
  }
  function renderJob() {
    if (!state.job) return;
    const job = state.job, s = job.summary || job, total = number(s.targets_total), complete = number(s.targets_complete), failed = number(s.targets_failed);
    // A finished IP is not the unit of discovery progress: completed, validated
    // port/protocol checks are. This also reflects partial progress on each IP.
    const portsTotal = Math.max(0, number(s.ports_total));
    const portsDone = Math.min(portsTotal, Math.max(0, number(s.ports_complete)));
    const discoveryPercent = portsTotal ? portsDone / portsTotal * 100 : 0;
    const discoveryLabel = portsTotal ? `${discoveryPercent.toFixed(1)}% · ${fmt(portsDone)} / ${fmt(portsTotal)} port checks complete` : "No port checks planned";
    $("job-status").hidden = false; badge($("job-status"), job.status); $("test-data-badge").hidden = !job.demo;
    $("job-heading").textContent = job.demo ? "Test data" : jobDisplayName(job);
    const command = job.command || job.configuration?.command || job.plan?.command || job.plan?.settings?.command || "";
    $("job-meta").textContent = command || `Job ${job.id}`;
    $("job-created").textContent = job.created_at ? "Created " + timestamp(job.created_at) : "";
    $("overall-label").textContent = discoveryLabel;
    $("overall-complete").style.width = discoveryPercent + "%";
    const discoveryActive = ["running", "pausing"].includes(job.status) && number(s.active_processes) > 0 && portsDone < portsTotal;
    progressActivity($("overall-progress"), discoveryActive);
    // Unchecked ports are not necessarily failed: they can still be queued or running.
    $("overall-failed").style.width = "0%";
    const gap = portsTotal > portsDone && ["complete_with_errors", "cancelled", "failed"].includes(job.status);
    $("overall-progress-note").textContent = gap
      ? "Discovery coverage · remaining ports were not verified"
      : portsTotal > 0 && portsDone === portsTotal && ["running", "pausing", "paused"].includes(job.status) && job.needs_enrichment
        ? "Discovery complete · Service/NSE may still be running"
        : discoveryActive ? "Scanning · verified coverage updates as batches finish" : "Discovery coverage · updates as batches finish";
    $("overall-progress").setAttribute("aria-valuemax", String(portsTotal || 1));
    $("overall-progress").setAttribute("aria-valuenow", String(portsDone));
    $("overall-progress").setAttribute("aria-valuetext", `${fmt(portsDone)} of ${fmt(portsTotal)} requested TCP/UDP port checks complete; ${fmt(complete)} of ${fmt(total)} IPs fully complete; ${fmt(failed)} unresolved IPs`);
    $("summary-counts").replaceChildren();
    addCount(`${fmt(s.active_processes)} / ${fmt(job.concurrency || job.settings?.concurrency || job.plan?.settings?.concurrency)}`, "processes active");
    addCount(fmt(s.targets_running), "IPs active"); addCount(fmt(s.targets_queued), "IPs queued"); addCount(fmt(failed), "IPs unresolved");
    addCount(`${fmt(complete)} / ${fmt(total)}`, "IPs fully complete");
    const protocols = job.protocols || job.plan?.protocols || ["tcp"];
    if (s.ports_total != null) addCount(`${fmt(s.ports_complete)} / ${fmt(s.ports_total)}`, protocols.length > 1 ? "TCP/UDP pairs complete" : protocols[0].toUpperCase() + " ports complete");
    const formats = job.output_formats || job.configuration?.output_formats || job.plan?.output_formats;
    $("package-formats").textContent = Array.isArray(formats) ? "Selected formats: " + formats.map(format => format === "html" ? "HTML report" : format === "console" ? "Console" : "." + format).join(", ") + "." : "";
    const sched = job.scheduler || {}, health = $("scan-health-panel"), recent = sched.recent_events || [];
    health.hidden = false;
    $("scan-health-profile").textContent = sched.pacing_enabled ? "Rate limited" : sched.pause_enabled ? "Batch pauses" : "Default timing";
    $("scan-health-workers").textContent = (sched.workers_by_ip || []).map(item => `${item.ip}: ${item.workers}`).slice(0,6).join(" · ") || "No processes running";
    $("scan-health-pacing").textContent = sched.pacing_enabled ?
      `Discovery rate: ${Number(sched.rate_min || job.settings?.discovery_rate || 0).toFixed(1)}–${Number(sched.rate_max || job.settings?.discovery_rate || 0).toFixed(1)} probes/s per process` :
      `Multiple workers on one IP: ${job.settings?.allow_worker_assist ? "On (up to " + job.settings.max_workers_per_ip + "/IP)" : "Off"}`;
    $("scan-health-cooling").textContent = `${fmt(sched.cooling_targets || 0)} IPs waiting for scheduled start`;
    const events = $("scan-health-events"); events.replaceChildren();
    for (const entry of recent.slice(0, 5)) {
      const detail = entry.details || {}, label = {rate_reduced:"Rate reduced",rate_increased:"Rate restored",batch_pause:"Scheduled pause",worker_assigned:"Worker assigned",attempt_finished:"Attempt finished",batch_split:"Batch split",retry_scheduled:"Retry scheduled"}[entry.kind] || entry.kind;
      const value = entry.kind === "batch_pause" ? `${detail.delay_seconds || 0}s` :
        (entry.kind === "rate_reduced" || entry.kind === "rate_increased") ? `${detail.from_rate || "?"} to ${detail.to_rate || "?"} probes/s` :
        entry.kind === "worker_assigned" ? `${detail.batch} · ${detail.workers_on_ip} worker(s)/IP` :
        entry.kind === "attempt_finished" ? `${detail.batch} · ${detail.status}` :
        entry.kind === "batch_split" ? `${detail.parent} · ${detail.child_sizes?.join("+") || "split"} ports` :
        entry.kind === "retry_scheduled" ? `${detail.batch} · retry queued` : "";
      events.appendChild(el("li", "", `${timestamp(entry.at)} · ${label} · ${value}`));
    }
    runtimeError("job-error", job.error);
    const gameStatus = `${statusText(job.status)} · ${fmt(complete)} / ${fmt(total)} IPs complete · ${fmt(s.active_processes)} active`;
    if ($("game-scan-status").textContent !== gameStatus) $("game-scan-status").textContent = gameStatus;
    renderControls(); renderSourceIP();
  }
  async function loadJobs() {
    const data = await api("/api/jobs"); state.jobs = data.jobs || []; state.lastJobsAt = Date.now(); renderJobs();
  }
  async function refreshJob() {
    if (!state.jobId) return;
    const generation = state.jobGeneration, path = jobPath(), data = await api(path);
    if (generation !== state.jobGeneration) return;
    if (state.job?.status !== data.job?.status) state.targetsDirty = true;
    state.job = data.job; const index = state.jobs.findIndex(j => String(j.id) === String(state.jobId));
    if (index >= 0) state.jobs[index] = { ...state.jobs[index], ...state.job }; renderJobs(); renderJob();
  }
  function targetDownloadName(target) {
    const ip = target.ip.replaceAll(":", "_"), name = targetNames(target)[0];
    const base = target.export_name || (name ? name + " (" + ip + ")" : ip);
    return base.endsWith(".zip") ? base : base + ".zip";
  }
  function targetStatus(target) { return target.schedule_state === "cooldown" ? "cooldown" : target.status; }
  function targetClass(target) { return tone(targetStatus(target)); }
  function targetNames(target) { return Array.isArray(target?.hostnames) ? target.hostnames.filter(name => typeof name === "string" && name) : []; }
  function shortNames(target, limit = 2) { const names = targetNames(target), extra = names.length - limit; return names.slice(0, limit).join(", ") + (extra > 0 ? ` +${fmt(extra)} ${extra === 1 ? "name" : "names"}` : ""); }
  function targetLabel(target) { const names = shortNames(target); return (names ? names + " · " : "") + target.ip + " · " + statusText(targetStatus(target)); }
  function compareTargets(a, b) { return collator.compare(targetNames(a)[0] || a.ip, targetNames(b)[0] || b.ip) || collator.compare(a.ip, b.ip); }
  function targetMatches(target) {
    const filter = $("status-filter").value;
    if (filter === "running") return ["running", "service"].includes(target.status);
    if (filter === "attention") return ["retry", "failed", "down", "aborted", "cancelled"].includes(target.status) || !!target.service_stale || !!target.rerun_warning;
    if (filter === "complete") return target.status === "complete";
    if (filter === "queued") return target.status === "queued";
    return true;
  }
  function renderTargetPicker() {
    const select = $("target-select"), current = state.targets.find(t => String(t.id) === String(state.selectedId)) || state.target;
    const pin = current && !state.filtered.some(t => String(t.id) === String(current.id));
    const ordered = [...state.filtered].sort(compareTargets);
    const signature = ordered.map(t => t.id).join(",") + (pin ? "|pin:" + current.id : "");
    const optionLabel = target => targetLabel(target) + (pin && String(target.id) === String(current.id) ? " · outside filter" : "");
    if (signature !== state.pickerSignature) {
      select.replaceChildren(); state.pickerOptions.clear();
      const appendOption = target => { const option = el("option", null, optionLabel(target)); option.value = String(target.id); select.appendChild(option); state.pickerOptions.set(String(target.id), option); };
      if (pin) appendOption(current);
      ordered.forEach(appendOption);
      if (!ordered.length && !pin) { const option = el("option", null, state.targetsBusy ? "Loading targets…" : "No targets"); option.value = ""; select.appendChild(option); }
      state.pickerSignature = signature;
    } else {
      ordered.forEach(target => { const option = state.pickerOptions.get(String(target.id)); if (option && option.textContent !== optionLabel(target)) option.textContent = optionLabel(target); });
      if (pin) { const option = state.pickerOptions.get(String(current.id)); if (option) option.textContent = optionLabel(current); }
    }
    select.value = state.selectedId == null ? "" : String(state.selectedId); select.disabled = !state.targets.length && !current;
  }
  function selectionNote() {
    if (state.selectedId == null) { $("selection-note").textContent = "Choose a target from the dropdown."; return; }
    const filtered = state.filtered.some(t => String(t.id) === String(state.selectedId)), visible = state.visible.some(t => String(t.id) === String(state.selectedId));
    $("selection-note").textContent = !filtered ? "Selected IP is outside the filter." : !visible ? "Selected IP is offscreen; details remain open." : "";
  }
  function renderTargetRows() {
    const viewport = $("target-scroll"), body = $("target-rows"), height = Math.max(ROW, viewport.clientHeight - HEADER), total = state.filtered.length;
    const maxTop = Math.max(0, total * ROW - height); if (viewport.scrollTop > maxTop) viewport.scrollTop = maxTop;
    const first = Math.min(Math.max(0, total - 1), Math.floor(viewport.scrollTop / ROW)), last = Math.min(total, Math.ceil((viewport.scrollTop + height) / ROW));
    const start = Math.max(0, first - 3), end = Math.min(total, last + 3), focusId = document.activeElement?.dataset.targetId;
    let focusNode = null; state.visible = state.filtered.slice(first, last); body.replaceChildren();
    function spacer(heightPx) { if (!heightPx) return; const row = el("tr", "spacer"), cell = el("td"); row.setAttribute("aria-hidden", "true"); cell.colSpan = 3; row.style.height = cell.style.height = heightPx + "px"; row.appendChild(cell); body.appendChild(row); }
    if (!total) { const row = el("tr"), cell = el("td", "empty-row", state.targetsBusy ? "Loading targets…" : "No IPs match these filters. Your selected target stays open."); cell.colSpan = 3; row.appendChild(cell); body.appendChild(row); }
    spacer(start * ROW);
    state.filtered.slice(start, end).forEach((target, index) => {
      const selected = String(target.id) === String(state.selectedId);
      const row = el("tr", "target-row" + (selected ? " selected" : ""));
      row.setAttribute("aria-rowindex", String(start + index + 2));
      row.setAttribute("tabindex", "0");
      row.setAttribute("aria-selected", String(selected));
      row.setAttribute("aria-label", `View ${targetLabel(target)} scan results`);
      row.dataset.targetId = String(target.id);
      row.title = `View ${targetLabel(target)}`;
      row.addEventListener("click", () => void chooseTarget(target.id));
      row.addEventListener("keydown", event => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          void chooseTarget(target.id);
        }
      });
      if (focusId === String(target.id)) focusNode = row;
      const ipCell = el("td"), names = shortNames(target, 1), identity = el("span", "target-ip");
      if (names) identity.append(el("span", "target-primary", names), el("span", "target-secondary", target.ip)); else identity.textContent = target.ip;
      ipCell.appendChild(identity);
      const statusCell = el("td"), chip = el("span", "badge " + targetClass(target), statusText(targetStatus(target))); chip.title = statusText(targetStatus(target)); statusCell.appendChild(chip);
      const portTotal = Math.max(0, number(target.ports_total));
      const portDone = Math.min(portTotal, Math.max(0, number(target.ports_complete)));
      const percentage = portTotal ? portDone / portTotal * 100 : 0;
      const progress = el("td", "target-progress-cell"), percentageLabel = el("span", "target-progress-percent", percentage.toFixed(1) + "%");
      const isActive = targetStatus(target) === "running" && portDone < portTotal;
      const track = el("span", "target-progress-track" + (isActive ? " scan-active" : "")), fill = el("span", "target-progress-fill");
      track.setAttribute("aria-hidden", "true"); fill.style.width = percentage + "%"; track.appendChild(fill);
      progress.append(percentageLabel, track);
      progress.title = `${fmt(portDone)} / ${fmt(portTotal)} port checks completed`;
      row.append(ipCell, statusCell, progress); body.appendChild(row);
    });
    spacer((total - end) * ROW);
    if (focusNode) focusNode.focus({ preventScroll: true }); selectionNote();
  }
  function applyFilters(reset = true) {
    state.filtered = state.targets.filter(targetMatches).sort(compareTargets);
    if (reset) $("target-scroll").scrollTop = 0;
    renderTargetPicker(); renderTargetRows();
  }
  async function loadTargets() {
    if (!state.jobId || state.targetsBusy) return;
    const generation = state.jobGeneration, path = jobPath(), all = []; let offset = 0, total = Infinity;
    state.targetsBusy = true; $("targets-loading").textContent = "Loading targets…";
    try {
      while (offset < total) {
        const data = await api(path + `/targets?offset=${offset}&limit=1000`);
        if (generation !== state.jobGeneration) return;
        const items = data.items || []; total = number(data.total); all.push(...items); offset += items.length;
        $("targets-loading").textContent = `Loaded ${fmt(all.length)} / ${fmt(total)}`;
        if (!items.length) break;
      }
      if (generation !== state.jobGeneration) return;
      state.targets = all; state.lastTargetsAt = Date.now(); state.targetsDirty = false;
      if (state.selectedId == null && all.length) {
        const target = all[0];
        await chooseTarget(target.id);
      }
      applyFilters(false);
    } finally {
      if (generation === state.jobGeneration) { state.targetsBusy = false; $("targets-loading").textContent = state.targets.length ? `${fmt(state.targets.length)} ${state.targets.length === 1 ? "IP" : "IPs"}` : ""; }
    }
  }
  function targetContext() { return state.jobGeneration + ":" + state.targetGeneration; }
  function resetSavedDNS() {
    state.savedDNS = new Map(); state.savedDNSJob = state.jobId == null ? null : String(state.jobId);
    state.savedDNSReady = false; state.savedDNSBusy = false; state.savedDNSError = "";
  }
  async function loadSavedDNS() {
    if (!state.jobId) return;
    if (state.savedDNSJob !== String(state.jobId)) resetSavedDNS();
    if (state.savedDNSReady || state.savedDNSBusy) return;
    const info = state.job?.dns_resolution, embedded = info?.records;
    if (Array.isArray(embedded)) {
      embedded.forEach(record => { if (typeof record.hostname === "string") state.savedDNS.set(record.hostname, record); });
      state.savedDNSReady = true; renderTargetIdentity(); return;
    }
    let total = Math.max(0, number(info?.record_count)), offset = 0;
    if (!total) { state.savedDNSReady = true; return; }
    const generation = state.jobGeneration, id = String(state.jobId), path = jobPath();
    state.savedDNSBusy = true; state.savedDNSError = ""; renderTargetIdentity();
    try {
      while (offset < total) {
        const data = await api(path + `/dns-resolution?offset=${offset}&limit=1000`);
        if (generation !== state.jobGeneration || id !== String(state.jobId)) return;
        if (data.job_id != null && String(data.job_id) !== id) throw new Error("The DNS mapping did not match the selected job.");
        const items = Array.isArray(data.items) ? data.items : [];
        total = Math.max(0, number(data.total));
        if (data.offset != null && number(data.offset) !== offset) throw new Error("The DNS mapping returned an unexpected offset.");
        if (!items.length && offset < total) throw new Error("The saved DNS mapping was incomplete.");
        items.forEach(record => { if (typeof record.hostname === "string") state.savedDNS.set(record.hostname, record); });
        offset += items.length;
        if (!items.length) break;
      }
      state.savedDNSReady = true;
    } catch (error) {
      if (generation !== state.jobGeneration || id !== String(state.jobId)) return;
      state.savedDNSError = "Saved resolution details could not be loaded. Reopen this job to retry. " + error.message;
    } finally {
      if (generation === state.jobGeneration && id === String(state.jobId)) { state.savedDNSBusy = false; renderTargetIdentity(); }
    }
  }
  function portNumbers(entries, protocol, expectedState = "open") {
    const ports = new Set();
    for (const entry of Array.isArray(entries) ? entries : []) {
      const structured = entry !== null && typeof entry === "object";
      if (structured && (entry.protocol && entry.protocol !== protocol || entry.state && expectedState && entry.state !== expectedState)) continue;
      const value = structured ? entry.port ?? entry.portid : entry;
      if (typeof value !== "number" && (typeof value !== "string" || !/^\d+$/.test(value))) continue;
      const port = Number(value);
      if (Number.isInteger(port) && port >= 0 && port <= 65535) ports.add(port);
    }
    return [...ports].sort((a, b) => a - b);
  }
  function targetProtocols(target) {
    const explicit = Array.isArray(target?.protocols) ? target.protocols.filter(protocol => ["tcp", "udp"].includes(protocol)) : [];
    if (explicit.length) return ["tcp", "udp"].filter(protocol => explicit.includes(protocol));
    const mapped = ["tcp", "udp"].filter(protocol => Object.hasOwn(target?.open_ports_by_protocol || {}, protocol) || Object.hasOwn(target?.coverage_by_protocol || {}, protocol));
    return mapped.length ? mapped : ["tcp"];
  }
  function confirmedPorts(target, protocol) {
    if (target?.open_ports_by_protocol && Object.hasOwn(target.open_ports_by_protocol, protocol)) return portNumbers(target.open_ports_by_protocol[protocol], protocol);
    return protocol === "tcp" ? portNumbers(target?.open_ports, protocol) : [];
  }
  function confirmedTCPPorts(target) { return confirmedPorts(target, "tcp"); }
  function protocolCoverage(target, protocol, protocols) {
    const coverage = target?.coverage_by_protocol?.[protocol];
    if (coverage) return { complete: Math.max(0, number(coverage.complete)), total: Math.max(0, number(coverage.total)) };
    return protocols.length === 1 ? { complete: Math.max(0, number(target?.ports_complete)), total: Math.max(0, number(target?.ports_total)) } : { complete: 0, total: 0 };
  }
  function renderPortChips(id, ports, protocol, uncertain = false) {
    const container = $(id), signature = `${protocol}:${uncertain}:${ports.slice(0, PORT_CHIPS).join(",")}`;
    if (container.dataset.signature === signature) return;
    container.dataset.signature = signature; container.replaceChildren();
    ports.slice(0, PORT_CHIPS).forEach(port => {
      const chip = el("span", "port-chip", String(port)); chip.setAttribute("role", "listitem");
      chip.title = `${port}/${protocol} · ${uncertain ? "open or filtered" : "confirmed open"}`; container.appendChild(chip);
    });
  }
  function setPortField(id, value) { const field = $(id); if (field.value !== value) field.value = value; }
  function renderOpenPorts(target) {
    const box = $("open-ports-summary"), feedback = $("open-ports-copy-note");
    const key = target ? `${state.jobId}:${target.id}:${target.ip}` : "", protocols = targetProtocols(target);
    const ports = { tcp: confirmedPorts(target, "tcp"), udp: confirmedPorts(target, "udp") };
    const count = protocols.reduce((sum, protocol) => sum + ports[protocol].length, 0);
    if (box.dataset.target !== key) {
      ["open-tcp-full", "open-udp-full", "udp-uncertain-full", "udp-unclassified-full"].forEach(id => { $(id).open = false; });
    }
    if (box.dataset.target !== key) { feedback.hidden = true; feedback.textContent = ""; }
    box.dataset.target = key; box.hidden = !target;
    if (!target) {
      ["tcp", "udp"].forEach(protocol => {
        setPortField("open-" + protocol + "-values", "");
        $("open-" + protocol + "-full").hidden = true;
        $("copy-open-" + protocol).disabled = true;
      });
      return;
    }
    const confirmedUDP = new Set(ports.udp);
    const uncertain = portNumbers(target.uncertain_ports_by_protocol?.udp, "udp", "open|filtered").filter(port => !confirmedUDP.has(port));
    const uncertainSet = new Set(uncertain);
    const unresolved = portNumbers(target.unclassified_ports_by_protocol?.udp, "udp", null).filter(port => !confirmedUDP.has(port) && !uncertainSet.has(port));
    const udpUnknown = uncertain.length + unresolved.length;
    $("open-ports-count").textContent = `${fmt(count)} confirmed open`;
    protocols.forEach(protocol => {
      const values = ports[protocol], prefix = "open-" + protocol, coverage = protocolCoverage(target, protocol, protocols), complete = coverage.total > 0 && coverage.complete >= coverage.total;
      $(prefix + "-count").textContent = `${fmt(values.length)} open`;
      $(prefix + "-coverage").textContent = `${fmt(coverage.complete)} / ${fmt(coverage.total)} ${protocol.toUpperCase()} ports checked`;
      renderPortChips(prefix + "-chips", values, protocol);
      const empty = $(prefix + "-empty"); empty.hidden = !!values.length;
      empty.textContent = protocol === "udp" && udpUnknown ? "No confirmed open UDP ports. Uncertain results are listed below." : complete ? `No open ${protocol.toUpperCase()} ports were found in the requested ports.` : "No open ports confirmed in completed batches yet.";
      const remaining = Math.max(0, values.length - PORT_CHIPS), more = $(prefix + "-more"); more.hidden = !remaining;
      more.textContent = `${fmt(remaining)} more · open the full list below or copy all ${protocol.toUpperCase()} ports.`;
      setPortField(prefix + "-values", (protocols.length > 1 && values.length ? protocol === "tcp" ? "T:" : "U:" : "") + values.join(", "));
      $(prefix + "-full").hidden = !values.length; $("copy-open-" + protocol).disabled = !values.length;
    });
    ["tcp", "udp"].forEach(protocol => {
      const absent = !protocols.includes(protocol);
      $("open-" + protocol + "-card").hidden = absent;
      if (absent) {
        setPortField("open-" + protocol + "-values", "");
        $("open-" + protocol + "-full").hidden = true;
        $("copy-open-" + protocol).disabled = true;
      }
    });
    $("udp-uncertain-results").hidden = !udpUnknown;
    $("udp-uncertain-count").textContent = `${fmt(udpUnknown)} uncertain`;
    $("udp-uncertain-note").textContent = uncertain.length ? `${fmt(uncertain.length)} UDP ports were observed open|filtered. This does not confirm they are open. Service probing can refine these results.` + (uncertain.length > PORT_CHIPS ? ` Showing the first ${PORT_CHIPS}; the full list is below.` : "") : "Individual UDP states could not be identified from an aggregate result. They remain unknown.";
    renderPortChips("udp-uncertain-chips", uncertain, "udp", true);
    $("udp-uncertain-full").hidden = !uncertain.length;
    setPortField("udp-uncertain-values", uncertain.join(", "));
    $("udp-unclassified-note").hidden = !unresolved.length;
    $("udp-unclassified-note").textContent = `${fmt(unresolved.length)} additional UDP ports have unclassified individual results. These are not confirmed open or closed.`;
    $("udp-unclassified-full").hidden = !unresolved.length; setPortField("udp-unclassified-values", unresolved.join(", "));
    const covered = Math.max(0, number(target.ports_complete)), total = Math.max(0, number(target.ports_total));
    const complete = total > 0 && covered >= total, unit = protocols.length > 1 ? "protocol-port pairs" : protocols[0].toUpperCase() + " ports";
    const coverage = `${fmt(covered)} / ${fmt(total)} requested ${unit} checked.`;
    const stopped = ["failed", "cancelled", "down"].includes(target.status) || ["failed", "cancelled", "complete", "complete_with_errors"].includes(state.job?.status);
    let label, cls = "", note;
    if (complete) {
      label = "Discovery complete"; cls = "complete";
      note = `${coverage} Results include completed discovery and service scans.` + (udpUnknown ? " UDP uncertainty remains below; checked does not mean closed." : "");
    } else if (target.status === "down") {
      label = "Host down"; cls = "warning"; note = `${coverage} Host discovery reported the target down. Remaining port states are unknown.`;
    } else if (stopped) {
      label = "Incomplete"; cls = "warning"; note = `${coverage} Results from completed scans; remaining ports are unknown.`;
    } else if (state.job?.status === "cancelling") {
      label = "Stopping"; cls = "warning"; note = `${coverage} Nmap processes are stopping; current findings remain available.`;
    } else if (["paused", "pausing"].includes(state.job?.status)) {
      label = state.job.status === "paused" ? "Paused" : "Pausing"; cls = "warning"; note = `${coverage} Results so far; discovery is incomplete.`;
    } else if (state.job?.status === "running" || ["running", "retry"].includes(target.status)) {
      label = "Updating"; cls = "running"; note = `${coverage} ` + (count ? "Confirmed results appear as batches finish." : "No open ports confirmed in completed batches yet.");
    } else {
      label = covered ? "Partial" : "Waiting"; note = `${coverage} ` + (count ? "Results so far; discovery is incomplete." : "Waiting for completed batches. This is not a final result.");
    }
    $("open-ports-status").className = "badge" + (cls ? " " + cls : ""); $("open-ports-status").textContent = label;
    if ($("open-ports-note").textContent !== note) $("open-ports-note").textContent = note;
  }
  async function copyOpenPorts(protocol) {
    if (protocol !== "tcp" && protocol !== "udp") return;
    const prefix = "open-" + protocol, field = $(prefix + "-values"), feedback = $("open-ports-copy-note");
    if (!state.target || !field.value) return;
    const value = field.value.replaceAll(", ", ","), context = targetContext(), ip = state.target.ip;
    const current = () => context === targetContext() && state.target?.ip === ip;
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(value);
        if (current()) { feedback.textContent = protocol.toUpperCase() + " port list copied."; feedback.hidden = false; }
        return;
      } catch (_) { /* The full list remains selectable without clipboard permission. */ }
    }
    if (!current()) return;
    $(prefix + "-full").open = true; field.hidden = false; field.focus(); field.select?.();
    feedback.textContent = "Select the port list and press Ctrl+C or Cmd+C to copy."; feedback.hidden = false;
  }
  function renderTargetIdentity() {
    const target = state.target;
    renderOpenPorts(target);
    $("view-service-output").disabled = !target || target.service_status === "not_requested";
    $("target-empty").hidden = !!target; $("download-target").disabled = !target;
    if (!target) { $("target-actions").hidden = true; $("target-status").textContent = "No target selected"; $("target-address").textContent = ""; $("target-hostnames").hidden = true; $("target-dns-note").hidden = true; runtimeError("target-error", ""); return; }
    badge($("target-status"), targetStatus(target)); $("package-name").textContent = targetDownloadName(target);
    const names = targetNames(target), nameBox = $("target-hostnames"); nameBox.hidden = !names.length;
    $("target-address").textContent = names[0] || target.ip;
    const nameText = names.length ? "Scanned IP: " + target.ip + (names.length > 1 ? " · Other FQDNs: " + names.slice(1).join(", ") : "") + (target.direct_input ? " · IP also requested directly" : "") : "";
    if (nameBox.textContent !== nameText) nameBox.textContent = nameText;
    const nameSet = new Set(names), embedded = state.job?.dns_resolution?.records;
    const mapped = Array.isArray(embedded) ? embedded.filter(record => nameSet.has(record.hostname)) : state.savedDNSJob === String(state.jobId) ? names.map(name => state.savedDNS.get(name)).filter(Boolean) : [];
    const resolvedAt = [...new Set(mapped.map(record => record.resolved_at).filter(Boolean))].sort();
    const runningJob = ["running", "paused", "ready"].includes(state.job?.status);
    const resumableAbort = target.status === "aborted" && !target.discarded && ["running", "paused", "ready", "complete_with_errors"].includes(state.job?.status);
    const controls = $("target-actions"); controls.hidden = (!runningJob || ["complete", "failed", "down", "cancelled", "aborted"].includes(target.status)) && !resumableAbort;
    $("resume-aborted-target").hidden = !resumableAbort;
    $("abort-target").hidden = !runningJob || ["complete", "failed", "down", "cancelled", "aborted"].includes(target.status);
    $("pause-target").hidden = target.control_state !== "active" || !runningJob;
    $("resume-target").hidden = target.control_state !== "paused" || !runningJob;
    $("skip-target-nse").hidden = !state.job?.needs_enrichment || target.control_state !== "active" || !!target.skip_to_service;
    $("stop-target-udp").hidden = !runningJob || target.control_state !== "active" || !target.protocols?.includes("udp") || (target.stopped_protocols || []).includes("udp");
    $("target-dns-note").hidden = !names.length;
    $("target-dns-note").textContent = names.length ? "Saved DNS mapping for this job; " + target.ip + " stays fixed on resume." + (resolvedAt.length ? " Resolved " + timestamp(resolvedAt[0]) + (resolvedAt.length > 1 ? " to " + timestamp(resolvedAt.at(-1)) : "") + "." : "") + (state.savedDNSBusy ? " Loading saved resolution times…" : state.savedDNSError ? " " + state.savedDNSError : "") : "";
    runtimeError("target-error", [target.error, target.rerun_warning].filter(Boolean).filter((v,i,a)=>a.indexOf(v)===i).join(" · "));
    const completed = number(target.ports_complete), total = number(target.ports_total), percentage = total ? completed / total * 100 : 0;
    $("port-complete").style.width = Math.min(100, percentage) + "%";
    progressActivity($("port-progress"), targetStatus(target) === "running" && completed < total);
    $("port-progress").setAttribute("aria-valuemax", String(total || 1)); $("port-progress").setAttribute("aria-valuenow", String(completed));
    const protocols = targetProtocols(target), portUnit = protocols.length > 1 ? "protocol-port pairs" : protocols[0].toUpperCase() + " ports";
    $("port-coverage").textContent = `${fmt(completed)} / ${fmt(total)} requested ${portUnit} complete`;
    $("discovery-state").textContent = completed === total && total ? "Complete" : statusText(targetStatus(target));
    const serviceStatus = target.service_status || "waiting";
    badge($("service-state"), serviceStatus);
    const contexts = target.service_contexts;
    const serviceTotal = Math.max(0, number(contexts?.total));
    const serviceDone = Math.min(serviceTotal, Math.max(0, number(contexts?.complete)));
    const serviceFailed = Math.min(serviceTotal - serviceDone, Math.max(0, number(contexts?.failed)));
    const serviceProgress = $("service-progress");
    serviceProgress.hidden = serviceTotal === 0;
    progressActivity(serviceProgress, number(contexts?.running) > 0 && serviceDone + serviceFailed < serviceTotal);
    serviceProgress.setAttribute("aria-valuemax", String(serviceTotal || 1));
    serviceProgress.setAttribute("aria-valuenow", String(serviceDone));
    serviceProgress.setAttribute("aria-valuetext", serviceTotal ? `${fmt(serviceDone)} of ${fmt(serviceTotal)} service contexts complete${serviceFailed ? `; ${fmt(serviceFailed)} failed` : ""}` : "No service contexts to track");
    $("service-progress-complete").style.width = (serviceTotal ? serviceDone / serviceTotal * 100 : 0) + "%";
    $("service-progress-failed").style.width = (serviceTotal ? serviceFailed / serviceTotal * 100 : 0) + "%";
    $("service-progress-count").textContent = serviceTotal ? `${fmt(serviceDone)} / ${fmt(serviceTotal)} contexts complete${serviceFailed ? ` · ${fmt(serviceFailed)} failed` : ""}${number(contexts?.running) ? ` · ${fmt(number(contexts.running))} running` : ""}` : serviceStatus === "not_requested" ? "Not requested" : serviceStatus === "skipped_no_open_ports" ? "No eligible ports for a follow-up" : serviceStatus === "blocked" ? "Blocked by incomplete discovery" : "No service contexts running";
    const contextCount = contexts ? `${fmt(contexts.complete)} / ${fmt(contexts.total)} service contexts complete. ` : "";
    $("service-detail").textContent = target.service_status === "not_requested"
      ? "This scan did not request Service/NSE. Use -sV, -sC or --script."
      : contextCount + (names.length ? "Each FQDN has its own follow-up. " : "One follow-up per IP. ")
        + (protocols.includes("udp") ? "Uncertain UDP candidates included. " : "") + "See output below.";
    renderServiceOutput();
    renderControls(); selectionNote();
  }
  async function refreshTarget() {
    if (state.selectedId == null || !state.jobId) return;
    const context = targetContext(), data = await api(targetPath()); if (context !== targetContext()) return;
    state.target = data.target; const index = state.targets.findIndex(t => String(t.id) === String(state.selectedId));
    if (index >= 0) state.targets[index] = { ...state.targets[index], ...state.target };
    renderTargetIdentity(); applyFilters(false);
  }
  function batchAt(index) { const page = state.batchPages.get(Math.floor(index / BATCH_PAGE)); return page && page.items[index % BATCH_PAGE]; }
  async function loadBatchPage(page, force = false) {
    if (state.selectedId == null || !state.jobId) return;
    const existing = state.batchPages.get(page); if (existing && !force) return;
    if (state.batchPending.has(page)) return state.batchPending.get(page);
    const context = targetContext(), path = targetPath(); let stale = false;
    const promise = (async () => {
      const data = await api(path + `/batches?offset=${page * BATCH_PAGE}&limit=${BATCH_PAGE}`);
      if (context !== targetContext()) return;
      const total = number(data.total);
      if (total < state.batchTotal) { stale = true; return; }
      if (total !== state.batchTotal) state.batchPages.clear();
      state.batchTotal = total; state.batchPages.set(page, { items: data.items || [], at: Date.now() });
      if (state.batchPages.size > 8) [...state.batchPages.keys()].sort((a, b) => Math.abs(b - page) - Math.abs(a - page)).slice(0, state.batchPages.size - 8).forEach(key => state.batchPages.delete(key));
      renderBatchWindow();
    })().catch(error => { if (context === targetContext()) $("port-range").textContent = error.message; }).finally(() => { if (context === targetContext()) { state.batchPending.delete(page); if (stale) frame(renderBatchWindow); } });
    state.batchPending.set(page, promise); return promise;
  }
  function batchPortLabel(batch) { return String(batch.label || (Array.isArray(batch.ports) ? batch.ports.join(",") : batch.ports) || "Batch " + batch.id); }
  function batchMetadata(batch) {
    const pattern = batch.pattern === "mixed" ? "Randomized ports · " : "";
    const protocols = Array.isArray(batch.protocols) ? batch.protocols.map(protocol => protocol.toUpperCase()).join(" + ") : "";
    const stage = batch.stage === "common" ? "Common ports · " : batch.stage === "remaining" ? "Remaining ports · " : "";
    return `${stage}${pattern}${fmt(batch.port_count)} ${protocols ? protocols + " " : ""}ports · ${fmt(batch.attempt_count)} ${number(batch.attempt_count) === 1 ? "attempt" : "attempts"}`;
  }
  function openBatchDetails(batch) {
    $("batch-dialog-title").textContent = "Batch " + (batch.key || batch.id);
    state.selectedBatch = batch;
    $("terminate-batch").hidden = !["queued", "running"].includes(batch.status) || !state.job || ["complete", "complete_with_errors", "cancelled", "failed"].includes(state.job.status);
    $("retry-batch").hidden = !["complete", "cancelled", "failed"].includes(batch.status) || !["running", "paused", "ready", "complete", "complete_with_errors"].includes(state.job?.status) || state.target?.control_state !== "active" || !!state.target?.skip_to_service;
    $("retry-batch").textContent = batch.status === "complete" ? "Rerun batch" : "Retry batch";
    $("batch-detail-meta").textContent = statusText(batch.status) + (batch.parent_id != null ? " · split from batch " + batch.parent_id : "") + " · " + batchMetadata(batch);
    $("batch-detail-ports").value = batchPortLabel(batch); $("batch-detail-copy-note").hidden = true;
    if (!$("batch-dialog").open) $("batch-dialog").showModal();
  }
  async function copyBatchPorts() {
    const field = $("batch-detail-ports"), note = $("batch-detail-copy-note"), value = field.value;
    if (!value) return;
    try {
      if (!navigator.clipboard?.writeText) throw new Error("Clipboard unavailable");
      await navigator.clipboard.writeText(value);
      if ($("batch-dialog").open && field.value === value) { note.textContent = "Port specification copied."; note.hidden = false; }
    } catch (_) {
      if (!$("batch-dialog").open || field.value !== value) return;
      field.focus(); field.select?.(); note.textContent = "Press Ctrl+C or Cmd+C to copy the selected port specification."; note.hidden = false;
    }
  }
  function renderBatchWindow() {
    const viewport = $("port-scroll"); if (!viewport.clientWidth) return;
    const columns = Math.max(1, Math.min(4, Math.floor((viewport.clientWidth + 10) / 250))), oldTop = viewport.scrollTop;
    let top = state.batchReset ? 0 : columns !== state.batchColumns ? Math.floor(Math.floor(oldTop / TILE_ROW) * state.batchColumns / columns) * TILE_ROW + oldTop % TILE_ROW : oldTop;
    state.batchColumns = columns; state.batchReset = false;
    const rows = Math.ceil(state.batchTotal / columns), height = viewport.clientHeight || 440;
    top = Math.min(top, Math.max(0, rows * TILE_ROW - 10 - height));
    const first = Math.floor(top / TILE_ROW), last = Math.min(rows, Math.ceil((top + height) / TILE_ROW)), start = Math.max(0, first - 2), end = Math.min(rows, last + 2), grid = $("port-tiles");
    grid.replaceChildren(); grid.style.gridTemplateColumns = `repeat(${columns}, minmax(0,1fr))`;
    for (let index = start * columns; index < Math.min(state.batchTotal, end * columns); index++) {
      const batch = batchAt(index), tile = el(batch ? "button" : "div", "port-tile " + (batch ? tone(batch.status) : "loading"));
      if (batch) {
        tile.type = "button"; tile.title = "View every port and batch details";
        tile.setAttribute("aria-label", `Batch ${batch.key || batch.id}, ${statusText(batch.status)}, ${batchMetadata(batch)}. View all ports.`);
        const label = el("strong", "tile-ports"), tokens = batch.pattern === "mixed" ? [] : batchPortLabel(batch).split(",");
        if (batch.pattern === "mixed") label.appendChild(el("span", "port-fragment", `Shuffled · ${fmt(batch.port_count)} ports`));
        if (batch.pattern !== "mixed") tokens.slice(0, 3).forEach((token, part) => { label.appendChild(el("span", "port-fragment", token.trim() + (part < Math.min(3, tokens.length) - 1 ? "," : ""))); });
        if (batch.pattern !== "mixed" && tokens.length > 3) label.appendChild(el("span", "tile-more", `+${fmt(tokens.length - 3)} more`));
        tile.append(label, el("span", "tile-subtitle", statusText(batch.status) + (batch.parent_id != null ? " · split child" : "")), el("span", "tile-subtitle tile-meta", `${fmt(batch.port_count)} ports · ${fmt(batch.attempt_count)} ${number(batch.attempt_count) === 1 ? "attempt" : "attempts"}`));
        tile.addEventListener("click", () => openBatchDetails(batch));
      } else tile.append(el("strong", null, "Loading…"), el("span", "tile-subtitle", "Batch " + (index + 1)));
      grid.appendChild(tile);
    }
    $("port-top").style.height = start * TILE_ROW + "px"; $("port-bottom").style.height = (rows - end) * TILE_ROW + "px";
    if (viewport.scrollTop !== top) viewport.scrollTop = top; state.batchTop = top;
    $("port-range").textContent = state.batchTotal ? `Visible ${first * columns + 1}–${Math.min(last * columns, state.batchTotal)} of ${fmt(state.batchTotal)} batches` : "No discovery batches yet";
    if (state.batchTotal) { const firstPage = Math.floor(start * columns / BATCH_PAGE), lastPage = Math.floor((Math.min(state.batchTotal, end * columns) - 1) / BATCH_PAGE); for (let page = firstPage; page <= lastPage; page++) if (!state.batchPages.has(page) && !state.batchPending.has(page)) void loadBatchPage(page); }
  }
  async function refreshVisibleBatches() {
    if (state.selectedId == null) return;
    const index = Math.floor($("port-scroll").scrollTop / TILE_ROW) * state.batchColumns;
    await loadBatchPage(Math.floor(index / BATCH_PAGE), true);
  }
  function consoleContext() { return `${targetContext()}:${state.consoleGeneration}:${state.consolePhase}`; }
  function consolePhaseQuery() { return state.consolePhase ? "&phase=" + encodeURIComponent(state.consolePhase) : ""; }
  function resetConsole(clearText = false) {
    state.consoleGeneration++; state.attempts = []; state.attemptTotal = 0; state.consoleOffset = 0;
    state.consoleFollow = true; state.consoleBusy = false; state.consoleTop = 0;
    if (clearText) { state.textCache.clear(); state.textPending.clear(); }
    $("console-scroll").scrollTop = 0;
  }
  function setConsolePhase(phase) {
    const next = ["discovery", "service"].includes(phase) ? phase : "";
    if (next === state.consolePhase) return;
    state.consolePhase = next; $("console-phase").value = next; resetConsole(); renderConsole(false);
    if (state.activeTab === "console") void refreshConsole(true);
  }
  function viewServiceOutput() { setConsolePhase("service"); setTab("console"); }
  function resetServiceOutput() {
    state.serviceAttempts = []; state.serviceTotal = 0; state.serviceBusy = false; state.serviceError = "";
    state.serviceExpanded.clear(); state.serviceCopyNotes.clear(); $("service-output-blocks").replaceChildren();
  }
  function renderServiceOutput() {
    const container = $("service-output-blocks"), note = $("service-output-note");
    // Preserve manual selection and scroll position when a poll did not change output.
    const signature = JSON.stringify([targetContext(), state.target?.service_status, state.serviceError,
      state.serviceAttempts.map(attempt => [attempt.id, attempt.status, attempt.error, [state.textCache.get(String(attempt.id))?.text, state.textCache.get(String(attempt.id))?.error, state.textCache.get(String(attempt.id))?.truncated, state.textCache.get(String(attempt.id))?.offset, state.textCache.get(String(attempt.id))?.total], state.serviceExpanded.has(String(attempt.id)), state.serviceCopyNotes.get(String(attempt.id))])]);
    note.textContent = state.serviceError || (state.serviceTotal > 2 ? `Latest 2 of ${fmt(state.serviceTotal)} Service / NSE commands. Open the full history for earlier output.` : "");
    note.hidden = !note.textContent;
    if (container.dataset.signature === signature) return;
    container.dataset.signature = signature; container.replaceChildren();
    if (!state.serviceAttempts.length) {
      const status = state.target?.service_status;
      container.appendChild(el("p", "service-placeholder", status === "not_requested" ? "Service / NSE was not requested for this scan." : status === "skipped_no_open_ports" ? "No follow-up ran because discovery found no eligible ports." : status === "blocked" ? "Service / NSE is blocked. Check the discovery results." : "Service and NSE output will appear here when a follow-up starts."));
      return;
    }
    state.serviceAttempts.forEach(attempt => {
      const id = String(attempt.id), cache = state.textCache.get(id), block = el("article", "command-block service-command"), meta = el("div", "command-meta");
      block.dataset.attemptId = id;
      meta.append(el("span", null, `${attempt.hostname || state.target?.ip || "Service / NSE"} · attempt ${attempt.number || 1}`), el("span", "badge " + tone(attempt.status), statusText(attempt.status)));
      const pre = el("pre", state.serviceExpanded.has(id) ? "service-pre expanded" : "service-pre");
      pre.append(el("span", "command-line", `[${timestamp(attempt.started_at)}] $ ${commandText(attempt)}`), document.createTextNode("\n" + (cache?.text || "")));
      block.append(meta, pre);
      if (!cache) block.appendChild(el("p", "console-note", "Loading service output…"));
      if (cache?.error || attempt.error) block.appendChild(el("p", "console-note", cache?.error || attempt.error));
      addOutputNavigation(block, attempt, cache);
      const controls = el("div", "service-command-actions"), expand = el("button", null, state.serviceExpanded.has(id) ? "Collapse output" : "Expand output"), copy = el("button", null, cache?.truncated || cache?.offset ? "Copy displayed section" : "Copy output");
      expand.type = copy.type = "button"; expand.setAttribute("aria-expanded", String(state.serviceExpanded.has(id)));
      expand.addEventListener("click", () => { if (state.serviceExpanded.has(id)) state.serviceExpanded.delete(id); else state.serviceExpanded.add(id); renderServiceOutput(); });
      copy.disabled = !cache || !!cache.error;
      copy.addEventListener("click", () => void copyServiceOutput(attempt)); controls.append(expand, copy); block.appendChild(controls);
      if (state.serviceCopyNotes.has(id)) block.appendChild(el("p", "small muted service-copy-note", state.serviceCopyNotes.get(id)));
      container.appendChild(block);
    });
  }
  async function copyServiceOutput(attempt) {
    const id = String(attempt.id), cache = state.textCache.get(id), context = targetContext();
    if (!cache || cache.error) return;
    const value = `[${timestamp(attempt.started_at)}] $ ${commandText(attempt)}\n${cache.text}`;
    try {
      if (!navigator.clipboard?.writeText) throw new Error("Clipboard unavailable");
      await navigator.clipboard.writeText(value);
      if (context === targetContext()) { state.serviceCopyNotes.set(id, cache.truncated || cache.offset ? "Command and displayed output section copied." : "Command and output copied."); renderServiceOutput(); }
    } catch (_) {
      if (context !== targetContext()) return;
      state.serviceCopyNotes.set(id, "Clipboard access is unavailable. Select the output above and press Ctrl+C or Cmd+C."); renderServiceOutput();
    }
  }
  async function refreshServiceOutput() {
    if (state.selectedId == null || state.serviceBusy || state.target?.service_status === "not_requested") return;
    const context = targetContext(), path = targetPath(); state.serviceBusy = true;
    try {
      const data = await api(path + "/attempts?offset=0&limit=2&phase=service");
      if (context !== targetContext()) return;
      state.serviceAttempts = data.items || []; state.serviceTotal = number(data.total); state.serviceError = "";
      const visibleIds = new Set(state.serviceAttempts.map(attempt => String(attempt.id)));
      for (const id of state.serviceExpanded) if (!visibleIds.has(id)) state.serviceExpanded.delete(id);
      for (const id of state.serviceCopyNotes.keys()) if (!visibleIds.has(id)) state.serviceCopyNotes.delete(id);
      absorbConsoleText(state.serviceAttempts); renderServiceOutput(); requestConsoleBodies();
    } catch (error) { if (context === targetContext()) { state.serviceError = error.message; renderServiceOutput(); } }
    finally { if (context === targetContext()) state.serviceBusy = false; }
  }
  function stripControls(text) {
    return String(text || "").replace(/\x1b\][^\x07]*(?:\x07|\x1b\\)/g, "").replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "").replace(/\r\n/g, "\n").replace(/\r/g, "\n").replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "");
  }
  function commandText(attempt) {
    if (typeof attempt.command === "string") return attempt.command;
    if (Array.isArray(attempt.command)) return attempt.command.map(x => /\s/.test(String(x)) ? "'" + String(x).replaceAll("'", "'\\''") + "'" : String(x)).join(" ");
    return "Command unavailable";
  }
  function addOutputNavigation(block, attempt, cache) {
    if (!cache || !cache.truncated && !cache.offset) return;
    block.appendChild(el("p", "console-note", `Showing output bytes ${fmt(number(cache.offset) + 1)}–${fmt(cache.nextOffset)} of ${fmt(cache.total)}. Each section is up to 128 KiB; use the controls below to read the rest.`));
    const controls = el("div", "output-section-controls"), previous = el("button", null, "Previous output section"), next = el("button", null, "Next output section");
    previous.type = next.type = "button"; previous.disabled = !cache.offset; next.disabled = !cache.truncated;
    previous.addEventListener("click", () => void shiftOutputChunk(attempt, "previous")); next.addEventListener("click", () => void shiftOutputChunk(attempt, "next"));
    controls.append(previous, next); block.appendChild(controls);
  }
  async function shiftOutputChunk(attempt, direction) {
    const id = String(attempt.id), context = targetContext();
    if (state.textPending.has(id)) await state.textPending.get(id);
    if (context !== targetContext()) return;
    const cache = state.textCache.get(id); if (!cache) return;
    const trail = [...(cache.trail || [])]; let offset;
    if (direction === "next") {
      if (!cache.truncated || number(cache.nextOffset) <= number(cache.offset)) return;
      trail.push(number(cache.offset)); offset = number(cache.nextOffset);
    } else {
      if (!cache.offset) return;
      offset = trail.length ? trail.pop() : Math.max(0, number(cache.offset) - 131072);
    }
    state.serviceCopyNotes.delete(id);
    await loadConsoleText(attempt, true, offset, trail);
  }
  function captureConsoleAnchor() {
    const viewport = $("console-scroll"), nodes = [...$("console-blocks").children];
    const node = nodes.find(n => n.dataset.attemptId && n.offsetTop + n.offsetHeight > viewport.scrollTop) || nodes[0];
    return node?.dataset.attemptId ? { id: node.dataset.attemptId, offset: node.offsetTop - viewport.scrollTop } : null;
  }
  function restoreConsoleAnchor(anchor) {
    if (!anchor) return; const node = [...$("console-blocks").children].find(n => n.dataset.attemptId === anchor.id);
    if (node) $("console-scroll").scrollTop = Math.max(0, node.offsetTop - anchor.offset);
  }
  function consoleBottom() {
    const viewport = $("console-scroll"); if (!viewport.clientHeight) return;
    state.consoleAdjusting = true; viewport.scrollTop = Math.max(0, viewport.scrollHeight - viewport.clientHeight); state.consoleTop = viewport.scrollTop;
    frame(() => { state.consoleAdjusting = false; });
  }
  function renderConsole(preserve = true) {
    const anchor = preserve ? captureConsoleAnchor() : null, container = $("console-blocks"); state.consoleAdjusting = true; container.replaceChildren();
    if (!state.attempts.length) container.appendChild(el("p", "small muted", state.consolePhase === "service" ? state.target?.service_status === "not_requested" ? "This scan did not request service or NSE output." : "No Service / NSE command has started yet. Follow-ups begin after port discovery." : state.consolePhase === "discovery" ? "No discovery command has started for this target." : "No command has started for this target."));
    state.attempts.forEach(attempt => {
      const block = el("section", "command-block"); block.dataset.attemptId = String(attempt.id);
      const meta = el("div", "command-meta"); meta.append(el("span", null, `${attempt.phase === "service" ? "Service / NSE" : "Discovery"}${attempt.hostname ? " · " + attempt.hostname : ""} · attempt ${attempt.number || 1}`), el("span", "badge " + tone(attempt.status), statusText(attempt.status))); block.appendChild(meta);
      const pre = el("pre"), cache = state.textCache.get(String(attempt.id));
      pre.append(el("span", "command-line", `[${timestamp(attempt.started_at)}] $ ${commandText(attempt)}`), document.createTextNode("\n" + (cache?.text || ""))); block.appendChild(pre);
      if (!cache) block.appendChild(el("p", "console-note", "Loading output…"));
      if (cache?.error) block.appendChild(el("p", "console-note", cache.error));
      addOutputNavigation(block, attempt, cache);
      if (attempt.error) block.appendChild(el("p", "console-note", String(attempt.error))); container.appendChild(block);
    });
    const last = Math.max(0, state.attemptTotal - state.consoleOffset), first = Math.max(1, last - state.attempts.length + 1);
    $("console-range").textContent = state.attempts.length ? `Commands ${first}–${last} of ${fmt(state.attemptTotal)} · scroll for history` : "No command history";
    $("console-latest").disabled = !state.attemptTotal;
    if (state.consoleFollow && state.consoleOffset === 0) frame(consoleBottom); else { restoreConsoleAnchor(anchor); state.consoleTop = $("console-scroll").scrollTop; }
    frame(() => { state.consoleAdjusting = false; });
  }
  async function loadConsoleText(attempt, force = false, requestedOffset = null, requestedTrail = null) {
    const id = String(attempt.id), cache = state.textCache.get(id);
    if (!force && cache && (cache.finished || !terminal(attempt.status) && Date.now() - cache.at < 1800)) return;
    if (state.textPending.has(id)) return state.textPending.get(id);
    const context = targetContext(), path = targetPath(), offset = requestedOffset ?? number(cache?.offset), trail = requestedTrail || cache?.trail || [];
    const promise = api(path + `/attempts/${encodeURIComponent(id)}/console?offset=${offset}&limit=131072`).then(data => {
      if (context !== targetContext()) return;
      state.textCache.set(id, { text: stripControls(data.text), offset: number(data.offset ?? offset), nextOffset: number(data.next_offset ?? offset + new TextEncoder().encode(data.text || "").length), trail, total: data.total, truncated: !!data.truncated, finished: terminal(attempt.status), at: Date.now() });
      if (state.activeTab === "console" && state.attempts.some(a => String(a.id) === id)) renderConsole(true);
      if (state.serviceAttempts.some(a => String(a.id) === id)) renderServiceOutput();
    }).catch(error => {
      if (context === targetContext()) { state.textCache.set(id, { ...cache, text: cache?.text || "", error: error.message, at: Date.now(), finished: false }); if (state.activeTab === "console") renderConsole(true); renderServiceOutput(); }
    }).finally(() => { if (context === targetContext()) state.textPending.delete(id); });
    state.textPending.set(id, promise); return promise;
  }
  function requestConsoleBodies() {
    const attempts = [...state.attempts, ...state.serviceAttempts], ids = new Set(attempts.map(a => String(a.id)));
    if (state.textCache.size > 16) [...state.textCache.keys()].filter(id => !ids.has(id)).forEach(id => state.textCache.delete(id));
    const visible = state.activeTab === "console" ? state.attempts : state.serviceAttempts;
    visible.forEach(attempt => void loadConsoleText(attempt));
  }
  function absorbConsoleText(attempts) {
    attempts.forEach(attempt => {
      if (state.textCache.get(String(attempt.id))?.offset) return;
      if (typeof attempt.console_text === "string") state.textCache.set(String(attempt.id), {
        text: stripControls(attempt.console_text), offset: 0, nextOffset: number(attempt.console_next_offset ?? new TextEncoder().encode(attempt.console_text).length), trail: [], total: attempt.console_bytes, truncated: !!attempt.console_truncated,
        finished: terminal(attempt.status), at: Date.now()
      });
    });
  }
  async function refreshConsole(forceLatest = false) {
    if (state.selectedId == null || state.consoleBusy) return;
    state.consoleBusy = true; const context = consoleContext(), path = targetPath(), phase = consolePhaseQuery();
    try {
      const data = await api(path + "/attempts?offset=0&limit=4" + phase); if (context !== consoleContext()) return;
      const total = number(data.total), delta = Math.max(0, total - state.attemptTotal);
      absorbConsoleText(data.items || []);
      if (forceLatest || !state.attempts.length || state.consoleFollow && state.consoleOffset === 0) {
        state.attempts = data.items || []; state.consoleOffset = 0; state.consoleFollow = true; state.attemptTotal = total; renderConsole(false);
      } else {
        state.consoleOffset += delta; state.attemptTotal = total;
        const page = await api(path + `/attempts?offset=${state.consoleOffset}&limit=${Math.max(1, state.attempts.length)}${phase}`); if (context !== consoleContext()) return;
        absorbConsoleText(page.items || []); const updates = new Map((page.items || []).map(a => [String(a.id), a])); state.attempts = state.attempts.map(a => updates.get(String(a.id)) || a); renderConsole(true);
      }
      requestConsoleBodies();
    } catch (error) { if (context === consoleContext()) $("console-range").textContent = error.message; }
    finally { if (context === consoleContext()) state.consoleBusy = false; }
  }
  async function shiftConsole(direction) {
    if (state.consoleBusy || state.selectedId == null) return;
    const older = direction === "older";
    if (older && state.consoleOffset + state.attempts.length >= state.attemptTotal || !older && state.consoleOffset === 0) return;
    state.consoleBusy = true; const context = consoleContext(), path = targetPath(), phase = consolePhaseQuery();
    try {
      let offset = older ? state.consoleOffset + state.attempts.length : Math.max(0, state.consoleOffset - 4);
      let limit = older ? 4 : Math.min(4, state.consoleOffset), data = await api(path + `/attempts?offset=${offset}&limit=${limit}${phase}`);
      if (context !== consoleContext()) return;
      const delta = Math.max(0, number(data.total) - state.attemptTotal);
      if (delta) { state.consoleOffset += delta; offset += delta; state.attemptTotal = number(data.total); data = await api(path + `/attempts?offset=${offset}&limit=${limit}${phase}`); if (context !== consoleContext()) return; }
      const incoming = data.items || []; if (!incoming.length) return; absorbConsoleText(incoming);
      const anchor = captureConsoleAnchor(); state.consoleFollow = false; state.attemptTotal = number(data.total);
      if (older) {
        const known = new Set(state.attempts.map(a => String(a.id))); const combined = [...incoming.filter(a => !known.has(String(a.id))), ...state.attempts];
        const trim = Math.max(0, combined.length - 8); state.attempts = combined.slice(0, 8); state.consoleOffset += trim;
      } else {
        const known = new Set(state.attempts.map(a => String(a.id))), fresh = incoming.filter(a => !known.has(String(a.id)));
        state.attempts = [...state.attempts, ...fresh].slice(-8); state.consoleOffset = Math.max(0, state.consoleOffset - fresh.length);
      }
      renderConsole(true); restoreConsoleAnchor(anchor); state.consoleTop = $("console-scroll").scrollTop; requestConsoleBodies();
    } catch (error) { if (context === consoleContext()) $("console-range").textContent = error.message; }
    finally { if (context === consoleContext()) state.consoleBusy = false; }
  }
  function onConsoleScroll() {
    if (state.consoleAdjusting || !$("console-scroll").clientHeight) return;
    const viewport = $("console-scroll"), bottom = viewport.scrollHeight - viewport.clientHeight - viewport.scrollTop;
    state.consoleTop = viewport.scrollTop; state.consoleFollow = state.consoleOffset === 0 && bottom < 14;
    if (viewport.scrollTop < 40) void shiftConsole("older"); else if (bottom < 40) void shiftConsole("newer");
  }
  function setTab(tab) {
    if (state.activeTab === "ports" && $("port-scroll").clientWidth) state.batchTop = $("port-scroll").scrollTop;
    if (state.activeTab === "console" && $("console-scroll").clientHeight) state.consoleTop = $("console-scroll").scrollTop;
    state.activeTab = tab;
    ["ports", "console", "package"].forEach(name => { $("tab-" + name).setAttribute("aria-selected", String(name === tab)); $("panel-" + name).hidden = name !== tab; });
    frame(() => {
      if (tab === "ports") { $("port-scroll").scrollTop = state.batchReset ? 0 : state.batchTop; renderBatchWindow(); void refreshServiceOutput(); }
      if (tab === "console") { if (state.consoleFollow) consoleBottom(); else $("console-scroll").scrollTop = state.consoleTop; void refreshConsole(); }
    });
  }
  async function chooseTarget(id, reveal = false) {
    const found = state.targets.find(t => String(t.id) === String(id)) || (String(state.target?.id) === String(id) ? state.target : null);
    if (!found) return;
    if (String(state.selectedId) === String(id)) {
      if (reveal) revealTarget(id); renderTargetPicker(); return;
    }
    state.selectedId = found.id; state.target = found; state.targetGeneration++; state.batchPages.clear(); state.batchPending.clear(); state.batchTotal = 0; state.batchReset = true;
    resetConsole(true); resetServiceOutput(); if ($("batch-dialog").open) $("batch-dialog").close();
    renderTargetPicker(); renderTargetIdentity(); renderTargetRows(); renderBatchWindow(); renderConsole(false);
    if (reveal) revealTarget(id);
    await Promise.allSettled([refreshTarget(), loadBatchPage(0), state.activeTab === "console" ? refreshConsole(true) : refreshServiceOutput()]);
  }
  function revealTarget(id) {
    const index = state.filtered.findIndex(t => String(t.id) === String(id)); if (index < 0) return;
    const viewport = $("target-scroll"), top = index * ROW, height = viewport.clientHeight - HEADER;
    if (top < viewport.scrollTop || top + ROW > viewport.scrollTop + height) viewport.scrollTop = top; renderTargetRows();
  }
  async function chooseJob(id) {
    if (String(id) === String(state.jobId)) return;
    state.jobGeneration++; state.jobId = id; state.job = state.jobs.find(j => String(j.id) === String(id)) || null;
    const generation = state.jobGeneration; resetSavedDNS();
    resetSourceHistory(); renderSourceIP();
    state.targetGeneration++; state.targets = []; state.filtered = []; state.visible = []; state.selectedId = null; state.target = null; state.targetsBusy = false;
    state.pickerSignature = "reset"; state.lastTargetsAt = 0; state.targetsDirty = true; state.consoleBusy = false;
    $("status-filter").value = "all"; state.batchTotal = 0; state.batchPages.clear(); state.batchPending.clear(); resetConsole(true); resetServiceOutput(); if ($("batch-dialog").open) $("batch-dialog").close();
    renderJobs(); renderControls(); renderTargetIdentity(); renderTargetPicker(); renderTargetRows(); renderBatchWindow(); renderConsole(false);
    await Promise.all([refreshJob(), loadTargets()]);
    if (generation === state.jobGeneration) void loadSavedDNS();
  }
  function clearSelectedJob() {
    state.jobGeneration++; state.jobId = null; state.job = null; state.targetGeneration++;
    state.targets = []; state.filtered = []; state.visible = []; state.selectedId = null; state.target = null;
    state.batchPages.clear(); state.batchPending.clear(); state.batchTotal = 0; state.batchReset = true;
    state.targetsDirty = false; state.lastTargetsAt = 0; state.pickerSignature = "reset";
    resetSavedDNS(); resetSourceHistory(); resetConsole(true); resetServiceOutput();
    if ($("batch-dialog").open) $("batch-dialog").close();
    renderJobs(); renderControls(); renderTargetIdentity(); renderTargetPicker(); renderTargetRows(); renderBatchWindow();
  }
  async function rerunSavedJob(scope = "job") {
    if (!state.jobId || state.actionBusy) return;
    if (scope === "target" && state.selectedId == null) { showMessage("Select an IP first.",true); return; }
    state.actionBusy = true; renderControls();
    try {
      const originalId = String(state.jobId);
      const body = scope === "target" ? {scope:"target",target_id:Number(state.selectedId)} : {scope:"job"};
      const result = await api("/api/jobs/" + encodeURIComponent(originalId) + "/rerun", {method:"POST", body});
      $("rerun-job-dialog").close();
      await loadJobs(); await chooseJob(result.job.id);
      showMessage(`New ${scope === "target" ? "single-IP" : "whole-scan"} job created. Select Start job to run it. Existing results were not changed.`);
    } catch (error) {showMessage(error.message,true);}
    finally {state.actionBusy = false; renderControls();}
  }
  async function deleteSavedJob() {
    if (!state.jobId || state.actionBusy) return;
    const id = String($("delete-job-dialog").dataset.jobId || "");
    if (!id || id !== String(state.jobId)) {
      showMessage("The selected scan changed. Open Delete scan again to confirm which job to remove.", true);
      $("delete-job-dialog").close();
      return;
    }
    state.actionBusy = true; renderControls();
    try {
      await api("/api/jobs/" + encodeURIComponent(id), {method:"DELETE"});
      $("delete-job-dialog").close();
      if (String(state.jobId) === id) clearSelectedJob();
      await loadJobs();
      if (!state.jobId && state.jobs.length) await chooseJob(state.jobs[0].id);
      showMessage("Scan and its local files deleted. Previously downloaded ZIPs were not changed.");
    } catch (error) {showMessage(error.message,true);}
    finally {state.actionBusy = false; renderControls();}
  }
  async function retrySelectedBatch() {
    if (!state.selectedBatch || state.selectedId == null) return;
    const batch = state.selectedBatch;
    const replacing = batch.status === "complete";
    if (!confirm(replacing ? `Rerun batch ${batch.key} in this same job? Its current result stays active until the replacement succeeds. Earlier attempts remain in originals/.` : `Retry batch ${batch.key}? Completed findings stay intact. The job may need Resume queue afterward.`)) return;
    try {
      await api(targetPath() + "/batches/" + encodeURIComponent(batch.id) + (replacing ? "/rerun" : "/retry"), {method:"POST",body:{}});
      $("batch-dialog").close(); state.batchPages.clear(); state.batchReset = true;
      showMessage(replacing ? "Batch rerun queued. Resume the queue if paused. Old results remain active until success." : "Batch queued again. If the job is paused, select Resume queue.");
      state.targetsDirty = true;
      await Promise.all([refreshJob(),refreshTarget(),loadTargets()]);
    } catch (error) {showMessage(error.message,true);}
  }
  async function jobAction(action) {
    if (!state.jobId || state.actionBusy) return; state.actionBusy = true; renderControls();
    const generation = state.jobGeneration, id = String(state.jobId), path = jobPath();
    const current = () => generation === state.jobGeneration && id === String(state.jobId);
    try {
      const data = await api(path + "/" + action, { method: "POST", body: {} });
      if (!current()) return;
      state.job = data.job; state.targetsDirty = true; renderJob(); showMessage("");
      await refreshJob(); if (current()) await loadTargets();
    } catch (error) { if (current()) showMessage(error.message, true); }
    finally { state.actionBusy = false; renderControls(); }
  }
  function configuration() {
    return {
      command: $("command-input").value.trim(), targets_text: $("targets-input").value, exclusions_text: $("exclusions-input").value,
      port_mode: $("port-mode").value, port_value: Number($("port-value").value), batch_pattern: $("batch-pattern").value,
      concurrency: Number($("concurrency-input").value), timeout_seconds: Number($("timeout-input").value), max_retries: Number($("retries-input").value),
      min_batch_ports: Number($("min-batch-input").value), max_split_depth: Number($("max-depth-input").value), targets_file_name: state.fileName,
      pacing_enabled: $("pacing-enabled").checked,
      pause_enabled: $("pause-enabled").checked,
      allow_worker_assist: $("allow-worker-assist").checked,
      max_workers_per_ip: Number($("max-workers-per-ip").value),
      discovery_rate: Number($("discovery-rate").value) || 20,
      pause_min: $("pause-min").value === "" ? 2 : Number($("pause-min").value),
      pause_max: $("pause-max").value === "" ? 6 : Number($("pause-max").value),
      randomize_batches: $("randomize-batches").checked,
      smart_progression: $("smart-progression").checked,
      adaptive_throttling: $("pacing-enabled").checked && $("adaptive-throttling").checked,
      output_formats: ["console", "nmap", "gnmap", "xml", "csv", "xlsx", "html"].filter(format => $("output-" + format).checked)
    };
  }
  function updateScanControls() {
    const workers = Number($("concurrency-input").value);
    if ($("concurrency-input").value !== "" && Number.isInteger(workers) && workers >= 1 && workers <= 64) {
      const perIP = $("max-workers-per-ip");
      perIP.max = String(workers);
      perIP.min = workers < 2 ? "1" : "2";
      if (!Number.isInteger(Number(perIP.value)) || Number(perIP.value) > workers || Number(perIP.value) < Number(perIP.min)) {
        perIP.value = String(workers);
      }
      $("allow-worker-assist").disabled = workers < 2;
      if (workers < 2) $("allow-worker-assist").checked = false;
    }
    $("max-workers-per-ip").required = $("allow-worker-assist").checked;
    $("worker-assist-limit").hidden = !$("allow-worker-assist").checked;
    $("rate-fields").hidden = !$("pacing-enabled").checked;
    $("pause-fields").hidden = !$("pause-enabled").checked;
    $("adaptive-throttling").disabled = !$("pacing-enabled").checked;
    if (!$("pacing-enabled").checked) $("adaptive-throttling").checked = false;
  }
  function invalidatePreview() {
    state.previewGeneration++;
    // Ignore any outstanding response after the operator changes the inputs.
    state.previewBusy = false;
    state.preview = null; state.previewId = null; state.previewSignature = "";
    state.previewReviewed = false; state.reviewedSelectionKey = "";
    state.previewSelectionValid = true;
    state.dnsRecords = []; state.dnsTargetIPs.clear(); state.dnsSelections.clear();
    $("start-scan").disabled = true;
    $("plan-preview").hidden = true;
    $("plan-preview").className = "plan-preview";
    $("plan-preview").setAttribute("aria-label", "Scan plan");
    $("preview-plan").textContent = "Preview targets";
    $("preview-plan").disabled = state.actionBusy;
    $("plan-status").hidden = true;
    setupError("");
  }
  function resetScanForm() {
    $("scan-form").reset();
    $("randomize-batches").checked = false;
    $("targets-file").value = "";
    state.fileName = "";
    $("file-note").textContent = "";
    $("plan-status").hidden = true;
    $("dns-preview-scroll").style.height = "";
    updateScanControls();
    invalidatePreview();
  }
  function openSetup() {
    if (!$("scan-dialog").open) {
      resetScanForm();
      $("scan-dialog").showModal();
    }
  }
  function onScanSettingsChange(event) {
    if (event?.target?.closest?.("#plan-preview")) return;
    invalidatePreview();
  }
  function dnsRowHeight() {
    const warned = state.dnsRecords.some(record => (record.edge_warnings || []).length);
    return $("dns-preview-scroll").clientWidth < 640 ? (warned ? 520 : 370) : (warned ? 260 : 192);
  }
  function dnsSelectionKey() {
    return JSON.stringify([...state.dnsSelections].sort(([a], [b]) => a.localeCompare(b))
      .map(([hostname, values]) => [hostname, [...values].sort()]));
  }
  function selectedDNSAddresses() {
    return Object.fromEntries([...state.dnsSelections].map(([hostname, values]) => [hostname, [...values]]));
  }
  function renderGroupedCounts(plan = state.preview) {
    if (!plan || !state.dnsRecords.length) return;
    const groups = Array.isArray(plan.job_groups) ? plan.job_groups : [];
    const records = new Map(state.dnsRecords.map(record => [record.hostname, record]));
    const selectedFor = hostname => {
      const record = records.get(hostname), excluded = new Set(record?.excluded_addresses || []);
      return [...(state.dnsSelections.get(hostname) || [])].filter(ip => !excluded.has(ip));
    };
    let total = 0, skipped = 0, activeJobs = 0;
    if (groups.length) {
      const holder = $("plan-job-groups"); holder.replaceChildren();
      for (const group of groups) {
        const ips = new Set(group.direct_ips || []);
        for (const hostname of group.fqdn_names || []) for (const ip of selectedFor(hostname)) ips.add(ip);
        const count = ips.size;
        total += count;
        if (count) activeJobs++; else skipped++;
        holder.appendChild(el("div", null, count
          ? `${group.label} · ${fmt(count)} IP${count === 1 ? "" : "s"}`
          : `${group.label} · Skipped (no selected IPs)`));
      }
    } else {
      const ips = new Set((plan.targets || []).filter(target => target.direct_input).map(target => target.ip));
      for (const record of state.dnsRecords) {
        if (!(record.roles || []).includes("target")) continue;
        for (const ip of selectedFor(record.hostname)) ips.add(ip);
      }
      total = ips.size;
    }
    const stats = $("plan-summary").children, targetStat = stats[groups.length ? 1 : 0];
    if (groups.length && stats[0]?.children[0]) {
      stats[0].children[0].textContent = fmt(activeJobs);
      const family = plan.dns_resolution?.family === 6 ? 6 : 4;
      $("dns-preview-summary").textContent = `${fmt(activeJobs)} job${activeJobs === 1 ? "" : "s"} · ${fmt(state.dnsRecords.length)} names · IPv${family}`;
    }
    if (targetStat?.children[0]) targetStat.children[0].textContent = fmt(total);
    const batchStat = stats[groups.length ? 3 : 2];
    if (batchStat?.children[0] && plan.summary?.batches_per_target) {
      batchStat.children[0].textContent = fmt(total * number(plan.summary.batches_per_target));
    }
    const valid = total > 0;
    state.previewSelectionValid = valid;
    $("start-scan").disabled = !valid || !state.previewReviewed || !state.previewId || state.actionBusy || state.previewBusy;
    $("preview-plan").disabled = !valid || state.previewBusy || state.actionBusy;
    if (!valid) $("dns-selection-count").textContent = "Select at least one eligible IP to create a job.";
    else if (skipped) $("dns-selection-count").textContent = `${fmt(skipped)} job${skipped === 1 ? "" : "s"} without IPs will be skipped.`;
    return valid;
  }
  function setDNSSelection(record, values, focusSource = null) {
    const excluded = new Set(record.excluded_addresses || []);
    const allowed = new Set((record.addresses || []).filter(ip => !excluded.has(ip)));
    const selected = new Set([...values].filter(ip => allowed.has(ip)));
    state.dnsSelections.set(record.hostname, selected);
    state.previewReviewed = false; state.reviewedSelectionKey = "";
    $("plan-preview").className = "plan-preview selecting-dns";
    $("plan-preview").setAttribute("aria-label", "Select resolved IPs");
    $("start-scan").disabled = true;
    $("preview-plan").textContent = "Confirm IPs & review plan";
    const count = [...state.dnsSelections.values()].reduce((total, ips) => total + ips.size, 0);
    $("dns-selection-count").textContent = `${fmt(count)} FQDN IP${count === 1 ? "" : "s"} selected · Confirm to review plan.`;
    renderGroupedCounts();
    const restoreFocus = focusSource && document.activeElement === focusSource;
    renderDNSWindow();
    if (restoreFocus && typeof $("dns-preview-rows").querySelectorAll === "function") {
      const replacement = [...$("dns-preview-rows").querySelectorAll("input[type=checkbox]")].find(input =>
        input.dataset.dnsHost === focusSource.dataset.dnsHost &&
        input.dataset.dnsIp === focusSource.dataset.dnsIp &&
        input.dataset.dnsMaster === focusSource.dataset.dnsMaster);
      replacement?.focus({preventScroll: true});
    }
  }
  function renderDNSWindow() {
    if ($("dns-preview").hidden) return;
    const viewport = $("dns-preview-scroll"), rows = $("dns-preview-rows"), total = state.dnsRecords.length, height = dnsRowHeight();
    if (state.dnsRow && state.dnsRow !== height) viewport.scrollTop = viewport.scrollTop / state.dnsRow * height;
    state.dnsRow = height;
    viewport.scrollTop = Math.min(viewport.scrollTop, Math.max(0, total * height - viewport.clientHeight));
    const start = Math.max(0, Math.floor(viewport.scrollTop / height) - 2), end = Math.min(total, start + Math.min(32, Math.ceil((viewport.clientHeight || 330) / height) + 5));
    rows.replaceChildren(); $("dns-preview-top").style.height = start * height + "px"; $("dns-preview-bottom").style.height = (total - end) * height + "px";
    for (let index = start; index < end; index++) {
      const record = state.dnsRecords[index], selected = [...(state.dnsSelections.get(record.hostname) || new Set())];
      const excluded = record.excluded_addresses || [];
      const row = el("article", "dns-record"); row.style.height = height + "px"; row.dataset.index = String(index); row.setAttribute("aria-label", record.hostname);
      const content = el("div", "dns-record-content"), identity = el("div", "dns-record-name"), answers = el("div", "dns-record-answers");
      content.style.height = (height - 18) + "px";
      const role = (record.roles || []).includes("exclusion") ? (record.roles || []).includes("target") ? "Target and exclusion" : "Exclusion" : "Target";
      identity.append(el("strong", "mono", record.hostname), el("span", "small muted", role + (record.resolved_at ? " · Resolved " + timestamp(record.resolved_at) : "")));
      if (record.job_labels?.length) {
        const owners = record.job_labels;
        const displayed = owners.slice(0, 3).join(", ") + (owners.length > 3 ? ` (+${owners.length - 3} more)` : "");
        const ownerLabel = el("span", "dns-record-job", "Jobs: " + displayed);
        ownerLabel.title = owners.join(", "); identity.appendChild(ownerLabel);
      }
      const field = (label, ips) => { const line = el("p"); line.append(el("span", "small muted", label + ": "), el("span", "mono", ips.length ? ips.join(", ") : "None")); answers.appendChild(line); };
      if ((record.roles || []).includes("target")) {
        const toolbar = el("div", "dns-choice-toolbar");
        const eligible = [...new Set(record.addresses || [])].filter(ip => !excluded.includes(ip));
        const selectedCount = eligible.filter(ip => selected.includes(ip)).length;
        if (eligible.length > 1) {
          const label = el("label", "dns-master-choice"), master = el("input");
          master.type = "checkbox";
          master.dataset.dnsHost = record.hostname;
          master.dataset.dnsMaster = "true";
          master.checked = selectedCount === eligible.length;
          master.indeterminate = selectedCount > 0 && selectedCount < eligible.length;
          master.setAttribute("aria-label", `Select all IPs for ${record.hostname}`);
          master.addEventListener("input", event => event.stopPropagation());
          master.addEventListener("change", event => {
            event?.stopPropagation?.();
            setDNSSelection(record, master.checked ? eligible : [], master);
          });
          label.append(master, el("span", null, "Select all IPs"));
          toolbar.appendChild(label);
        } else {
          toolbar.appendChild(el("span", "small muted", "IPs to scan"));
        }
        toolbar.appendChild(el("span", "dns-choice-count", `${selectedCount} of ${eligible.length} selected`));
        answers.appendChild(toolbar);
        const selector = el("div", "dns-address-select");
        for (const ip of record.addresses || []) {
          const label = el("label"), checkbox = el("input"); checkbox.type = "checkbox"; checkbox.checked = selected.includes(ip);
          checkbox.dataset.dnsHost = record.hostname;
          checkbox.dataset.dnsIp = ip;
          checkbox.disabled = excluded.includes(ip); checkbox.setAttribute("aria-label", `Scan ${record.hostname} at ${ip}`);
          checkbox.addEventListener("input", event => event.stopPropagation());
          checkbox.addEventListener("change", event => {
            event?.stopPropagation?.();
            const choices = new Set(state.dnsSelections.get(record.hostname) || []);
            if (checkbox.checked) choices.add(ip); else choices.delete(ip);
            setDNSSelection(record, choices, checkbox);
          });
          label.append(checkbox, el("span", "mono", ip)); selector.appendChild(label);
        }
        answers.appendChild(selector);
      }
      if (excluded.length) field("Excluded", excluded);
      const hints = record.edge_warnings || [];
      for (const hint of hints.slice(0, 3)) {
        const caution = el("div", "dns-edge-warning");
        const selection = selected.includes(hint.ip) ? "selected" : "not selected";
        caution.append(el("strong", null, `Possible CDN / WAF edge: ${hint.provider} (${hint.ip}, ${selection})`),
          el("span", null, `${hint.evidence}. ${hint.warning}`));
        answers.appendChild(caution);
      }
      if (hints.length > 3) answers.appendChild(el("p", "small muted", `${hints.length - 3} additional addresses have edge-provider hints; see saved DNS metadata for the full list.`));
      content.append(identity, answers); row.appendChild(content); rows.appendChild(row);
    }
    $("dns-preview-range").textContent = total ? `${fmt(start + 1)}–${fmt(end)} of ${fmt(total)} names · scroll to inspect every mapping` : "No DNS records";
  }
  function renderPlan(plan, retainSelections = false) {
    const s = plan.summary || {}, summary = $("plan-summary"); summary.replaceChildren();
    const groups = Array.isArray(plan.job_groups) ? plan.job_groups : [];
    const groupedIPs = groups.reduce((total, group) => total + Number(group.targets || 0), 0);
    const protocols = Array.isArray(plan.protocols) ? plan.protocols : ["tcp"];
    [[groups.length ? groups.filter(group => group.targets > 0).length : null, "jobs"], [groups.length ? groupedIPs : s.targets, groups.length ? "IP assignments across jobs" : "targets"], [s.ports, protocols.length > 1 ? "TCP/UDP pairs per IP" : protocols[0].toUpperCase() + " ports per IP"], [groups.length ? groupedIPs * Number(s.batches_per_target || 0) : s.batches, "initial discovery batches"]].forEach(([n, label]) => {
      if (n == null) return;
      const stat = el("div", "plan-stat"); stat.append(el("strong", null, fmt(n)), el("span", null, label)); summary.appendChild(stat);
    });
    const report = plan.import_report || {}, notes = [];
    [[report.duplicates_removed, "duplicate target occurrences removed"], [report.excluded_targets, "targets excluded"]].forEach(([n, label]) => { if (n) notes.push(fmt(n) + " " + label); });
    if (notes.length) summary.appendChild(el("p", "plan-note", notes.join(" · ")));
    const selection = plan.port_selection, selectionNode = $("plan-port-selection");
    selectionNode.hidden = !selection;
    if (selection) {
      const mode = { explicit: "Explicit port selection", default: "Nmap default ports", top: "Nmap top ports", fast: "Nmap fast scan" }[selection.mode] || "Selected ports";
      selectionNode.textContent = mode + (selection.source === "installed_nmap" ? " · resolved by installed Nmap" : "") + (plan.settings?.concurrency ? " · " + fmt(plan.settings.concurrency) + " concurrent runs" : "");
    }
    const profileNode = $("plan-profile-note"), options = plan.settings || {};
    const behaviorNotes = [options.batch_pattern === "mixed" ? "Randomized port groups per IP" : "Sequential port groups",
      options.allow_worker_assist ? `Up to ${options.max_workers_per_ip} workers per IP` : "One worker per IP",
      options.randomize_batches ? "Batch order shuffled" : "Batch order unchanged"];
    if (options.smart_progression) behaviorNotes.push("Common ports first");
    if (options.pacing_enabled) {
      behaviorNotes.push(`Maximum ${options.discovery_rate} discovery probes/s per process`);
      if (options.adaptive_throttling) behaviorNotes.push("Adaptive rate on");
      behaviorNotes.push(`Approximate first pass ${fmt(plan.estimated_first_pass_seconds || 0)}s/IP`);
      behaviorNotes.push(`Suggested attempt deadline ${fmt(plan.suggested_attempt_deadline || 0)}s`);
    }
    if (options.pause_enabled) behaviorNotes.push(`${options.pause_min}–${options.pause_max}s batch pauses`);
    profileNode.hidden = false;
    profileNode.textContent = behaviorNotes.join(" · ");
    $("dns-selection-count").textContent = "Choose IPs to include. Excluded addresses are unavailable.";
    const warnings = $("plan-warnings"); warnings.replaceChildren();
    (plan.warnings || []).forEach(w => warnings.appendChild(el("li", null, typeof w === "string" ? w : w.message || JSON.stringify(w)))); warnings.hidden = !(plan.warnings || []).length;
    const discovery = (plan.examples || []).slice(0, 3), examples = [...discovery, ...(plan.enrichment_example ? [plan.enrichment_example] : [])], list = $("plan-examples"); list.replaceChildren();
    examples.forEach((item, index) => {
      const li = el("li"), content = el("div"), text = typeof item === "string" ? item : Array.isArray(item) ? item.join(" ") : item.command || JSON.stringify(item);
      content.appendChild(el("span", "plan-command-label", index < discovery.length ? "Discovery · batch " + (index + 1) : "Service / NSE · after discovery"));
      if (text.length > 240) {
        // Sparse mixed-port selections may contain hundreds of numbers. Keep
        // the preview readable but always allow inspection of the exact argv.
        content.appendChild(el("code", "plan-command-short", text.slice(0, 220) + "…"));
        const details = el("details", "plan-command-detail");
        details.append(el("summary", null, "Show complete command"), el("code", null, text));
        content.appendChild(details);
      } else content.appendChild(el("code", null, text));
      li.appendChild(content); list.appendChild(li);
    });
    $("plan-examples-label").textContent = examples.length ? "Generated commands · sample" : "Each process receives one target and its own output path.";
    const groupList = $("plan-job-groups"); groupList.replaceChildren(); groupList.hidden = !groups.length;
    groups.forEach(group => groupList.appendChild(el("div", null, group.targets
      ? `${group.label} · ${fmt(group.targets)} IP${group.targets === 1 ? "" : "s"}`
      : `${group.label} · Skipped (no selected IPs)`)));

    const dns = plan.dns_resolution;
    state.dnsRecords = Array.isArray(dns?.records) ? dns.records : [];
    state.dnsTargetIPs = new Set((plan.targets || []).map(target => target.ip));
    if (!retainSelections) {
      state.dnsRow = 0;
      state.dnsSelections = new Map(state.dnsRecords.filter(record => (record.roles || []).includes("target"))
        .map(record => [record.hostname, new Set(record.selected_addresses || [])]));
      $("dns-preview-scroll").scrollTop = 0;
    }
    $("dns-preview").hidden = !state.dnsRecords.length;
    $("dns-preview-summary").textContent = `${groups.length ? fmt(groups.filter(group => group.targets > 0).length) + " jobs · " : "New scan · "}${fmt(state.dnsRecords.length)} names · IPv${dns?.family === 6 ? 6 : 4}`;
    $("dns-preview-policy").textContent = dns?.mode === "all" ? "All returned addresses considered. Exclusions applied." : "The first returned address is selected by default. Exclusions applied.";
    $("plan-preview").hidden = false;
    $("plan-preview").className = "plan-preview" + (state.dnsRecords.length && !state.previewReviewed ? " selecting-dns" : "");
    $("plan-preview").setAttribute("aria-label", state.dnsRecords.length && !state.previewReviewed ? "Select resolved IPs" : "Scan plan");
    renderGroupedCounts(plan);
    renderDNSWindow();
  }
  async function previewPlan() {
    if (state.previewBusy || state.actionBusy || !$("scan-form").reportValidity()) return;
    const config = configuration();
    if (!config.output_formats.length) { invalidatePreview(); setupError("Choose at least one output format."); return; }
    const signature = JSON.stringify(config);
    const reviewingDNS = !!(state.previewId && state.dnsRecords.length && state.previewSignature === signature);
    if (!reviewingDNS) invalidatePreview();
    const generation = state.previewGeneration;
    const selectionKey = reviewingDNS ? dnsSelectionKey() : "";
    state.previewBusy = true;
    $("preview-plan").disabled = true;
    $("preview-plan").textContent = reviewingDNS ? "Reviewing…" : "Resolving…";
    $("start-scan").disabled = true;
    $("plan-status").textContent = reviewingDNS ? "Checking selected addresses and scan plan…" : "Resolving targets and selecting ports…";
    $("plan-status").hidden = false;
    setupError("");
    try {
      const data = reviewingDNS
        ? await api("/api/plan/review", {method: "POST", body: {
            configuration: config, preview_id: state.previewId, dns_selection: selectedDNSAddresses()
          }})
        : await api("/api/plan", {method: "POST", body: config});
      if (generation !== state.previewGeneration) return;
      if (signature !== JSON.stringify(configuration()) ||
          reviewingDNS && selectionKey !== dnsSelectionKey()) {
        setupError("The settings or IP selections changed. Review the plan again."); return;
      }
      if (!data.plan || (!reviewingDNS && (typeof data.preview_id !== "string" || !data.preview_id.trim()))) {
        throw new Error("The server did not return a valid plan. Reload Nnapper and try again.");
      }
      if (!reviewingDNS) {
        state.previewId = data.preview_id;
        state.previewSignature = signature;
      }
      state.preview = data.plan;
      state.previewReviewed = reviewingDNS || !(data.plan.dns_resolution?.records || []).some(record =>
        (record.roles || []).includes("target"));
      state.reviewedSelectionKey = state.previewReviewed && reviewingDNS ? selectionKey : "";
      renderPlan(data.plan, reviewingDNS);
      if (state.previewReviewed) {
        $("preview-plan").textContent = "Update plan";
        $("plan-preview").className = "plan-preview";
        $("plan-preview").setAttribute("aria-label", "Scan plan");
        if (reviewingDNS) $("plan-preview").scrollIntoView?.({block: "start", behavior: "smooth"});
        const count = [...state.dnsSelections.values()].reduce((total, values) => total + values.size, 0);
        if (state.dnsSelections.size) $("dns-selection-count").textContent =
          `${fmt(count)} selected FQDN IP${count === 1 ? "" : "s"} · Plan reviewed.`;
      } else {
        $("preview-plan").textContent = "Confirm IPs & review plan";
        $("dns-selection-count").textContent = "Select IPs, then confirm to review the plan.";
        renderGroupedCounts();
      }
    } catch (error) {
      if (generation !== state.previewGeneration) return;
      if (reviewingDNS && ![409, 410].includes(error.status)) {
        state.previewReviewed = false;
        $("plan-preview").className = "plan-preview selecting-dns";
        $("plan-preview").setAttribute("aria-label", "Select resolved IPs");
        setupError(error.message);
      } else {
        invalidatePreview();
        setupError(error.message);
      }
    } finally {
      if (generation !== state.previewGeneration) return;
      state.previewBusy = false;
      $("plan-status").hidden = true;
      if (state.preview && state.previewId && state.dnsRecords.length) {
        renderGroupedCounts();
      } else if (state.preview && state.previewId) {
        $("start-scan").disabled = !state.previewReviewed || state.actionBusy;
        $("preview-plan").disabled = state.actionBusy;
      } else {
        $("preview-plan").disabled = state.actionBusy;
      }
      if (!state.previewId) $("preview-plan").textContent = "Preview targets";
      else if (!state.previewReviewed) $("preview-plan").textContent = "Confirm IPs & review plan";
      else $("preview-plan").textContent = "Update plan";
    }
  }
  async function createJob(config) {
    if (!state.preview || !state.previewId || !state.previewReviewed || JSON.stringify(config) !== state.previewSignature ||
        state.dnsRecords.length && dnsSelectionKey() !== state.reviewedSelectionKey) {
      throw new Error("Review the selected IPs and plan before starting a scan.");
    }
    const body = { configuration: config, preview_id: state.previewId };
    if (state.dnsSelections.size) body.dns_selection = Object.fromEntries([...state.dnsSelections].map(([name, values]) => [name, [...values]]));
    let created;
    try { created = await api("/api/jobs", { method: "POST", body }); }
    catch (error) {
      if (body.preview_id && [409, 410, 422].includes(error.status)) { invalidatePreview(); error.message += " Preview the plan again before starting."; }
      throw error;
    }
    const jobs = Array.isArray(created.jobs) ? created.jobs : [created.job];
    if (!jobs.length || jobs.some(job => !job?.id)) throw new Error("The server did not return all job IDs.");
    await loadJobs(); await chooseJob(jobs[0].id);
    const errors = [];
    for (const job of jobs) {
      try {
        const started = await api("/api/jobs/" + encodeURIComponent(job.id) + "/start", { method: "POST", body: {} });
        if (String(state.jobId) === String(job.id)) { state.job = started.job; renderJob(); }
      } catch (error) { errors.push(`${jobDisplayName(job)}: ${error.message}`); }
    }
    await refreshJob();
    return {job: jobs[0], startErrors: errors, count: jobs.length};
  }
  async function startConfigured(event) {
    event.preventDefault(); if (state.actionBusy || state.previewBusy) return;
    const config = configuration();
    if (!state.preview || !state.previewReviewed || JSON.stringify(config) !== state.previewSignature ||
        state.dnsRecords.length && dnsSelectionKey() !== state.reviewedSelectionKey) {
      setupError("Review the selected IPs and scan plan before starting."); return;
    }
    state.actionBusy = true; $("start-scan").disabled = true; renderControls();
    try {
      const outcome = await createJob(config);
      $("scan-dialog").close(); invalidatePreview();
      showMessage(outcome.startErrors.length
        ? `${outcome.count} jobs created; some are Ready but could not start: ${outcome.startErrors.join("; ")}. Start them from the job list.`
        : "", outcome.startErrors.length > 0);
    }
    catch (error) { setupError(error.message); showMessage(error.message, true); }
    finally {
      state.actionBusy = false;
      $("start-scan").disabled = !state.preview || !state.previewReviewed ||
        !!(state.dnsRecords.length && dnsSelectionKey() !== state.reviewedSelectionKey);
      renderControls();
    }
  }
  function readTargetFile(event) {
    const file = event.target.files?.[0]; if (!file) return;
    if (file.size > 8 * 1024 * 1024) { setupError("This file is larger than the 8 MiB input limit. Split the target list into smaller files."); event.target.value = ""; return; }
    const reader = new FileReader(); reader.onload = () => { const existing = $("targets-input").value.trim(); $("targets-input").value = (existing ? existing + "\n" : "") + String(reader.result || ""); state.fileName = file.name; $("file-note").textContent = `${file.name} added to the target field (${fmt(file.size)} bytes).`; invalidatePreview(); };
    reader.onerror = () => setupError("The selected file could not be read."); reader.readAsText(file); event.target.value = "";
  }
  async function poll() {
    if (state.pollBusy || !state.token) return; state.pollBusy = true;
    try {
      if (Date.now() - state.lastRunnerAt > 8000) await loadRunnerSettings();
      if (Date.now() - state.lastJobsAt > 10000) await loadJobs();
      if (state.jobId) {
        await refreshJob();
        const finished = ["complete", "complete_with_errors", "failed", "cancelled"].includes(state.job?.status) && !number(state.job?.summary?.active_processes);
        if (!state.targetsBusy && (finished && state.targetsDirty || !finished && Date.now() - state.lastTargetsAt > 8000)) await loadTargets();
        if (state.selectedId != null) {
          await Promise.allSettled([refreshTarget(), refreshVisibleBatches(), state.activeTab === "console" ? refreshConsole() : state.activeTab === "ports" ? refreshServiceOutput() : Promise.resolve()]);
        }
      }
      connected(true);
    } catch (error) {
      connected(false, error.message);
      if (error.status === 401 || error.status === 403) { try { await session(); } catch (_) {} }
    } finally { state.pollBusy = false; }
  }
  async function hostAction(action, discard = false) {
    if (!state.jobId || state.selectedId == null) return;
    try {
      await api(targetPath() + "/control", {method:"POST",body:{action,discard}});
      showMessage(action === "resume_aborted" ? "Aborted IP restored with retained results. If the job is paused, press Resume queue to continue scanning." : `Target ${action.replaceAll("_", " ")} requested; other hosts continue.`);
      state.targetsDirty = true; await Promise.all([refreshJob(), refreshTarget(), loadTargets()]);
    } catch (error) {showMessage(error.message,true);}
  }
  async function protocolAction(scope) {
    if (!state.jobId || !confirm(`Stop all queued and active UDP discovery batches ${scope === "target" ? "for this IP" : "for this job"}? TCP work will continue. UDP coverage will remain incomplete.`)) return;
    try {
      await api(scope === "target" ? targetPath()+"/stop-protocol" : jobPath()+"/stop-protocol",{method:"POST",body:{protocol:"udp"}});
      showMessage("UDP batches stopped. Completed TCP and UDP results are retained.");
      state.targetsDirty = true; await Promise.all([refreshJob(),refreshTarget(),loadTargets()]);
    } catch (error) {showMessage(error.message,true);}
  }
  async function terminateSelectedBatch() {
    if (!state.selectedBatch || state.selectedId == null || !confirm(`Terminate batch ${state.selectedBatch.key}? Its remaining ports will be unresolved, and other batches will continue.`)) return;
    try {
      await api(targetPath()+"/batches/"+encodeURIComponent(state.selectedBatch.id)+"/terminate", {method:"POST",body:{}});
      $("batch-dialog").close(); showMessage("Batch terminated; completed findings remain.");
      state.batchPages.clear(); state.batchReset = true; await Promise.all([refreshJob(),refreshTarget(),refreshVisibleBatches()]);
    } catch (error) {showMessage(error.message,true);}
  }
  function bind() {
    $("save-global-workers").addEventListener("click", () => void saveRunnerSettings());
    $("new-scan-button").addEventListener("click", openSetup); $("empty-new").addEventListener("click", openSetup);
    $("close-dialog").addEventListener("click", () => $("scan-dialog").close());
    for (const id of ["allow-worker-assist", "pacing-enabled", "pause-enabled"]) {
      $(id).addEventListener("change", updateScanControls);
    }
    $("concurrency-input").addEventListener("input", updateScanControls);
    $("max-workers-per-ip").addEventListener("input", () => {
      const perIP = $("max-workers-per-ip");
      if (perIP.value !== "" && Number(perIP.value) > Number(perIP.max)) perIP.value = perIP.max;
    });
    updateScanControls();
    $("scan-form").addEventListener("input", onScanSettingsChange); $("scan-form").addEventListener("change", onScanSettingsChange);
    $("targets-file").addEventListener("change", readTargetFile); $("preview-plan").addEventListener("click", previewPlan); $("scan-form").addEventListener("submit", startConfigured);
    $("job-select").addEventListener("change", event => { if (event.target.value) { closeJobNameEditor(); void chooseJob(event.target.value).catch(error => showMessage(error.message, true)); } });
    $("job-heading").addEventListener("click", openJobNameEditor);
    $("job-heading").addEventListener("keydown", event => {
      if (event.key === "Enter" || event.key === " ") { event.preventDefault(); openJobNameEditor(); }
    });
    $("job-name-editor").addEventListener("keydown", event => {
      if (event.key === "Escape") { event.preventDefault(); closeJobNameEditor(); }
      else if (event.key === "Enter") { event.preventDefault(); void commitJobName(); }
    });
    $("job-name-editor").addEventListener("blur", () => void commitJobName());
    $("status-filter").addEventListener("change", () => applyFilters());
    $("target-select").addEventListener("change", event => { if (event.target.value !== "") void chooseTarget(event.target.value, true); });
    $("target-scroll").addEventListener("scroll", renderTargetRows, { passive: true }); $("port-scroll").addEventListener("scroll", renderBatchWindow, { passive: true }); $("console-scroll").addEventListener("scroll", onConsoleScroll, { passive: true });
    $("source-history-details").addEventListener("toggle", toggleSourceHistory); $("source-history-scroll").addEventListener("scroll", renderSourceHistory, { passive: true });
    $("copy-open-tcp").addEventListener("click", () => void copyOpenPorts("tcp"));
    $("copy-open-udp").addEventListener("click", () => void copyOpenPorts("udp"));
    $("close-batch-dialog").addEventListener("click", () => $("batch-dialog").close());
    $("copy-batch-ports").addEventListener("click", () => void copyBatchPorts());
    $("terminate-batch").addEventListener("click", () => void terminateSelectedBatch());
    $("retry-batch").addEventListener("click", () => void retrySelectedBatch());
    $("pause-target").addEventListener("click", () => void hostAction("pause"));
    $("resume-target").addEventListener("click", () => void hostAction("resume"));
    $("resume-aborted-target").addEventListener("click", () => { if (confirm("Resume this aborted IP using its retained results? Unfinished batches will be queued; if the job is finished, resume the queue separately.")) void hostAction("resume_aborted"); });
    $("skip-target-nse").addEventListener("click", () => {if(confirm("Stop remaining discovery on this IP and start Service/NSE on ports found so far? The final coverage will be marked incomplete.")) void hostAction("skip_to_service");});
    $("abort-target").addEventListener("click", () => {$("abort-target-name").textContent = state.target?.display_name + " · " + state.target?.ip; $("abort-dialog").showModal();});
    $("abort-keep").addEventListener("click", () => {$("abort-dialog").close(); void hostAction("abort",false);});
    $("abort-discard").addEventListener("click", () => {$("abort-dialog").close(); void hostAction("abort",true);});
    $("abort-close").addEventListener("click", () => $("abort-dialog").close());
    $("stop-udp-job").addEventListener("click", () => void protocolAction("job"));
    $("stop-target-udp").addEventListener("click", () => void protocolAction("target"));
    $("dns-preview-scroll").addEventListener("scroll", renderDNSWindow, { passive: true });
    ["ports", "console", "package"].forEach(tab => $("tab-" + tab).addEventListener("click", () => setTab(tab)));
    $("console-latest").addEventListener("click", () => void refreshConsole(true));
    $("console-phase").addEventListener("change", event => setConsolePhase(event.target.value));
    $("view-service-output").addEventListener("click", viewServiceOutput);
    $("rerun-job").addEventListener("click", () => {
      $("rerun-selected-ip").disabled = state.selectedId == null;
      $("rerun-ip-label").textContent = state.target ? `Selected IP: ${state.target.display_name} (${state.target.ip})` : "Choose a target to enable single-IP rerun.";
      $("rerun-job-dialog").showModal();
    });
    $("rerun-job-close").addEventListener("click", () => $("rerun-job-dialog").close());
    $("rerun-selected-ip").addEventListener("click", () => void rerunSavedJob("target"));
    $("rerun-entire-job").addEventListener("click", () => void rerunSavedJob("job"));
    $("delete-job").addEventListener("click", () => {
      if (!state.jobId) return;
      $("delete-job-dialog").dataset.jobId = String(state.jobId);
      $("delete-job-details").textContent = `Job ${String(state.jobId).slice(0,12)} · ${statusText(state.job?.status)} · ${fmt(state.job?.summary?.targets_total || 0)} targets`;
      $("delete-job-dialog").showModal();
    });
    $("delete-job-close").addEventListener("click", () => $("delete-job-dialog").close());
    $("delete-job-confirm").addEventListener("click", () => void deleteSavedJob());
    $("pause-job").addEventListener("click", () => void jobAction("pause")); $("resume-job").addEventListener("click", () => void jobAction(state.job?.status === "ready" ? "start" : "resume")); $("cancel-job").addEventListener("click", () => void jobAction("cancel"));
    $("download-target").addEventListener("click", () => { if (state.target) void download(targetPath() + "/export", targetDownloadName(state.target), $("download-target")); });
    $("download-job").addEventListener("click", () => { if (state.jobId) void download(jobPath() + "/export", null, $("download-job")); });
    const reflow = () => { renderTargetRows(); if (state.activeTab === "ports") renderBatchWindow(); renderSourceHistory(); renderDNSWindow(); };
    if (window.ResizeObserver) { const observer = new ResizeObserver(reflow); observer.observe($("target-scroll")); observer.observe($("port-scroll")); observer.observe($("source-history-scroll")); observer.observe($("dns-preview-scroll")); } else window.addEventListener("resize", reflow);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) void poll(); });
  }
  async function start() {
    bind();
    clearOldUiSelections();
    resetScanForm();
    try {
      await session(); await loadRunnerSettings(); await loadJobs();
      const job = state.jobs[0];
      if (job) await chooseJob(job.id); else renderJobs();
    } catch (error) { connected(false); showMessage(error.message, true); $("empty-job").hidden = false; }
    setInterval(() => { if (!document.hidden) void poll(); }, 2000);
  }
  void start();
})();
