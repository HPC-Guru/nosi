/* AEGIS dashboard controller — vanilla JS, no external dependencies (offline-safe). */
(() => {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const SEV = ["critical", "high", "medium", "low", "info"];
  const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const CAT = {
    model_weights: "Model weights", ghost_copy: "Ghost copies", masquerade: "Disguised model files",
    partial_download: "Partial downloads", ai_cache: "AI caches & data stores", vector_store: "Vector stores",
    agent_config: "Agent & assistant configs", credential: "API credentials", persistence: "Auto-start entries",
    process: "Running AI processes", network: "AI network listeners", metadata: "AI metadata",
  };
  const ACTION_LABEL = { quarantine: "Quarantine", disable: "Disable in place", kill: "Stop process", delete: "Delete permanently", ignore: "Mark as allowed" };
  const ACTION_DONE = { quarantine: "Quarantined", disable: "Disabled", kill: "Stopped", delete: "Deleted", ignore: "Marked as allowed" };

  const state = {
    view: "overview", findings: [], summary: null, caps: {}, progress: {},
    selected: new Set(), sort: { key: "severity", dir: -1 }, sevFilter: new Set(), token: "", tokenDeclined: false,
  };

  // ------------------------------------------------------------ utilities
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const bytes = (n) => {
    if (!n) return "0 B";
    const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return `${n < 10 && i ? n.toFixed(1) : Math.round(n)} ${u[i]}`;
  };
  const when = (ts) => ts ? new Date(ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "—";
  const ago = (ts) => {
    const s = Date.now() / 1000 - ts;
    if (s < 60) return "just now"; if (s < 3600) return `${Math.floor(s / 60)} min ago`;
    if (s < 86400) return `${Math.floor(s / 3600)} h ago`; return when(ts);
  };
  const sevVar = (s) => `--c: var(--sev-${s})`;
  const cap = (s) => s[0].toUpperCase() + s.slice(1);
  // Actions the API can actually perform on a finding (a listener with no PID cannot be stopped).
  const actionsFor = (f) => [...(f.actions || []), ...(f.kind === "file" || f.kind === "dir" || f.kind === "persistence" ? ["delete"] : [])]
    .filter((a) => a !== "kill" || f.pid);
  try { state.token = sessionStorage.getItem("aegis-token") || ""; } catch (_) {}

  async function api(path, opts = {}) {
    const headers = { "Content-Type": "application/json" };
    const sent = state.token;
    if (sent) headers["X-AEGIS-Token"] = sent;
    const r = await fetch(path, { ...opts, headers: { ...headers, ...(opts.headers || {}) } });
    // A parallel request already obtained a new token while this one was in flight: retry with it.
    if (r.status === 401 && state.token && state.token !== sent) return api(path, opts);
    if (r.status === 401 && !state.tokenDeclined) {
      const t = prompt(state.token ? "That access token was not accepted. Enter the AEGIS_TOKEN for this instance:" : "This AEGIS instance requires an access token (AEGIS_TOKEN):");
      if (t) { state.token = t.trim(); try { sessionStorage.setItem("aegis-token", state.token); } catch (_) {} return api(path, opts); }
      state.tokenDeclined = true;   // don't re-prompt on every poll; reload the page to try again
    }
    if (opts.raw) {
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || `Request failed (${r.status})`);
      return r;
    }
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(typeof data.detail === "string" ? data.detail : `Request failed (${r.status})`);
    return data;
  }

  // Downloads go through fetch so the access token header is sent with them.
  async function download(url) {
    try {
      const r = await api(url, { raw: true });
      const name = (/filename=([^;]+)/.exec(r.headers.get("Content-Disposition") || "") || [])[1] || "aegis-export.txt";
      const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(await r.blob()), download: name });
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    } catch (e) { toast(e.message, true); }
  }

  let toastTimer;
  function toast(msg, err = false) {
    const t = $("#toast");
    t.textContent = msg; t.className = "toast show" + (err ? " err" : "");
    clearTimeout(toastTimer); toastTimer = setTimeout(() => (t.className = "toast"), err ? 6500 : 3500);
  }

  function confirmDialog({ title, body, typed = false, ok = "Confirm" }) {
    const d = $("#confirm");
    $("#c-title").textContent = title; $("#c-body").textContent = body;
    $("#c-type-wrap").hidden = !typed; $("#c-type").value = ""; $("#c-ok").textContent = ok;
    $("#c-ok").disabled = typed;
    $("#c-type").oninput = () => ($("#c-ok").disabled = $("#c-type").value !== "DELETE");
    d.showModal();
    if (typed) $("#c-type").focus();
    return new Promise((res) => d.addEventListener("close", () => res(d.returnValue === "ok"), { once: true }));
  }

  // ------------------------------------------------------------ routing
  const TITLES = { overview: "Overview", findings: "Findings", vault: "Quarantine vault", network: "Network block", audit: "Audit log" };
  const EYEBROWS = { overview: "Posture", findings: "Inventory", vault: "Containment", network: "Egress control", audit: "Accountability" };
  const failed = (e) => toast(e.message, true);
  function route() {
    const v = (location.hash || "#overview").slice(1).split("?")[0];
    state.view = TITLES[v] ? v : "overview";
    closeDrawer(false);
    $$(".view").forEach((el) => (el.hidden = el.id !== `view-${state.view}`));
    $$("nav a").forEach((a) => a.classList.toggle("on", a.dataset.view === state.view));
    $$("nav a").forEach((a) => a.dataset.view === state.view ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
    $("#view-title").textContent = TITLES[state.view];
    $("#view-eyebrow").textContent = EYEBROWS[state.view];
    if (state.view === "vault") loadVault().catch(failed);
    if (state.view === "network") loadBlocklist().catch(failed);
    if (state.view === "audit") loadAudit().catch(failed);
    if (state.view === "findings") renderFindings();
  }
  window.addEventListener("hashchange", route);

  // ------------------------------------------------------------ status / scan
  let pollTimer;
  async function poll() {
    clearTimeout(pollTimer);
    try {
      const s = await api("/api/status");
      const was = state.progress.phase;
      state.progress = s.progress; state.caps = s.capabilities;
      renderCaps(); renderProgress();
      const running = !!PHASE[s.progress.phase];
      if (running || (was && was !== s.progress.phase)) await loadData();
      if (was && was !== s.progress.phase && s.progress.phase.startsWith("error")) toast(`Scan failed: ${s.progress.phase.slice(7)}`, true);
      pollTimer = setTimeout(poll, running ? 900 : 6000);
    } catch (e) {
      $("#scan-line").textContent = `Cannot reach the AEGIS service: ${e.message}`;
      pollTimer = setTimeout(poll, 4000);
    }
  }

  function renderCaps() {
    const c = state.caps;
    $("#cap-root").textContent = c.root_exists ? c.root : `${c.root} (not mounted)`;
    $("#cap-root").className = c.root_exists ? "" : "warn";
    $("#cap-write").textContent = c.root_writable ? "Read-write" : "Read-only";
    $("#cap-write").className = c.root_writable ? "ok" : "warn";
    $("#cap-pid").textContent = c.pid_namespace_host ? "Visible" : "Container only";
    $("#cap-pid").className = c.pid_namespace_host ? "ok" : "warn";
    $("#cap-mode").textContent = c.read_only_mode ? "Report only" : "Respond";
    $("#cap-mode").className = c.read_only_mode ? "warn" : "ok";
  }

  const PHASE = { starting: "Starting scan", filesystem: "Walking the filesystem", "ghost-copies": "Hashing to confirm ghost copies", processes: "Inspecting running processes", network: "Checking network listeners" };
  function renderProgress() {
    const p = state.progress;
    const running = !!PHASE[p.phase];
    $("#progress").hidden = !running;
    $("#scan-btn").disabled = running;
    $("#scan-btn span").textContent = running ? "Scanning…" : "Run scan";
    if (running) {
      $("#progress-fill").classList.add("indet");
      $("#progress-phase").textContent = PHASE[p.phase];
      $("#progress-stats").textContent = `${p.files.toLocaleString()} files · ${bytes(p.bytes_seen)} · ${p.findings} findings · ${p.elapsed}s`;
      $("#progress-path").textContent = p.current || "";
    }
  }

  async function startScan() {
    const f = new FormData($("#scan-form"));
    const body = {
      include_processes: f.has("include_processes"), include_network: f.has("include_network"),
      include_secrets: f.has("include_secrets"), include_metadata: f.has("include_metadata"),
      verify_duplicates: f.has("verify_duplicates"), resolve_endpoints: f.has("resolve_endpoints"),
      subpath: (f.get("subpath") || "").trim(),
    };
    $(".scan-opts").open = false;
    try { await api("/api/scan", { method: "POST", body: JSON.stringify(body) }); toast("Scan started"); poll(); }
    catch (e) { toast(e.message, true); }
  }

  // ------------------------------------------------------------ data
  async function loadData() {
    const [f, s] = await Promise.all([api("/api/findings"), api("/api/summary")]);
    state.findings = f.findings; state.summary = s.summary;
    const last = s.last_scan;
    const p = state.progress;
    if (PHASE[p.phase]) $("#scan-line").textContent = "Scan in progress. Findings appear as they are confirmed.";
    else if ((p.phase || "").startsWith("error")) $("#scan-line").textContent = `The last scan failed: ${p.phase.slice(7)}`;
    else if (last) $("#scan-line").textContent =
      `Last scan ${ago(last.finished)}: ${last.files.toLocaleString()} files in ${(last.finished - last.started).toFixed(1)} s` +
      (last.phase !== "complete" ? ` (${last.phase})` : "") + ".";
    const keep = new Set(state.findings.map((x) => x.id));
    state.selected.forEach((id) => keep.has(id) || state.selected.delete(id));
    renderOverview(); renderFindings(); refreshVaultCount();
  }

  // ------------------------------------------------------------ overview
  function renderOverview() {
    const s = state.summary; if (!s) return;
    const risk = s.risk;
    const fill = $("#gauge-fill");
    fill.style.strokeDashoffset = 251.3 * (1 - risk / 100);
    fill.style.stroke = risk >= 70 ? "var(--sev-critical)" : risk >= 40 ? "var(--sev-high)" : risk >= 15 ? "var(--sev-medium)" : "var(--accent)";
    $("#gauge-num").textContent = state.findings.length ? risk : "–";
    $("#gauge-note").textContent = !state.findings.length ? "Run a scan to measure exposure."
      : risk === 0 ? "Nothing high-risk left active on this machine."
      : `${s.active} active finding${s.active === 1 ? "" : "s"}, ${s.neutralized} neutralized.`;

    const sevTotal = Math.max(1, SEV.reduce((n, k) => n + s.severity[k], 0));
    $("#sevstrip").innerHTML = SEV.map((k) =>
      `<li class="${s.severity[k] ? "" : "zero"}" style="${sevVar(k)}"><button type="button" data-sev="${k}" aria-label="Show ${s.severity[k]} ${k} findings">
        <span class="lbl">${cap(k)}</span><b>${s.severity[k]}</b>
        <span class="share" aria-hidden="true"><i style="--share:${(s.severity[k] / sevTotal) * 100}%"></i></span></button></li>`).join("");

    const facts = [
      ["AI data on disk", bytes(s.bytes), false],
      ["Ghost copies", s.ghosts, s.ghosts > 0],
      ["Disguised models", s.masquerades, s.masquerades > 0],
      ["Exposed credentials", s.credentials, s.credentials > 0],
      ["Auto-start entries", s.persistence, s.persistence > 0],
      ["Live processes and ports", s.processes + s.listeners, s.processes + s.listeners > 0],
    ];
    $("#facts").innerHTML = facts.map(([k, v, hot]) => `<div><dt>${k}</dt><dd${hot ? ' class="hot"' : ""}>${v}</dd></div>`).join("");

    const max = Math.max(1, ...Object.values(s.category));
    const cats = Object.keys(CAT).sort((a, b) => s.category[b] - s.category[a]);
    $("#cat-bars").innerHTML = cats.map((k) => {
      const n = s.category[k] || 0;
      return `<div class="catbar ${n ? "" : "none"}"><a href="#findings" data-cat="${k}">${CAT[k]}</a>
        <div class="bt"><div class="bf" style="width:${(n / max) * 100}%"></div></div><span class="n">${n}</span></div>`;
    }).join("");

    const top = state.findings.filter((f) => f.status === "active").slice(0, 6);
    $("#toplist").innerHTML = top.length ? top.map((f) =>
      `<li data-id="${esc(f.id)}" style="${sevVar(f.severity)}" tabindex="0"><span class="sb"></span>
        <div><span class="t">${esc(f.title)}</span><span class="sv">${f.severity}</span><code>${esc(f.display_path)}</code></div>
        <span class="sz">${f.kind === "process" || f.kind === "port" ? esc(CAT[f.category]) : bytes(f.size)}</span></li>`).join("")
      : `<li class="empty">${state.findings.length ? "Every high-risk finding has been handled." : "No findings yet. Run a scan to inventory this machine."}</li>`;
    updateKsPreview();
  }

  // ------------------------------------------------------------ findings table
  function filtered() {
    const q = $("#f-search").value.trim().toLowerCase();
    const cat = $("#f-cat").value, st = $("#f-status").value;
    let rows = state.findings.filter((f) =>
      (!state.sevFilter.size || state.sevFilter.has(f.severity)) &&
      (!cat || f.category === cat) && (!st || f.status === st) &&
      (!q || [f.title, f.display_path, f.product, f.framework, ...(f.evidence || [])].join(" ").toLowerCase().includes(q)));
    const { key, dir } = state.sort;
    rows.sort((a, b) => {
      const va = key === "severity" ? SEV_RANK[a.severity] : a[key], vb = key === "severity" ? SEV_RANK[b.severity] : b[key];
      return (va > vb ? 1 : va < vb ? -1 : (b.size || 0) - (a.size || 0)) * dir;
    });
    return rows;
  }

  function renderFindings() {
    const rows = filtered();
    $("#nav-findings").textContent = state.summary ? state.summary.active || "" : "";
    const tb = $("#findings-table tbody");
    tb.innerHTML = rows.map((f) => {
      const live = f.kind === "process" || f.kind === "port";
      return `<tr class="row ${state.selected.has(f.id) ? "sel" : ""} ${f.status !== "active" ? "done" : ""}" data-id="${esc(f.id)}">
        <td class="c-check"><input type="checkbox" data-check="${esc(f.id)}" ${state.selected.has(f.id) ? "checked" : ""} ${f.status !== "active" ? "disabled" : ""} aria-label="Select finding"></td>
        <td><span class="sev" style="${sevVar(f.severity)}">${f.severity}</span></td>
        <td><span class="f-title">${esc(f.title)}</span>${f.hidden ? '<span class="tag">hidden</span>' : ""}
          <span class="f-cat"> · ${esc(CAT[f.category] || f.category)}${f.product ? " · " + esc(f.product) : ""}</span>
          <code class="f-path" title="${esc(f.display_path)}">${esc(f.display_path)}</code></td>
        <td class="num">${live ? "—" : bytes(f.size)}</td>
        <td class="num"><span class="conf" title="${f.confidence}% confidence"><i style="--p:${f.confidence}%"></i>${f.confidence}%</span></td>
        <td><span class="status ${esc(f.status)}">${f.status === "killed" ? "stopped" : esc(f.status)}</span></td></tr>`;
    }).join("");
    const empty = $("#findings-empty");
    empty.hidden = rows.length > 0;
    empty.textContent = state.findings.length ? "No findings match these filters." : "No scan results yet. Run a scan to populate this list.";
    $$("#findings-table th[data-sort]").forEach((th) => th.dataset.sort === state.sort.key
      ? th.setAttribute("aria-sort", state.sort.dir > 0 ? "ascending" : "descending") : th.removeAttribute("aria-sort"));
    // every() is true for an empty list, so only show "all selected" when there is something to select
    const selectable = rows.filter((r) => r.status === "active");
    $("#check-all").checked = selectable.length > 0 && selectable.every((r) => state.selected.has(r.id));
    $("#check-all").disabled = selectable.length === 0;
    renderBulk();
  }

  function renderBulk() {
    const n = state.selected.size;
    $("#bulk").hidden = n === 0;
    $("#bulk-count").textContent = `${n} selected`;
    const sel = state.findings.filter((f) => state.selected.has(f.id));
    $$("#bulk [data-bulk]").forEach((b) => {
      const k = sel.filter((f) => actionsFor(f).includes(b.dataset.bulk)).length;
      b.disabled = k === 0;
      b.title = k === 0 ? "Not applicable to the selected findings" : k < n ? `Applies to ${k} of ${n} selected` : "";
    });
  }

  function buildFilters() {
    $("#f-sev").innerHTML = SEV.map((s) => `<button type="button" class="chip" data-chip="${s}" aria-pressed="false" style="${sevVar(s)}">${cap(s)}</button>`).join("");
    $("#f-cat").insertAdjacentHTML("beforeend", Object.entries(CAT).map(([k, v]) => `<option value="${k}">${v}</option>`).join(""));
  }

  // ------------------------------------------------------------ drawer
  let drawerId = null, drawerReturn = null;
  function openDrawer(id) {
    const f = state.findings.find((x) => x.id === id); if (!f) return;
    if (!drawerId) drawerReturn = document.activeElement;
    drawerId = id;
    $("#d-sev").innerHTML = `<span class="sev" style="${sevVar(f.severity)}">${f.severity}</span> <span class="muted">· ${esc(CAT[f.category])}</span>`;
    $("#d-title").textContent = f.title;
    $("#d-path").textContent = f.display_path;
    const meta = [
      ["Status", f.status === "killed" ? "stopped" : f.status],
      ["Confidence", `${f.confidence}%`],
      f.kind !== "process" && f.kind !== "port" ? ["Size", bytes(f.size)] : null,
      f.product ? ["Product", f.product] : null,
      f.framework ? ["Framework", f.framework] : null,
      f.pid ? ["PID", f.pid] : null,
      f.port ? ["Port", f.port] : null,
      f.mtime ? [f.kind === "process" ? "Started" : "Modified", when(f.mtime)] : null,
      f.kind === "process" || f.kind === "port" ? null : ["Location", f.hidden ? "Hidden path" : "Visible path"],
      f.sha256 ? ["SHA-256", `<code>${esc(f.sha256)}</code>`] : null,
    ].filter(Boolean);
    $("#d-meta").innerHTML = meta.map(([k, v]) => `<dt>${k}</dt><dd>${k === "SHA-256" ? v : esc(v)}</dd>`).join("");
    const fix = f.fix || { steps: [] };
    $("#d-what").textContent = f.what || "";
    $("#d-impact").innerHTML = (f.impact || []).map((e) => `<li>${esc(e)}</li>`).join("");
    $("#d-fix-summary").textContent = fix.summary || "";
    $("#d-fix-steps").innerHTML = (fix.steps || []).map((e) => `<li>${esc(e)}</li>`).join("");
    $("#d-evidence").innerHTML = (f.evidence || []).map((e) => `<li>${esc(e)}</li>`).join("") +
      (f.related || []).map((r) => {
        const o = state.findings.find((x) => x.id === r);
        return o ? `<li>Related: <a href="#findings" data-open="${esc(o.id)}">${esc(o.display_path)}</a></li>` : "";
      }).join("");
    const acts = f.status === "active" ? actionsFor(f) : [];
    $("#d-actions").innerHTML = acts.length
      ? acts.sort((a, b) => (b === fix.action) - (a === fix.action))
          .map((a) => `<button type="button" class="btn ${a === fix.action ? "primary" : a === "delete" ? "danger" : a === "ignore" ? "ghost" : ""}" data-act="${a}">${ACTION_LABEL[a]}${a === fix.action ? " (recommended)" : ""}</button>`).join("")
      : `<p class="muted">This finding has been ${esc(f.status === "killed" ? "stopped" : f.status)}.${f.status === "quarantined" || f.status === "disabled" ? ' Manage it from the <a href="#vault">quarantine vault</a>.' : ""}</p>`;
    const d = $("#drawer");
    d.inert = false; d.classList.add("open"); d.setAttribute("aria-hidden", "false"); $("#scrim").hidden = false;
    $("#drawer-close").focus();
  }
  // inert keeps the off-screen drawer out of the tab order while it is closed
  function closeDrawer(restoreFocus = true) {
    const d = $("#drawer"), wasOpen = drawerId !== null;
    d.classList.remove("open"); d.setAttribute("aria-hidden", "true"); d.inert = true; $("#scrim").hidden = true;
    drawerId = null;
    if (wasOpen && restoreFocus && drawerReturn && document.contains(drawerReturn)) drawerReturn.focus();
    drawerReturn = null;
  }

  // ------------------------------------------------------------ actions
  async function runAction(action, ids) {
    if (!ids.length) return;
    const n = ids.length, noun = n === 1 ? "finding" : "findings";
    let confirm = "";
    if (action === "delete") {
      const ok = await confirmDialog({ title: `Delete ${n} ${noun} permanently?`, typed: true, ok: "Delete permanently",
        body: "Files are overwritten and removed. This cannot be undone. Quarantine instead if you might need them back." });
      if (!ok) return; confirm = "DELETE";
    } else if (action === "kill" || n > 5) {
      const ok = await confirmDialog({ title: `${ACTION_LABEL[action]}: ${n} ${noun}?`, ok: ACTION_LABEL[action],
        body: action === "kill" ? "Processes receive SIGTERM, then SIGKILL after 5 seconds. Unsaved work in those programs will be lost." : "Each item is moved or renamed and can be restored from the vault." });
      if (!ok) return;
    }
    try {
      const r = await api("/api/action", { method: "POST", body: JSON.stringify({ ids, action, confirm }) });
      ids.forEach((id) => state.selected.delete(id));
      const fails = r.results.filter((x) => !x.ok);
      if (fails.length) toast(`${ACTION_DONE[action]} ${r.ok}. ${fails.length} failed: ${fails[0].error}`, true);
      else toast(`${ACTION_DONE[action]} ${r.ok} ${r.ok === 1 ? "finding" : "findings"}`);
      await loadData();
      if (drawerId) openDrawer(drawerId);
    } catch (e) { toast(e.message, true); }
  }

  // ------------------------------------------------------------ kill switch
  // Mirrors what /api/killswitch will actually do with the chosen severity and steps.
  function updateKsPreview() {
    const form = $("#arm"); if (!form) return;
    const steps = [form.kill_processes.checked, form.disable_persistence.checked, form.quarantine_files.checked, form.block_network.checked];
    $$(".ks-order span").forEach((s, i) => s.classList.toggle("off", !steps[i]));
    const [doKill, doPers, doFiles, doBlock] = steps;
    const armed = form.confirm.value === "NEUTRALIZE";
    form.confirm.classList.toggle("match", armed);
    if (!state.summary) { $("#ks-preview").textContent = "Run a scan first."; $("#engage").disabled = true; return; }
    const floor = SEV_RANK[form.min_severity.value];
    const t = state.findings.filter((f) => f.status === "active" && SEV_RANK[f.severity] >= floor);
    const proc = doKill ? t.filter((f) => (f.category === "process" || f.category === "network") && f.pid).length : 0;
    const pers = doPers ? t.filter((f) => f.category === "persistence").length : 0;
    const files = doFiles ? t.filter((f) => (f.kind === "file" || f.kind === "dir") && !["process", "network", "persistence"].includes(f.category)).length : 0;
    const parts = [];
    if (files) parts.push(`${files} to quarantine`);
    if (pers) parts.push(`${pers} auto-start entr${pers === 1 ? "y" : "ies"} to disable`);
    if (proc) parts.push(`${proc} process${proc === 1 ? "" : "es"} or listener${proc === 1 ? "" : "s"} to stop`);
    if (doBlock) parts.push("AI domains blocked in the hosts file");
    $("#ks-preview").textContent = parts.length
      ? `Will ${files + pers + proc ? `act on ${files + pers + proc} finding${files + pers + proc === 1 ? "" : "s"}: ` : ""}${parts.join(", ")}.`
      : !steps.some(Boolean) ? "Select at least one step." : "Nothing active at this severity for the selected steps.";
    $("#engage").disabled = !armed || !parts.length;
  }

  async function engage(ev) {
    ev.preventDefault();
    const f = ev.target;
    const body = {
      confirm: f.confirm.value, min_severity: f.min_severity.value,
      kill_processes: f.kill_processes.checked, disable_persistence: f.disable_persistence.checked,
      quarantine_files: f.quarantine_files.checked, block_network: f.block_network.checked,
    };
    $("#engage").disabled = true; $("#engage").textContent = "Neutralizing…";
    try {
      const r = await api("/api/killswitch", { method: "POST", body: JSON.stringify(body) });
      const parts = [`${r.quarantined} quarantined`, `${r.disabled} disabled`, `${r.killed} stopped`];
      if (r.blocked) parts.push(`${r.blocked} domains blocked`);
      toast(`Kill switch complete: ${parts.join(", ")}.` + (r.errors.length ? ` ${r.errors.length} issue(s): ${r.errors[0]}` : ""), r.errors.length > 0);
      f.confirm.value = ""; $("#guard").classList.remove("open"); $("#arm").hidden = true; $("#cover").setAttribute("aria-expanded", "false");
      await loadData();
    } catch (e) { toast(e.message, true); }
    $("#engage").textContent = "Engage kill switch"; updateKsPreview();
  }

  // ------------------------------------------------------------ vault
  async function refreshVaultCount() {
    try { const v = await api("/api/vault"); $("#nav-vault").textContent = v.items.filter((i) => i.state === "quarantined").length || ""; } catch (_) {}
  }
  async function loadVault() {
    const v = await api("/api/vault");
    const tb = $("#vault-table tbody");
    $("#vault-empty").hidden = v.items.length > 0;
    tb.innerHTML = v.items.map((i) => `<tr>
      <td><span class="f-title">${esc(i.title || "Item")}</span><span class="f-cat"> · ${esc(CAT[i.category] || i.category || "")}</span></td>
      <td><code>${esc(i.display_path)}</code></td>
      <td class="num">${bytes(i.size)}</td>
      <td>${i.sha256 ? `<code title="${esc(i.sha256)}">${esc(i.sha256.slice(0, 12))}…</code>` : '<span class="muted">—</span>'}</td>
      <td>${when(i.quarantined)}</td>
      <td><span class="status ${i.state === "quarantined" ? "" : "active"}">${i.state !== "quarantined" ? esc(i.state) : i.kind === "disabled" ? "disabled in place" : i.kind === "lines" ? "AI lines commented out" : "quarantined"}</span></td>
      <td class="num">${i.state === "quarantined" ? `<button class="btn" type="button" data-restore="${esc(i.id)}">${i.kind === "file" || i.kind === "dir" ? "Restore" : "Re-enable"}</button>${i.kind === "lines" ? "" : ` <button class="btn danger" type="button" data-purge="${esc(i.id)}">Purge</button>`}` : ""}</td></tr>`).join("");
    $("#nav-vault").textContent = v.items.filter((i) => i.state === "quarantined").length || "";
    const ig = await api("/api/ignores");
    $("#allowed-empty").hidden = ig.items.length > 0;
    $("#allowed-table").hidden = ig.items.length === 0;
    $("#allowed-table tbody").innerHTML = ig.items.map((i) => `<tr>
      <td><code>${esc(i.display_path)}</code></td><td>${when(i.added)}</td>
      <td class="num"><button class="btn" type="button" data-unignore="${esc(i.path)}">Remove</button></td></tr>`).join("");
  }

  // ------------------------------------------------------------ network
  async function loadBlocklist() {
    const b = await api("/api/blocklist");
    $("#hosts-path").textContent = b.hosts_file ? `${b.hosts_file}${b.writable ? "" : " (read-only)"}` : "No hosts file found under the host root";
    $("#block-apply").disabled = !b.writable;
    $("#block-form").innerHTML = Object.entries(b.providers).map(([p, hosts]) =>
      `<label class="provider"><input type="checkbox" name="p" value="${esc(p)}" ${b.active.includes(p) ? "checked" : ""}>
        <b>${esc(p)} ${b.active.includes(p) ? '<span class="on">· blocked</span>' : ""}</b><small>${hosts.length} domain${hosts.length === 1 ? "" : "s"}: ${esc(hosts.slice(0, 2).join(", "))}${hosts.length > 2 ? "…" : ""}</small></label>`).join("");
  }
  async function applyBlocklist() {
    const providers = $$("#block-form input:checked").map((i) => i.value);
    try {
      const r = await api("/api/blocklist", { method: "POST", body: JSON.stringify({ providers }) });
      toast(providers.length ? `Blocked ${r.domains} domains across ${providers.length} providers` : "Blocklist removed from hosts file");
      loadBlocklist();
    } catch (e) { toast(e.message, true); }
  }

  // ------------------------------------------------------------ audit
  async function loadAudit() {
    const a = await api("/api/audit");
    $("#audit-table tbody").innerHTML = a.entries.map((e) => `<tr>
      <td style="white-space:nowrap">${when(e.ts)}</td><td><b>${esc(e.action)}</b></td>
      <td><code>${esc(e.target)}</code></td><td>${esc(e.result)}</td><td class="muted"><code>${esc(e.detail)}</code></td></tr>`).join("")
      || `<tr><td colspan="5" class="empty">No activity recorded yet.</td></tr>`;
  }

  // ------------------------------------------------------------ theme
  function initTheme() {
    let t = null; try { t = localStorage.getItem("aegis-theme"); } catch (_) {}
    if (t) document.documentElement.dataset.theme = t;
    const mq = matchMedia("(prefers-color-scheme: dark)");
    const sync = () => {
      const dark = document.documentElement.dataset.theme ? document.documentElement.dataset.theme === "dark" : mq.matches;
      $("#theme-toggle span").textContent = dark ? "Light mode" : "Dark mode";
      return dark;
    };
    sync();
    mq.addEventListener?.("change", sync);   // follow the OS until the user picks a theme
    $("#theme-toggle").onclick = () => {
      const next = sync() ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      try { localStorage.setItem("aegis-theme", next); } catch (_) {}
      sync();
    };
  }

  // ------------------------------------------------------------ events
  function bind() {
    $("#scan-btn").onclick = startScan;
    $("#cancel-btn").onclick = () => api("/api/scan/cancel", { method: "POST" }).then(() => toast("Cancelling scan…")).catch(failed);
    ["#f-search", "#f-cat", "#f-status"].forEach((s) => $(s).addEventListener("input", renderFindings));
    $("#f-sev").onclick = (e) => {
      const b = e.target.closest("[data-chip]"); if (!b) return;
      const s = b.dataset.chip; state.sevFilter.has(s) ? state.sevFilter.delete(s) : state.sevFilter.add(s);
      b.setAttribute("aria-pressed", state.sevFilter.has(s)); renderFindings();
    };
    $("#findings-table thead").onclick = (e) => {
      const th = e.target.closest("th[data-sort]"); if (!th) return;
      const k = th.dataset.sort; state.sort = { key: k, dir: state.sort.key === k ? -state.sort.dir : -1 }; renderFindings();
    };
    $("#findings-table tbody").onclick = (e) => {
      const cb = e.target.closest("[data-check]");
      if (cb) { cb.checked ? state.selected.add(cb.dataset.check) : state.selected.delete(cb.dataset.check); cb.closest("tr").classList.toggle("sel", cb.checked); renderBulk(); return; }
      const tr = e.target.closest("tr.row"); if (tr) openDrawer(tr.dataset.id);
    };
    $("#check-all").onchange = (e) => {
      filtered().filter((f) => f.status === "active").forEach((f) => e.target.checked ? state.selected.add(f.id) : state.selected.delete(f.id));
      renderFindings();
    };
    $("#bulk").onclick = (e) => {
      const b = e.target.closest("[data-bulk]"); if (!b) return;
      // only send findings this action applies to, so a mixed selection doesn't produce avoidable failures
      const ids = state.findings.filter((f) => state.selected.has(f.id) && actionsFor(f).includes(b.dataset.bulk)).map((f) => f.id);
      runAction(b.dataset.bulk, ids);
    };
    $("#bulk-clear").onclick = () => { state.selected.clear(); renderFindings(); };
    $("#scrim").onclick = () => closeDrawer();
    $("#d-actions").onclick = (e) => { const b = e.target.closest("[data-act]"); if (b && drawerId) runAction(b.dataset.act, [drawerId]); };
    $("#d-evidence").onclick = (e) => { const a = e.target.closest("[data-open]"); if (a) { e.preventDefault(); openDrawer(a.dataset.open); } };
    $("#drawer-close").onclick = () => closeDrawer();
    // Escape inside the confirm dialog only dismisses the dialog, not the drawer behind it
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && drawerId && !$("#confirm").open) closeDrawer(); });
    $("#toplist").onclick = (e) => { const li = e.target.closest("li[data-id]"); if (li) openDrawer(li.dataset.id); };
    $("#toplist").onkeydown = (e) => { const li = e.target.closest("li[data-id]"); if (li && e.key === "Enter") openDrawer(li.dataset.id); };
    $("#sevstrip").onclick = (e) => {
      const b = e.target.closest("[data-sev]"); if (!b) return;
      state.sevFilter = new Set([b.dataset.sev]); $$("#f-sev .chip").forEach((c) => c.setAttribute("aria-pressed", c.dataset.chip === b.dataset.sev));
      $("#f-cat").value = ""; $("#f-status").value = "active"; location.hash = "#findings";
    };
    $("#cat-bars").onclick = (e) => {
      const a = e.target.closest("[data-cat]"); if (!a) return;
      state.sevFilter.clear(); $$("#f-sev .chip").forEach((c) => c.setAttribute("aria-pressed", "false"));
      $("#f-cat").value = a.dataset.cat; $("#f-status").value = "";
    };
    $("#cover").onclick = () => {
      $("#guard").classList.add("open"); $("#arm").hidden = false; $("#cover").setAttribute("aria-expanded", "true");
      updateKsPreview(); setTimeout(() => $("#arm").min_severity.focus(), 250);
    };
    $("#arm").addEventListener("input", updateKsPreview);
    $("#arm").addEventListener("submit", engage);
    $("#vault-table").onclick = async (e) => {
      const r = e.target.closest("[data-restore]"), p = e.target.closest("[data-purge]");
      try {
        if (r) { await api(`/api/vault/${r.dataset.restore}/restore`, { method: "POST" }); toast("Restored to original location"); }
        if (p) {
          const ok = await confirmDialog({ title: "Purge from vault?", typed: true, ok: "Purge",
            body: "The item is overwritten and removed permanently. It cannot be restored afterwards." });
          if (!ok) return;
          const res = await api(`/api/vault/${p.dataset.purge}/purge`, { method: "POST", body: JSON.stringify({ confirm: "DELETE", shred: true }) });
          toast(`Purged ${bytes(res.bytes)}`);
        }
        if (r || p) { loadVault(); loadData(); }
      } catch (err) { toast(err.message, true); }
    };
    $("#allowed-table").onclick = async (e) => {
      const b = e.target.closest("[data-unignore]"); if (!b) return;
      try {
        await api("/api/ignores/remove", { method: "POST", body: JSON.stringify({ path: b.dataset.unignore }) });
        toast("Removed from the allow list"); loadVault(); loadData();
      } catch (err) { toast(err.message, true); }
    };
    document.addEventListener("click", (e) => {
      const a = e.target.closest("a[data-dl]"); if (a) { e.preventDefault(); download(a.getAttribute("href")); }
    });
    $("#block-all").onclick = () => $$("#block-form input").forEach((i) => (i.checked = true));
    $("#block-apply").onclick = applyBlocklist;
  }

  // The bulk bar sticks just below the sticky header, whose height changes while a scan runs.
  function trackBar() {
    const set = () => document.documentElement.style.setProperty("--bar-h", `${$(".bar").offsetHeight}px`);
    set();
    if (window.ResizeObserver) new ResizeObserver(set).observe($(".bar"));
  }

  // ------------------------------------------------------------ boot
  buildFilters(); initTheme(); bind(); trackBar(); route();
  poll().then(loadData).catch(() => {});
})();
