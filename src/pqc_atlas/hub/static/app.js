"use strict";
// All data is rendered via textContent and setAttribute only (no HTML-string APIs), so asset names, file names and scanned values cannot inject markup.
const $ = (s, r = document) => r.querySelector(s);
function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "value") e.value = v;
    else if (k === "checked") e.checked = !!v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(9)) if (c != null && c !== false) e.append(c.nodeType ? c : document.createTextNode(String(c)));
  return e;
}
const ACR = /\b(ip|kms|hsm|cdn|waf|vpn|dns|tls|ssl|sbom|vm|api|pki|ssh|csv|json|pqc|hndl|ca)\b/gi;
const cap = (s) => { s = String(s ?? "").replace(/_/g, " ").trim().replace(ACR, (m) => m.toUpperCase()); return s ? s[0].toUpperCase() + s.slice(1) : s; };
const badge = (v, label) => h("span", { class: "badge b-" + String(v).replace(/[^\w]/g, "_") }, label || cap(v) || "—");
const fmtT = (s) => (s ? s.replace("T", " ").replace("Z", "") : "—");
let toastT;
function toast(msg, err) { const t = $("#toast"); t.textContent = msg; t.className = err ? "err" : ""; t.style.display = "block"; clearTimeout(toastT); toastT = setTimeout(() => (t.style.display = "none"), err ? 7000 : 3000); }
async function api(path, opt = {}) {
  const o = { method: opt.method || "GET", headers: {} };
  if (opt.json !== undefined) { o.body = JSON.stringify(opt.json); o.headers["Content-Type"] = "application/json"; }
  if (opt.raw) { o.body = opt.raw; o.headers["X-Filename"] = opt.filename; o.headers["Content-Type"] = "application/octet-stream"; }
  const r = await fetch(path, o);
  const t = await r.text(); let d; try { d = JSON.parse(t); } catch { d = { error: t }; }
  if (r.status === 401 && !location.hash.startsWith("#/login")) location.hash = "#/login";   // session gone: back to the login page
  if (!r.ok) throw new Error(d.error || "Request failed (" + r.status + ")");
  return d;
}
const qs = (o) => Object.entries(o).filter(([, v]) => v).map(([k, v]) => encodeURIComponent(k) + "=" + encodeURIComponent(v)).join("&");
const go = (p) => (location.hash = p);
const enc = encodeURIComponent;
async function guard(fn) { try { return await fn(); } catch (e) { toast(e.message, true); } }
let poller = null;
let liveStop = null;                                  // the current page's live subscription (cleared on navigation like poller)
function page(title, sub, action, ...body) {
  clearInterval(poller);
  if (liveStop) { liveStop(); liveStop = null; }
  $("#main").replaceChildren(h("div", { class: "head" }, h("div", {}, h("h1", {}, title), sub ? h("p", {}, sub) : null), action ? h("div", {}, action) : null), ...body.flat().filter(Boolean));
  window.scrollTo(0, 0);
}
function inlineMd(t) {
  const out = [], re = /(\*\*[^*]+\*\*|`[^`]+`|\*[^*\s][^*]*\*|\[[^\]]+\]\(https?:\/\/[^)\s]+\))/g; let last = 0, m;
  while ((m = re.exec(t))) {
    if (m.index > last) out.push(t.slice(last, m.index));
    const x = m[0];
    if (x.startsWith("**")) out.push(h("strong", {}, x.slice(2, -2)));
    else if (x.startsWith("`")) out.push(h("code", {}, x.slice(1, -1)));
    else if (x.startsWith("[")) { const k = x.indexOf("]("); out.push(h("a", { href: x.slice(k + 2, -1), target: "_blank", rel: "noopener noreferrer" }, x.slice(1, k))); }
    else out.push(h("em", {}, x.slice(1, -1)));
    last = m.index + x.length;
  }
  if (last < t.length) out.push(t.slice(last));
  return out;
}
function md(text) {
  const root = h("div", { class: "md" }), lines = String(text || "").replace(/\r/g, "").split("\n"); let i = 0;
  while (i < lines.length) {
    const l = lines[i];
    if (!l.trim()) { i++; continue; }
    let m;
    if (/^```/.test(l)) { const buf = []; i++; while (i < lines.length && !/^```/.test(lines[i])) buf.push(lines[i++]); i++; root.append(h("pre", {}, buf.join("\n"))); continue; }
    if ((m = l.match(/^(#{1,6})\s+(.*)$/))) { root.append(h("h" + Math.min(m[1].length + 1, 5), {}, inlineMd(m[2]))); i++; continue; }
    if (/^\s*(-{3,}|\*{3,})\s*$/.test(l)) { root.append(h("hr")); i++; continue; }
    if (/^\s*\|.*\|\s*$/.test(l) && /^\s*\|[\s:|-]+\|\s*$/.test(lines[i + 1] || "")) {
      const cells = (r) => r.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim()); const head = cells(l); i += 2; const rows = [];
      while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) rows.push(cells(lines[i++]));
      root.append(h("table", {}, h("thead", {}, h("tr", {}, head.map((c) => h("th", {}, inlineMd(c))))), h("tbody", {}, rows.map((r) => h("tr", {}, r.map((c) => h("td", {}, inlineMd(c))))))));
      continue;
    }
    if (/^\s*([-*+]|\d+[.)])\s+/.test(l)) {
      const ordered = /^\s*\d+[.)]/.test(l), items = [];
      while (i < lines.length && /^\s*([-*+]|\d+[.)])\s+/.test(lines[i])) items.push(h("li", {}, inlineMd(lines[i++].replace(/^\s*([-*+]|\d+[.)])\s+/, ""))));
      root.append(h(ordered ? "ol" : "ul", { class: "tight" }, items)); continue;
    }
    const para = []; while (i < lines.length && lines[i].trim() && !/^(#{1,6}\s|```|\s*([-*+]|\d+[.)])\s)/.test(lines[i])) para.push(lines[i++]);
    root.append(h("p", {}, inlineMd(para.join(" "))));
  }
  return root;
}
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const addBtn = () => h("button", { class: "pri", onclick: () => go("#/add") }, "Add assets");
// fill() is replaceChildren with the same kid rules as h(): flattens arrays and drops null/false, because
// replaceChildren(null) renders the text "null" and replaceChildren(array) renders "[object HTMLDetailsElement],…"
const fill = (el, ...kids) => el.replaceChildren(...kids.flat(9).filter((c) => c != null && c !== false));
function modal(...content) { const m = $("#modal"); m.replaceChildren(h("div", { class: "modal", onclick: (e) => e.target.classList.contains("modal") && closeModal() }, h("div", { class: "card" }, ...content))); }
function closeModal() { $("#modal").replaceChildren(); }
// Wait for a background job (started by a POST that returned {job_id}) until it leaves running/waiting_input.
// Slow work never runs in the request thread any more, so UI actions that need the result poll the run.
async function waitJob(jid, ms = 400, tries = 300) {
  for (let i = 0; i < tries; i++) {
    const j = await api("/api/jobs/" + jid);
    if (!["running", "waiting_input"].includes(j.status)) return j;
    await new Promise((res) => setTimeout(res, ms));
  }
  throw new Error("the run did not finish in time");
}
async function retryLLM(label) {
  // a synchronous call that can take half a minute: show what is happening the whole time, then the outcome
  const spin = h("span", { class: "dot", style: "display:inline-block;width:10px;height:10px;border-radius:50%;background:var(--acc);animation:runpulse 1.6s ease-in-out infinite;margin-right:8px" });
  const body = h("div", {}, h("p", { class: "muted" }, "The model gets counts, asset names and finding titles only. This usually takes 10-30 seconds."));
  modal(h("h2", {}, label), h("p", {}, spin, "Sending the summary to the provider…"), body, h("p", { class: "help" }, "You can leave this open; nothing else is blocked."));
  try {
    const r = await api("/api/llm/retry", { method: "POST", json: {} });
    const j = await waitJob(r.job_id);                       // the LLM call runs in a background run now
    if (j.status !== "done") throw new Error((j.steps[0] && j.steps[0].detail) || "the run failed");
    const rep = j.result && j.result.report;
    modal(h("h2", {}, "Report written"), h("p", {}, `Written by ${rep.model}. It is kept under Reports.`),
      h("div", { class: "fix" }, h("button", { class: "pri", onclick: closeModal }, "Close"), " ", h("button", { onclick: () => { closeModal(); go("#/reports"); } }, "Open in Reports")));
    return { report: rep };
  } catch (e) {
    modal(h("h2", {}, "Could not write the report"), h("div", { class: "note err" }, String(e.message || e)),
      h("p", { class: "help" }, "Check the provider settings (model, base URL, key) and try again."),
      h("p", {}, h("button", { class: "pri", onclick: closeModal }, "Close")));
    return null;
  }
}

const NAV = [["", "Overview"], ["assets", "Assets"], ["groups", "Groups"], ["findings", "Findings"], ["coverage", "Coverage"], ["roadmap", "Roadmap"], ["connections", "Connections"], ["activity", "Activity"], ["reports", "Reports"], ["settings", "Settings"]];
// Sidebar icons: inline stroke SVGs (feather-style, 24x24 viewBox). Built with createElementNS only — no HTML-string APIs, CSP-safe.
const ICONS = {
  "": "M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z|M9 22V12h6v10",
  assets: "M12 2 2 7l10 5 10-5-10-5z|M2 17l10 5 10-5|M2 12l10 5 10-5",
  inventory: "M12 2 2 7l10 5 10-5-10-5z|M2 17l10 5 10-5|M2 12l10 5 10-5",
  findings: "M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z|M12 9v4|M12 17h.01",
  coverage: "M22 11.08V12a10 10 0 1 1-5.93-9.14|M22 4 12 14.01l-3-3",
  groups: "M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2|M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8|M23 21v-2a4 4 0 0 0-3-3.87|M16 3.13a4 4 0 0 1 0 7.75",
  roadmap: "M4 20h16|M4 20V4|M8 16h4v-4h4V8h4",
  migration: "M4 20h16|M4 20V4|M8 16h4v-4h4V8h4",
  connections: "M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71|M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71",
  activity: "M22 12h-4l-3 9L9 3l-3 9H2",
  reports: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4|M7 10l5 5 5-5|M12 15V3",
  export: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4|M7 10l5 5 5-5|M12 15V3",
  settings: "M4 21v-7|M4 10V3|M12 21v-9|M12 8V3|M20 21v-5|M20 12V3|M1 14h6|M9 8h6|M17 16h6"
};
function svgIcon(name) {
  const ns = "http://www.w3.org/2000/svg", s = document.createElementNS(ns, "svg");
  s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("width", "15"); s.setAttribute("height", "15");
  s.setAttribute("fill", "none"); s.setAttribute("stroke", "currentColor"); s.setAttribute("stroke-width", "2");
  s.setAttribute("stroke-linecap", "round"); s.setAttribute("stroke-linejoin", "round"); s.setAttribute("aria-hidden", "true");
  (ICONS[name] || "").split("|").forEach((d) => {
    if (!d) return;
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", d);
    s.append(p);
  });
  return s;
}
const PARENT = { asset: "assets", add: "assets", job: "assets" };
async function route() {
  const [, a, b] = (location.hash || "#/").split("/");
  const k = (a || "").split("?")[0];
  $("#links").replaceChildren(...NAV.map(([r, l]) => h("a", { href: "#/" + r, class: (PARENT[k] || k) === r ? "on" : "" }, svgIcon(r), l)));
  closeModal();
  const V = { "": overview, add: addView, login: loginView, assets: inventoryView, inventory: inventoryView, groups: groupsView, findings: findingsView, coverage: coverageView, roadmap: roadmapView, migration: roadmapView, connections: connectionsView, reports: reportsView, export: reportsView, activity: activityView, settings: settingsView, asset: () => assetView(decodeURIComponent(b || "")), job: () => jobView(b) };
  await guard(() => (V[k] || overview)());
}
// One Server-Sent-Events stream for all job state: the server pushes the full snapshot the moment anything changes
// (batch progress, prompts, status), so every view stays consistent without polling storms. EventSource reconnects by itself.
const jobFeed = (() => {
  let es = null, ok = false;
  const subs = new Set();
  const ensure = () => { if (es || typeof EventSource === "undefined") return; try { es = new EventSource("/api/events"); } catch { return; }
    es.onopen = () => (ok = true);
    es.onerror = () => (ok = false);
    es.onmessage = (e) => { let d; try { d = JSON.parse(e.data); } catch { return; } ok = true; subs.forEach((fn) => fn(d)); }; };
  return { subscribe(fn) { ensure(); subs.add(fn); return () => subs.delete(fn); }, connected: () => ok };
})();
window.addEventListener("hashchange", route);
// Jobs run on the server, so leaving a page never stops them. The top bar makes run state impossible to miss:
// a green pulsing light while something runs, a red pulsing one when a run waits for the user's answer or approval.
function renderRunBar(snap) {
  const jobs = (snap.jobs || []).filter((j) => j.status === "running" || j.status === "waiting_input");
  $("#topbar").replaceChildren(...jobs.map((j) => {
    const wait = j.status === "waiting_input", p = j.progress, u = p ? (p.unit || "targets") : "";
    const live = p ? `${p.done} of ${p.total} ${u}` : "";
    return h("button", { class: "runbar " + (wait ? "warn" : "ok"), onclick: () => go("#/job/" + j.id), title: "Open the run" },
      h("span", { class: "dot" }),
      wait ? `Needs your answer${live ? ` (paused at ${live})` : ""}` : `Running${live ? `: ${live}` : " in the background"}`);
  }));
}
jobFeed.subscribe(renderRunBar);
// The whole platform is live: every write bumps a workspace revision, pushed over the same SSE stream. A page
// registers a refresh function; it runs ONLY when the revision moves (results landed), and must update its data
// containers IN PLACE - never rebuild inputs or collapsed sections, or "live" would reset what the user is doing.
let lastRev = null;
const livePages = new Set();
jobFeed.subscribe((snap) => {
  if (snap.rev == null || snap.rev === lastRev) return;
  const first = lastRev == null;
  lastRev = snap.rev;
  if (!first) livePages.forEach((fn) => fn());      // first push only sets the baseline: the page just loaded fresh data
});
function keepLive(fn) { livePages.add(fn); liveStop = () => livePages.delete(fn); return liveStop; }
// Collapsible sections survive live re-renders: 'open' state lives in the DOM and a rebuilt element loses it, so
// each tracked <details> remembers its state here (keyed per page) and re-applies it after every refresh.
const openSets = {};
function trackedDetails(key, id, open, summary, body, cls) {
  const store = (openSets[key] ||= new Set());
  const props = cls ? { class: cls } : {};
  const el = h("details", { ...props, open: store.has(id) || open ? "" : null, ontoggle: () => (el.open ? store.add(id) : store.delete(id)) }, summary, body);
  return el;
}

// ------------------------------------------------------------------------------------------------------------ shared widgets
const SCANNABLE = new Set(["domain", "subdomain", "ip_address", "ip_range", "endpoint", "server", "vm", "web_server", "load_balancer", "reverse_proxy", "api_gateway", "waf", "firewall", "vpn_gateway", "router", "switch", "service"]);
function meters(obj, order, color, multi) {
  const keys = (order || Object.keys(obj)).filter((k) => obj[k]), mx = Math.max(1, ...keys.map((k) => obj[k]));
  if (!keys.length) return h("p", { class: "muted" }, "Nothing yet.");
  return h("div", { class: multi ? "meters multi" : "meters" }, keys.map((k) => h("div", { class: "meter" }, h("div", { class: "l" }, badge(k)), h("div", { class: "t" }, h("i", { style: `width:${(obj[k] / mx) * 100}%` })), h("div", { class: "v" }, obj[k]))));
}
function table(head, rows, onclick, isSel) {
  return h("table", {}, h("thead", {}, h("tr", {}, head.map((x) => h("th", {}, x)))), h("tbody", {}, rows.length ? rows.map((r) => h("tr", { class: (onclick ? "click" : "") + (isSel && isSel(r) ? " on" : ""), onclick: onclick ? () => onclick(r) : null }, r.cells.map((c) => h("td", {}, c)))) : h("tr", {}, h("td", { colspan: head.length, class: "n" }, "Nothing here yet."))));
}
const list = (items) => h("ul", { class: "tight" }, (items || []).map((x) => h("li", {}, x)));
function spark(points, w = 260, hh = 46) {
  const ns = "http://www.w3.org/2000/svg", s = document.createElementNS(ns, "svg");
  s.setAttribute("viewBox", `0 0 ${w} ${hh}`); s.setAttribute("width", w); s.setAttribute("height", hh);
  if (points.length < 2) { const t = document.createElementNS(ns, "text"); t.setAttribute("y", 24); t.setAttribute("fill", "currentColor"); t.textContent = "Needs two or more runs"; s.append(t); return s; }
  const mx = Math.max(...points, 1), st = (w - 6) / (points.length - 1), p = document.createElementNS(ns, "polyline");
  p.setAttribute("points", points.map((v, i) => `${3 + i * st},${hh - 4 - (v / mx) * (hh - 8)}`).join(" ")); p.setAttribute("fill", "none"); p.setAttribute("stroke", "currentColor"); p.setAttribute("stroke-width", 2); s.append(p); return s;
}
const MLABEL = { "runtime.observation": "Running system not observed", "appliance.negotiation": "Live behaviour not tested", "cdn.origin_tls": "Origin side not checked", "cdn.origin_discovery": "Origins not fully identified", "cdn.edge_config": "Edge settings incomplete", "cdn.origin_probe": "Origin not probed", "artifact.parse": "File could not be read", "cloud.inventory": "Cloud inventory incomplete" };
const mlabel = (m) => MLABEL[m] || cap(String(m).replace(/[._]/g, " "));
// How to get an asset out of a "not assessed" state: what is missing -> what to do about it.
function remedy(method) {
  const m = String(method);
  if (/origin/.test(m)) return { text: "Probe the origin address directly", act: "assess-origin" };
  if (/runtime|tls|network|negotiation|handshake|ssh/.test(m)) return { text: "Probe it over the network (needs your authorisation)", act: "assess" };
  if (/^cloud\./.test(m)) return { text: "Connect the cloud account or import an export", act: "route", to: "#/connections" };
  if (/^k8s\./.test(m)) return { text: "Connect the cluster or import an export", act: "route", to: "#/connections" };
  if (/cdn\./.test(m)) return { text: "Connect the CDN account", act: "route", to: "#/connections" };
  return { text: "Add the missing data source", act: "route", to: "#/add" };
}

// ------------------------------------------------------------------------------------------------------------ assess dialog + jobs
async function assessDialog(items, group) {
  // group mode: ONE click on a group assesses it - the dialog is IDENTICAL to the asset one
  // (auth, ports, rate, SSH, plain-language report, connected sources); the body sends groups.
  const conns = (await api("/api/connectors")).connectors.filter((c) => c.live && c.category === "cdn");
  const creds = (await api("/api/credentials")).credentials;
  const net = group ? [{ id: "group", name: group.name, type: "network_endpoint", ports: "" }] : items.filter((a) => SCANNABLE.has(a.type));
  const by = h("input", { type: "text", placeholder: "Ticket ID or approver name", value: lastAuth }), ok = h("input", { type: "checkbox" });
  const ports = h("input", { type: "text", placeholder: "For example 443, 22. Leave empty to use 443." });
  const rate = h("input", { type: "number", min: 1, max: 50, value: "10", title: "Handshakes per second, written to the audit log" });
  const noPorts = net.filter((a) => !a.ports), withPorts = net.filter((a) => a.ports);
  const caps = await api("/api/capabilities"), L = (await api("/api/llm")).config, llmOk = L.enabled && L.has_key;
  const ssh = h("input", { type: "checkbox", disabled: !caps.ssh }), llm = h("input", { type: "checkbox", disabled: !llmOk });
  const start = h("button", { class: "pri" }, "Start");
  const rows = [];
  conns.forEach((c) => { const mine = creds.filter((x) => x.kind === c.kind); if (c.kind === "kubernetes" && mine.length) mine.forEach((x) => rows.push({ label: x.label, badge: true, body: { credential_ids: [x.id] }, box: h("input", { type: "checkbox" }) })); else rows.push({ label: c.label, badge: mine.length > 0, body: { connectors: [c.kind] }, box: h("input", { type: "checkbox" }) }); });
  const gate = () => { start.disabled = net.length > 0 && !(by.value.trim() && ok.checked) && !rows.some((r) => r.box.checked) ? true : net.length > 0 && !(by.value.trim() && ok.checked); };
  by.addEventListener("input", gate); ok.addEventListener("change", gate); gate();
  start.addEventListener("click", () => guard(async () => {
    lastAuth = by.value.trim();
    const body = group ? { groups: [group.name] } : { asset_ids: items.map((a) => a.id) };
    Object.assign(body, { authorized_by: lastAuth, confirm_authorized: ok.checked, ssh: ssh.checked, llm_report: llm.checked, ports: ports.value.split(/[\s,]+/).map(Number).filter(Boolean), rate: Math.max(1, Math.min(50, Number(rate.value) || 10)), connectors: [], credential_ids: [] });
    rows.filter((r) => r.box.checked).forEach((r) => { (r.body.connectors || []).forEach((k) => body.connectors.push(k)); (r.body.credential_ids || []).forEach((k) => body.credential_ids.push(k)); });
    const j = await api("/api/jobs", { method: "POST", json: body });
    go("#/job/" + j.id);
  }));
  modal(h("h2", {}, group ? `Assess group '${group.name}'` : "Assess"),
    net.length ? h("div", {}, h("p", {}, group
        ? `Probe the ${group.asset_count} asset${group.asset_count === 1 ? "" : "s"} of group '${group.name}' over the network. Other groups are never touched: no probe, no DNS lookup, no stored-data change. This produces the group's own run.`
        : `Probe ${net.length} asset${net.length > 1 ? "s" : ""} over the network. This sends TLS and SSH handshakes only, with no logins and no application data.`),
      group ? null : h("p", { class: "small muted" }, net.slice(0, 6).map((a) => a.name + (a.ports ? " (port " + a.ports + ")" : "")).join(", ") + (net.length > 6 ? ` and ${net.length - 6} more` : "")),
      h("label", {}, "Authorisation reference ", h("small", {}, "(required, written to the audit log)")), by,
      noPorts.length ? [h("label", {}, `Ports for ${noPorts.length === net.length ? "these assets" : noPorts.slice(0, 3).map((a) => a.name).join(", ") + (noPorts.length > 3 ? " and others" : "")}`, h("small", {}, " (they have none saved; empty uses 443)")), ports] : h("p", { class: "help" }, "Each asset is probed only on the ports saved on it."),
      h("label", {}, "Handshakes per second ", h("small", {}, "(the rate you authorise; a higher rate is a faster run - reachable targets need ~20-30 handshakes each, so the rate, not the thread count, sets the speed)")), rate,
      withPorts.length && noPorts.length ? h("p", { class: "help" }, `${withPorts.length} asset${withPorts.length > 1 ? "s have" : " has"} ports saved and will be probed only on those.`) : null,
      h("label", { class: "inl" }, ok, "I am authorised to test these targets"),
      h("label", { class: "inl" }, ssh, h("span", {}, "Also log in over SSH, read-only, to inspect configuration files", h("div", { class: "help" }, caps.ssh ? "Without a login only what the server advertises can be seen. You will be asked for a username and a password or key for each host." : "Not available: this needs the paramiko library (pip install paramiko), then restart."))))
      : h("p", { class: "muted" }, "None of the selected assets can be probed over the network."),
    h("label", { class: "inl" }, llm, h("span", {}, "Write a plain-language report when this run finishes", h("div", { class: "help" }, llmOk ? `Sends a summary (counts, asset names, finding titles, priorities, coverage) to ${L.provider}.` : "Not set up. Choose a provider and key in Settings first."))),
    rows.length ? h("div", {}, h("h3", {}, "Also refresh connected sources"), rows.map((r) => h("label", { class: "inl" }, r.box, h("span", {}, r.label, " ", r.badge ? badge("connected") : h("small", {}, "(you will be asked for a key)"))))) : null,
    h("div", { class: "row", style: "margin-top:16px;justify-content:flex-end" }, h("div", { class: "fix" }, h("button", { onclick: closeModal }, "Cancel"), " ", start)));
}
async function startJob(body) { const j = await api("/api/jobs", { method: "POST", json: body }); go("#/job/" + j.id); }
let actTab = "runs";
async function activityView() {
  const tabs = h("div", { class: "tabs" }), body = h("div", {});
  const refresh = async () => {
    const [jobs, ch] = await Promise.all([api("/api/jobs/history"), api("/api/changes")]);
    const runs = () => jobs.jobs.length ? jobs.jobs.map((j) => trackedDetails("act", j.id, false, h("summary", {}, h("b", {}, fmtT(j.created)), "  ", badge(j.status), j.report ? " " : "", j.report ? badge("confirmed", "Report written") : null),
      h("div", {}, (j.steps || []).map((x) => h("div", { class: "step" }, badge(x.status), h("div", {}, h("b", {}, x.label), x.detail ? h("div", { class: "muted small" }, x.detail) : null))), h("p", {}, h("a", { href: "#/job/" + j.id }, "Open this run"))))) : [h("div", { class: "card muted" }, "Nothing has run yet.")];
    const WHAT = { deleted: "Deleted", archived: "Archived", status: "Status changed", replaced: "Key replaced", ingested: "Imported", created: "Created" };
    const changes = () => ch.changes.length ? [table(["When", "What", "Item", "Who", "Detail"], ch.changes.map((e) => ({ cells: [fmtT(e.ts), WHAT[e.kind] || cap(e.kind), e.name || cap(e.entity), e.actor || "—", e.field ? `${cap(e.field)}: ${e.old || "—"} → ${e.new || "—"}` : (e.note || "")] })))] : [h("div", { class: "card muted" }, "No changes recorded yet.")];
    body.replaceChildren(...(actTab === "runs" ? runs() : changes()));
    return { jobs, ch };
  };
  const draw = async () => {
    tabs.replaceChildren(...[["runs", "Assessments"], ["changes", "Changes"]].map(([k, l]) => h("button", { class: actTab === k ? "on" : "", onclick: () => { actTab = k; draw(); } }, l)));
    await refresh();
  };
  page("Activity", "What ran, why anything failed or was skipped, and what was changed by people. Kept after you leave the page or restart. Updates live.", null, tabs, body);
  keepLive(() => guard(refresh));               // new runs and changes appear; open run entries stay open
  await draw();
}
// A pager for 10-per-page lists: "1–10 of 4517" with Prev/Next. `set` swaps the page and reloads.
function pager(total, offset, limit, set) {
  const page = Math.floor(offset / limit) + 1, last = Math.max(1, Math.ceil(total / limit));
  const to = Math.min(offset + limit, total);
  return h("div", { class: "bar", style: "margin:10px 0" },
    h("button", { disabled: page <= 1, onclick: () => set(offset - limit) }, "← Prev"),
    h("span", { class: "muted small" }, `${total ? offset + 1 : 0}–${to} of ${total} (page ${page} of ${last})`),
    h("button", { disabled: offset + limit >= total, onclick: () => set(offset + limit) }, "Next →"));
}
async function jobView(id) {
  const top = h("div", {}), promptBox = h("div", {}), rest = h("div", {});
  // the activity log element is created ONCE: its text is updated in place, so opening it (or selecting text in it)
  // survives the near-constant redraws of a live run - rebuilding it every push would collapse it again and again
  const logPre = h("pre", { class: "small", style: "white-space:pre-wrap;margin:0" });
  const logCard = trackedDetails("job-log:" + id, "log", false, h("summary", {}, "Activity log"), h("div", {}, logPre));
  const body = h("div", {}, top, promptBox, rest, logCard);
  page("Assessment", "Steps run one after another. If something is needed, it asks here and then carries on.", null, body);
  let active = true;
  const draw = (j) => {
    active = j.status === "running" || j.status === "waiting_input";
    // the question card is only rebuilt when the question changes, so typing and pasting are never interrupted
    if (!j.prompt) promptBox.replaceChildren(); else if (promptBox.dataset.pid !== j.prompt.id) { promptBox.dataset.pid = j.prompt.id; promptBox.replaceChildren(promptCard(j)); }
    top.replaceChildren(...[
      h("div", { class: "card" }, h("div", { class: "row", style: "align-items:center" }, h("h2", { style: "margin:0" }, "Status: ", badge(j.status)), active ? h("div", { class: "fix" }, h("button", { onclick: () => guard(async () => { await api(`/api/jobs/${id}/cancel`, { method: "POST", json: {} }); }) }, "Cancel")) : null),
        j.progress ? [h("div", { class: "meter" }, h("div", { class: "l" }, badge("running", cap(j.progress.unit || "targets"))), h("div", { class: "t" }, h("i", { style: `width:${Math.min(100, Math.round(j.progress.done * 100 / Math.max(1, j.progress.total)))}%` })), h("div", { class: "v" }, `${j.progress.done}/${j.progress.total}`)),
          h("p", { class: "help", style: "margin:4px 0 10px" }, `${j.progress.done} of ${j.progress.total} ${j.progress.unit || "targets"}${j.progress.findings != null ? ` · ${j.progress.findings} finding(s) so far` : ""}. Results are ingested batch by batch, so Assets, Findings and Coverage update while it runs.`)] : null,
        j.steps.map((s) => h("div", { class: "step" }, badge(s.status), h("div", {}, h("b", {}, s.label), s.detail ? h("div", { class: "muted small" }, s.detail) : null),
          s.status === "failed" && /report/i.test(s.label) ? h("div", { class: "fix noprint", style: "margin-top:4px" }, h("button", { onclick: async () => { if (await retryLLM("Retrying the report")) fetchOnce(); } }, "Retry now")) : null))),
      ].filter(Boolean));
    rest.replaceChildren(...[
      j.report ? h("div", { class: "card" }, h("h2", {}, "Plain-language report"), h("p", { class: "help" }, `Written by ${j.report.model} (${j.report.provider}). Sent: ${j.report.sent}. It rewrites the findings; it is not an assessment.`), md(j.report.text), h("p", {}, h("button", { onclick: () => navigator.clipboard.writeText(j.report.text).then(() => toast("Copied")) }, "Copy"), " ", h("button", { onclick: async () => { if (await retryLLM("Rewriting the report")) fetchOnce(); } }, "Write a better one"))) : null,
      !active ? h("div", { class: "card" }, h("p", {}, j.status === "done" ? "Finished. Anything skipped or failed stays visible as a gap." : "Stopped."), h("a", { href: "#/assets" }, "Assets"), " · ", h("a", { href: "#/findings" }, "Findings"), " · ", h("a", { href: "#/coverage" }, "Coverage")) : null].filter(Boolean));
    logCard.style.display = j.log.length ? "" : "none";   // in place: open state and selection are untouched
    logPre.textContent = j.log.join("\n");
  };
  // live updates come from the SSE stream; the fetch covers the first paint and jobs that left the recent list (history)
  const fetchOnce = () => guard(async () => draw(await api("/api/jobs/" + id)));
  const off = jobFeed.subscribe((snap) => { const j = (snap.jobs || []).find((x) => x.id === id); if (j) draw(j); });
  poller = setInterval(() => { if (!jobFeed.connected()) fetchOnce(); }, 5000);   // fallback only while the stream is down
  window.addEventListener("hashchange", off, { once: true });                     // leaving the page unsubscribes (poller is cleared by page())
  await fetchOnce();
}
function fieldInput(f) {
  if (f.options && f.options.length) return h("select", {}, f.options.map((o) => h("option", { value: o, selected: o === (f.default || f.options[0]) }, o)));
  if (f.multiline) return h("textarea", { rows: 6, autocomplete: "off", spellcheck: "false", class: "mono" + (f.secret ? " mask" : ""), placeholder: f.help || "" });
  return h("input", { type: f.secret ? "password" : "text", autocomplete: "off", value: f.default || "", placeholder: f.help || "" });
}
const fieldRow = (f, i) => [h("label", {}, f.label, f.required === false ? h("small", {}, " (optional)") : null), i, f.help && (f.default || (f.options || []).length) ? h("div", { class: "help" }, f.help) : null];
function hostRows(hosts) {
  const row = (x) => h("div", { class: "step" }, h("div", {}, h("b", {}, x.address), " ", badge(x.kind === "private" ? "internal" : x.kind === "public" ? "external" : "unknown", x.kind || "name"),
    x.origin ? " " + badge("cdn", "origin") : null), x.hostnames && x.hostnames.length ? h("div", { class: "muted small" }, "hostnames: " + x.hostnames.join(", ")) : null);
  if (hosts.length <= 8) return h("div", {}, hosts.map(row));
  return h("details", {}, h("summary", {}, `${hosts.length} hosts`), h("div", {}, hosts.map(row)));   // collapsed when long, so the card stays readable
}
function promptCard(j) {
  const p = j.prompt, inputs = {};
  const save = h("input", { type: "checkbox", checked: true }), conf = h("input", { type: "checkbox" });
  const answer = (extra) => guard(async () => { await api(`/api/jobs/${j.id}/answer`, { method: "POST", json: { prompt_id: p.id, ...extra } }); });
  const fields = (p.fields || []).map((f) => { const i = fieldInput(f); inputs[f.name] = i; return fieldRow(f, i); });   // 'choice' prompts have no fields
  const collect = () => Object.fromEntries(Object.entries(inputs).map(([k, i]) => [k, i.value]));
  if (inputs.authorized_by && lastAuth) inputs.authorized_by.value = lastAuth;
  const head = [h("h2", {}, p.title), p.error ? h("div", { class: "note err" }, p.error) : null, h("p", {}, p.why), p.hosts ? hostRows(p.hosts) : null];
  if (p.type === "choice") {
    return h("div", { class: "card", "data-prompt": p.id, style: "border-color:var(--acc)" }, ...head,
      h("div", { class: "row", style: "margin-top:10px" }, h("div", { class: "fix" }, (p.options || []).map((o, i) => h("button", { class: i === 0 ? "pri" : "", onclick: () => answer({ choice: o.id }) }, o.label)))));
  }
  return h("div", { class: "card", "data-prompt": p.id, style: "border-color:var(--acc)" }, ...head,
    p.targets ? h("p", { class: "small" }, h("b", {}, "Targets: "), p.targets) : null, fields,
    p.type === "credentials" && p.no_store ? h("p", { class: "help" }, "These values are used once, in memory, and are not stored.") : p.type === "credentials" ? h("label", { class: "inl" }, save, "Store this encrypted so I don't ask again (you can replace or delete it in Connections)") : p.confirm_label ? h("label", { class: "inl" }, conf, p.confirm_label) : null,
    h("div", { class: "row", style: "margin-top:10px" }, h("div", { class: "fix" }, h("button", { class: "pri", onclick: () => answer({ values: collect(), save: save.checked, confirm: conf.checked }) }, "Continue"), " ", p.can_skip ? h("button", { onclick: () => answer({ skip: true }) }, "Skip this step") : null)));
}

// ------------------------------------------------------------------------------------------------------------ login (multi-user mode)
async function loginView() {
  const st = await api("/api/auth/state");
  const body = h("div", { class: "card", style: "max-width:420px;margin:60px auto" });
  if (st.mode === "local") {                                   // single-user hub: the printed URL token is the login
    body.replaceChildren(h("h2", {}, "Single-user hub"), h("p", { class: "muted" }, "This hub has no user accounts. Open the URL printed by `pqc-atlas serve` - it contains the access token."));
    page("Login", "", null, body);
    return;
  }
  const err = h("div", { class: "note err", style: "display:none" });
  const user = h("input", { type: "text", placeholder: "Username", autocomplete: "username" });
  const pass = h("input", { type: "password", placeholder: "Password", autocomplete: "current-password" });
  const show = (title, why, btn, act) => {
    body.replaceChildren(h("h2", {}, title), why, err, h("label", {}, "Username"), user, h("label", {}, "Password"), pass,
      h("p", { style: "margin-top:14px" }, h("button", { class: "pri", onclick: act }, btn)));
  };
  const submit = async (kind) => {
    err.style.display = "none";
    if (!user.value.trim() || !pass.value) return err.replaceChildren("Fill in both fields.") || (err.style.display = "");
    try {
      const json = { username: user.value.trim(), password: pass.value };
      if (kind === "bootstrap") json.setup = new URLSearchParams(location.search).get("setup") || "";
      await api("/api/auth/" + kind, { method: "POST", json });
      location.hash = "#/";
      location.reload();                                        // fresh state under the new session
    } catch (e) { err.replaceChildren(e.message || String(e)); err.style.display = ""; }
  };
  if (st.needs_bootstrap) {
    show("Create the administrator", h("p", { class: "muted" }, "First run of this hub. This link works once; afterwards everyone logs in here."), "Create account and open", () => submit("bootstrap"));
  } else {
    show("Log in", h("p", { class: "muted" }, "Each user sees only their own assets, findings and runs."), "Log in", () => submit("login"));
  }
  page("Log in", "", null, body);
}

// ------------------------------------------------------------------------------------------------------------ overview
async function overview() {
  const holder = h("div", {});                       // the dashboard refreshes in place while runs ingest results
  const refresh = async () => {
    const d = await api("/api/summary"), conns = (await api("/api/credentials")).credentials, hist = (await api("/api/jobs/history")).jobs.slice(0, 5);
    const cov = d.coverage, open = Object.values(d.open_by_priority).reduce((a, b) => a + b, 0), notAss = (cov.not_assessed || 0) + (cov.inaccessible || 0) + (cov.unknown || 0);
    const next = [];
    if (!d.assets_total) next.push(["Add your first assets", "Upload files, paste a list, or connect a source.", h("button", { class: "pri", onclick: () => go("#/add") }, "Add assets")]);
    const gapN = notAss + (cov.partially_assessed || 0);
    if (gapN) next.push([`${gapN} asset${gapN > 1 ? "s are" : " is"} not fully checked`, "Open them to see what is missing and how to close it.", h("button", { onclick: () => go("#/assets?coverage=gaps") }, "Review")]);
    if (!conns.length) next.push(["Connect a CDN account", "Read-only keys, stored encrypted, to see what you can't probe from outside.", h("button", { onclick: () => go("#/connections") }, "Connect")]);
    if ((d.open_by_priority.P1 || 0) + (d.open_by_priority.P0 || 0)) next.push([`${(d.open_by_priority.P0 || 0) + (d.open_by_priority.P1 || 0)} high-priority finding${(d.open_by_priority.P0 || 0) + (d.open_by_priority.P1 || 0) > 1 ? "s" : ""}`, "Start with these.", h("button", { onclick: () => go("#/findings?priority=P0,P1") }, "Open")]);
    if (d.hndl_unknown_needs_context) next.push([`${d.hndl_unknown_needs_context} finding${d.hndl_unknown_needs_context > 1 ? "s need" : " needs"} data context`, "Confidentiality lifetime is unknown, so the priority is deliberately held at P3. Record retention and sensitivity to refine it.", h("button", { onclick: () => go("#/findings?track=quantum_migration") }, "Review")]);
    if (d.unassigned_open_findings) next.push([`${d.unassigned_open_findings} open finding${d.unassigned_open_findings > 1 ? "s have" : " has"} no owner`, "Assign them so they get fixed.", h("button", { onclick: () => go("#/findings") }, "Assign")]);
    fill(holder,
      h("div", { class: "tiles" }, [[d.assets_top_level, "Assets"], [d.open_risks || 0, "Risks"], [d.open_observations || 0, "Observations"], [cov.assessed || 0, "Fully assessed"], [notAss + (cov.partially_assessed || 0), "Not fully assessed"], [d.hndl_unknown_needs_context || 0, "Needs context"]].map(([n, l]) => h("div", { class: "tile" }, h("b", {}, n), h("span", {}, l)))),
      next.length ? h("div", { class: "card" }, h("h2", {}, "What to do next"), next.slice(0, 4).map(([t, s, b]) => h("div", { class: "step" }, h("div", {}, h("b", {}, t), h("div", { class: "muted small" }, s)), b))) : null,
      hist.length ? h("div", { class: "card" }, h("h2", {}, "Recent assessments"), hist.map((j) => { const bad = (j.steps || []).filter((x) => x.status === "failed" || x.status === "skipped"); return h("div", { class: "step" }, h("div", {}, h("a", { href: "#/job/" + j.id }, fmtT(j.created)), bad.length ? h("div", { class: "muted small" }, bad.map((x) => `${x.label}: ${cap(x.status)}${x.detail ? " — " + x.detail : ""}`).join(" · ")) : null), badge(j.status)); })) : null,
      h("div", { class: "two" }, h("div", { class: "card" }, h("h2", {}, "Open findings by priority"), meters(d.open_by_priority, ["P0", "P1", "P2", "P3", "P4"])), h("div", { class: "card" }, h("h2", {}, "How much was actually checked"), meters(cov, ["assessed", "partially_assessed", "not_assessed", "inaccessible", "unknown"]))));
  };
  page("Overview", "Where your cryptography stands, how much of it was actually checked, and what to do next. Updates live while assessments run.", addBtn(), holder);
  keepLive(() => guard(refresh));
  await refresh();
}

// ------------------------------------------------------------------------------------------------------------ add assets
let lastAuth = "";
let addTab = "ip";
async function addView() {
  const props = await api("/api/proposals");
  try { window.__groupsCache = (await api("/api/groups")).groups; } catch (e) { window.__groupsCache = []; }
  const body = h("div", {}), tabs = h("div", { class: "tabs" });
  const T = [["ip", "IP and port", () => hostsTab("ip")], ["domain", "Domain", () => hostsTab("domain")], ["ssh", "SSH", () => hostsTab("ssh")], ["cdn", "CDN", cdnTab]];
  const draw = () => { tabs.replaceChildren(...T.map(([k, l]) => h("button", { class: addTab === k ? "on" : "", onclick: () => { addTab = k; draw(); } }, l))); body.replaceChildren(T.find((t) => t[0] === addTab)[2]()); };
  page("Add assets", "Everything you add keeps its source. Added assets stay not assessed until you assess them.", null,
    props.pending.length ? h("div", {}, h("h2", {}, "Waiting for your confirmation"), props.pending.map((p) => proposalCard(p))) : null, tabs, body,
    null);
  draw();
}

function hostsTab(kind) {
  const L = { ip: ["IP addresses", "One per line. Ranges (10.0.0.0/24), host:port (172.16.0.5:8000) and URLs (https://172.16.0.5:8000/x) work too.", "192.0.2.10\n192.0.2.11:8443\n198.51.100.0/24"], domain: ["Domains", "One per line, for example example.com.", "example.com\napi.example.com"], ssh: ["SSH servers", "One host name or IP per line.", "192.0.2.10\nserver.example.com"] }[kind];
  const ta = h("textarea", { rows: 6, placeholder: L[2] }), ports = h("input", { type: "text", placeholder: kind === "ssh" ? "22" : "443, 8443", value: kind === "ssh" ? "22" : "" }), out = h("div", {});
  const groups = (window.__groupsCache || []);
  const grp = h("input", { type: "text", list: "gl", placeholder: "Group (leave empty for Ungrouped)" });
  const grpList = h("datalist", { id: "gl" }, groups.map((g) => h("option", { value: g.name })));
  const sub = kind === "domain" ? h("input", { type: "checkbox" }) : null;
  const go1 = () => guard(async () => {
    const pp = ports.value.replace(/\s+/g, "");
    let names = ta.value.split(/\n/).map((x) => x.trim()).filter(Boolean), notes = [];
    if (sub && sub.checked) {
      for (const d of [...names]) {
        // the lookup is a background run (crt.sh can take up to 30 s): wait for it here with a live note
        try {
          const r = await api("/api/subdomains", { method: "POST", json: { domain: d } });
          let got = null;
          for (let i = 0; i < 200; i++) {
            const j = await api("/api/jobs/" + r.job_id);
            if (!["running", "waiting_input"].includes(j.status)) { got = j; break; }
            await new Promise((res) => setTimeout(res, 300));
          }
          const found = (got && got.result && got.result.names) || [];
          names.push(...found); notes.push(`${d}: ${found.length} subdomain${found.length === 1 ? "" : "s"} found`);
        } catch (e) { notes.push(`${d}: ${e.message || e}`); }
      }
    }
    names = [...new Set(names)];
    if (!names.length) return toast("Enter at least one value", true);
    const text = names.map((n) => (pp && !/:\d/.test(n) && !/^https?:\/\//i.test(n) ? `${n}:${pp}` : n)).join("\n");   // URLs and explicit ports are left alone: the backend reads the port from the text
    const r = await api("/api/assets/bulk-text", { method: "POST", json: { text, group: grp.value.trim() } });
    ta.value = "";
    watchJobInline(r.job_id, out, (done) => out.replaceChildren(h("div", { class: "note ok" }, done + ".", " ", h("button", { onclick: () => go("#/assets") }, "Go to Assets"),
      " ", kind === "ssh" ? h("span", { class: "help" }, "Choose Assess there, with SSH ticked, to log in.") : h("span", { class: "help" }, "Choose Assess there to probe them."))));
    if (notes.length) out.append(h("div", { class: "note" }, notes.join(" · "), sub ? h("div", { class: "help" }, "Subdomains come from public certificate logs, so only names that ever had a logged certificate appear. The list is never complete.") : null));
  });
  return h("div", { class: "card" }, h("label", {}, L[0], h("br"), h("small", {}, L[1])), ta,
    h("label", {}, kind === "ssh" ? "SSH port" : "Ports ", h("small", {}, kind === "ssh" ? " (default 22)" : " (optional: with none, 443 is used when you assess)")), ports,
    grpList,
    h("label", {}, "Group ", h("small", {}, " (choose or type a new name; empty = Ungrouped)")), grp,
    sub ? h("label", { class: "inl" }, sub, h("span", {}, "Also add subdomains", h("div", { class: "help" }, "Looked up from public certificate logs. Nothing is sent to your domain."))) : null,
    kind === "ssh" ? h("p", { class: "help" }, "The login (username and password or key) is asked for when you assess, and is never stored unless you choose to.") : null,
    h("p", {}, h("button", { class: "pri", onclick: go1 }, "Add")), out);
}
function cdnTab() {
  const out = h("div", {}), sel = h("select", {}, [["arvancloud", "ArvanCloud"], ["cloudflare", "Cloudflare"], ["sotoon", "Sotoon"]].map(([v, l]) => h("option", { value: v }, l)));
  const draw = () => guard(async () => {
    const c = await api("/api/connectors"), k = c.connectors.find((x) => x.kind === sel.value), have = c.credentials.find((x) => x.kind === sel.value);
    out.replaceChildren(h("p", { class: "muted" }, k.description),
      k.live ? h("div", { class: "fix" }, have ? [h("button", { class: "pri", onclick: () => startJob({ connectors: [k.kind] }) }, "Fetch now"), h("button", { onclick: () => connectDialog(k, have) }, "Replace key")] : h("button", { class: "pri", onclick: () => connectDialog(k, null) }, "Connect with an API key"))
        : [h("p", {}, "There is no public API documentation to build a live connection from, so upload the zone export instead."), uploadTab()]);
  });
  sel.addEventListener("change", draw); draw();
  return h("div", { class: "card" }, h("label", {}, "CDN provider"), sel, out);
}
function uploadTab() {
  const out = h("div", {}), inp = h("input", { type: "file", multiple: true, style: "display:none" });
  const send = async (files) => { for (const f of files) await guard(async () => { out.prepend(proposalCard(await api("/api/upload", { method: "POST", raw: f, filename: f.name }))); }); };
  const dz = h("div", { class: "drop", onclick: () => inp.click() }, h("b", {}, "Drop files here, or click to choose"), h("div", { style: "margin-top:6px" }, "Host lists, CSV inventories, certificates, server and firewall configs, CDN and cloud exports, SBOMs, Kubernetes output, archives."));
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("over"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("over"));
  dz.addEventListener("drop", (e) => { e.preventDefault(); dz.classList.remove("over"); send([...e.dataTransfer.files]); });
  inp.addEventListener("change", () => { send([...inp.files]); inp.value = ""; });
  return h("div", {}, dz, inp, h("div", { style: "margin-top:16px" }, out));
}
function proposalCard(p) {
  const box = h("div", { class: "card" }), chosen = p.candidates.find((c) => c.id === p.chosen);
  const run = (choice, type) => guard(async () => {
    // the import runs as a background job (an archive can take a while to analyse): the card shows progress
    box.replaceChildren(head, h("div", { class: "note ok" }, "Importing… the upload is being analysed in the background."));
    const r = await api(`/api/proposals/${p.id}/confirm`, { method: "POST", json: { choice, type } });
    const j = await waitJob(r.job_id);
    if (j.status !== "done") return box.replaceChildren(head, h("div", { class: "note err" }, (j.steps[0] && j.steps[0].detail) || "The import failed; open the run for the reason."));
    const res = (j.result && j.result.result) || {}, n = res.assets ?? res.declared;
    box.replaceChildren(h("b", {}, p.artifact.filename), h("div", { class: "note ok" }, res.note || `Imported${n != null ? ": " + n + " asset" + (n === 1 ? "" : "s") : ""}${res.findings != null ? ", " + res.findings + " finding" + (res.findings === 1 ? "" : "s") : ""}.`), h("a", { href: "#/assets" }, "View assets"), " · ", h("a", { href: "#/findings" }, "View findings"));
  });
  const head = h("div", {}, h("b", {}, p.artifact.filename), " ", h("span", { class: "muted small" }, `${(p.artifact.size / 1024).toFixed(1)} KB`));
  if (p.needs_confirmation) {
    let sel = null;
    box.append(head, h("div", { class: "note warn" }, p.question?.text || "Please confirm what this is."), (p.question?.options || []).map((o) => h("label", { class: "inl" }, h("input", { type: "radio", name: "q" + p.id, onchange: () => (sel = o.id) }), h("span", {}, o.label, o.hint ? h("div", { class: "help" }, o.hint) : null))), p.extra?.error ? h("div", { class: "note err" }, p.extra.error) : null,
      h("button", { class: "pri", onclick: () => (sel ? run(sel) : toast("Choose one option", true)) }, "Confirm and import"));
  } else {
    const types = ["", "web_server", "load_balancer", "reverse_proxy", "api_gateway", "waf", "firewall", "vpn_gateway", "router", "switch", "server", "database", "certificate", "config_file"];
    const ty = h("select", {}, types.map((t) => h("option", { value: t }, t ? "Change type to " + cap(t).toLowerCase() : "Type: " + cap(chosen.wtype || "detected automatically"))));
    box.append(head, h("p", {}, "Looks like: ", h("b", {}, chosen.label), " ", badge(chosen.conf >= 0.9 ? "confirmed" : "inferred", Math.round(chosen.conf * 100) + "% sure")), h("div", { class: "help" }, chosen.reason),
      h("div", { class: "row", style: "margin-top:12px" }, ty, h("div", { class: "fix" }, h("button", { class: "pri", onclick: () => run(chosen.id, ty.value) }, "Import"), " ", h("button", { onclick: () => run("ignore") }, "Keep as evidence only"))));
  }
  return box;
}
function watchJobInline(id, out, after) {
  // Live progress for a background run shown right where the user is (an add box, not the run page): a bar that
  // moves after every batch and the final line when it ends. Updates arrive over the SSE stream, not by polling.
  const bar = h("i", { style: "width:0%" }), val = h("span", { class: "v" }, "0%");
  const txt = h("div", {}, "Starting…");
  out.replaceChildren(h("div", { class: "note ok" }, txt, h("div", { class: "meter" }, h("div", { class: "t" }, bar), val),
    h("div", { style: "margin-top:6px" }, h("button", { onclick: () => go("#/job/" + id) }, "Open the run"))));
  let off = null;
  const draw = (j) => {
    const p = j.progress, pct = p ? Math.round((p.done * 100) / Math.max(1, p.total)) : (j.status === "done" ? 100 : 0);
    bar.style.width = pct + "%";
    val.textContent = pct + "%";
    if (p) txt.textContent = `${p.done} of ${p.total} ${p.unit || "targets"} so far`;
    if (j.status === "done") { (after || (() => {}))((j.steps[0] && j.steps[0].detail) || "Finished."); if (off) off(); }
    else if (j.status !== "running" && j.status !== "waiting_input") { txt.textContent = j.status === "cancelled" ? "Stopped." : "Failed: open the job for the reason."; if (off) off(); }
  };
  off = jobFeed.subscribe((snap) => { const j = (snap.jobs || []).find((x) => x.id === id); if (j) draw(j); });
  window.addEventListener("hashchange", off, { once: true });
  api("/api/jobs/" + id).then(draw).catch(() => {});               // first paint before the first SSE push arrives
}
function pasteTab() {
  const ta = h("textarea", { rows: 9, placeholder: "example.com\nwww.example.com\n192.0.2.10\n192.0.2.0/24\nhttps://api.example.com/v1\nexample.com:443,8443" }), out = h("div", {});
  return h("div", { class: "card" }, h("label", {}, "One host, domain, IP, range or URL per line", h("br"), h("small", {}, "The type is worked out from each value. Add ports after a colon (example.com:443,8443): the same host with several ports stays one asset.")), ta,
    h("p", {}, h("button", { class: "pri", onclick: () => guard(async () => { const r = await api("/api/assets/bulk-text", { method: "POST", json: { text: ta.value } }); ta.value = ""; watchJobInline(r.job_id, out, (done) => out.replaceChildren(h("div", { class: "note ok" }, done + ".", " ", h("button", { onclick: () => go("#/assets") }, "Go to Assets")))); }) }, "Add")), out);
}
function oneTab() {
  const f = { name: h("input", { type: "text" }), type: h("select", {}, h("option", { value: "" }, "Work it out from the name")), owner: h("input", { type: "text" }), team: h("input", { type: "text" }), crit: h("select", {}, ["", "low", "medium", "high", "critical"].map((x) => h("option", { value: x }, x ? cap(x) : "Not set"))), ports: h("input", { type: "text", placeholder: "443, 8443" }) };
  api("/api/types").then((r) => r.types.forEach((t) => f.type.append(h("option", { value: t.id }, `${t.label}`))));
  const out = h("div", {});
  return h("div", { class: "card" }, h("label", {}, "Name or address"), f.name, h("label", {}, "Type"), f.type, h("label", {}, "Ports ", h("small", {}, "(optional, for hosts and IPs: 443, 8443)")), f.ports, h("div", { class: "row" }, h("div", {}, h("label", {}, "Owner"), f.owner), h("div", {}, h("label", {}, "Team"), f.team), h("div", {}, h("label", {}, "Business criticality"), f.crit)),
    h("p", {}, h("button", { class: "pri", onclick: () => guard(async () => { const r = await api("/api/assets", { method: "POST", json: { name: f.name.value, type: f.type.value, owner: f.owner.value, team: f.team.value, criticality: f.crit.value, attrs: f.ports.value.trim() ? { ports: f.ports.value } : {} } }); out.replaceChildren(h("div", { class: "note ok" }, `Added as ${cap(r.type).toLowerCase()}${r.ports ? " with ports " + r.ports : ""} (${r.classification}: ${r.reason}). `, h("a", { href: "#/asset/" + enc(r.id) }, "Open")), needsCard(r.needs, SCANNABLE.has(r.type) ? "Next: select it under Assets and choose Assess." : "")); f.name.value = ""; f.ports.value = ""; }) }, "Add asset")), out);
}

// ------------------------------------------------------------------------------------------------------------ assets
function needsCard(needs, extra) {
  if (!needs || !needs.length) return extra ? h("div", { class: "note" }, extra) : null;
  const slot = h("div", {});
  return h("div", { class: "note warn" }, h("b", {}, "Nothing can be assessed yet. This asset needs data:"),
    h("ul", { class: "tight" }, needs.map((n) => h("li", {}, n.text, " ", n.to === "connections" ? h("a", { href: "#/connections" }, "Connect") : h("a", { href: "#", onclick: (e) => { e.preventDefault(); slot.replaceChildren(uploadTab()); } }, "Upload here")))), slot, extra ? h("div", {}, extra) : null);
}
const COV = ["assessed", "partially_assessed", "not_assessed", "inaccessible", "unknown"];
async function inventoryView() {
  const pre = Object.fromEntries(new URLSearchParams((location.hash.split("?")[1] || "")));
  const types = (await api("/api/types")).types.filter((t) => t.assets);
  const cdnProviders = (await api("/api/cdn-ranges")).providers || [];   // the filter select; empty when no ranges are stored
  const groups = (await api("/api/groups")).groups;
  const f = { q: h("input", { type: "text", placeholder: "Search assets" }), type: h("select", {}, h("option", { value: "" }, "All types"), types.map((t) => h("option", { value: t.id }, `${t.label} (${t.assets})`))),
              grp: h("select", {}, h("option", { value: "" }, "Any group"), groups.map((g) => h("option", { value: g.name, selected: pre.group === g.name }, `${g.name} (${g.asset_count})`))),
              cov: h("select", {}, h("option", { value: "" }, "Any coverage"), h("option", { value: "gaps", selected: pre.coverage === "gaps" }, "Not fully checked"), COV.map((c) => h("option", { value: c, selected: pre.coverage === c }, cap(c)))),
              cdn: h("select", {}, h("option", { value: "" }, "Any CDN"), cdnProviders.map((p) => h("option", { value: p, selected: pre.cdn === p }, "behind " + p))) };
  const holder = h("div", {}), selbar = h("div", {}), picked = new Map(); let last = []; let offset = 0;
  const kids = h("input", { type: "checkbox" });
  const selAll = h("input", { type: "checkbox", title: "Select ALL matching assets, on every page", onclick: () => guard(async () => {
    if (!selAll.checked) { picked.clear(); drawSel(); load(); return; }
    // select-all means ALL of them: fetch every page that matches the current filters (the box stays checked)
    let off = 0, batch;
    do {
      batch = (await api("/api/assets?" + qs({ q: f.q.value, type: f.type.value, coverage: f.cov.value, cdn: f.cdn.value, children: kids.checked ? "1" : "", limit: 2000, offset: off }))).items;
      batch.forEach((a) => picked.set(a.id, a));
      off += 2000;
    } while (batch.length === 2000);
    drawSel(); load();
  }) });
  const moveTo = h("input", { type: "text", list: "gl2", placeholder: "Move to group (empty = Ungrouped)", style: "width:220px;margin:0 .5rem 0 0" });
  const gl2 = h("datalist", { id: "gl2" }, groups.map((g) => h("option", { value: g.name })));
  const drawSel = () => selbar.replaceChildren(...(picked.size ? [gl2, h("div", { class: "sel" }, h("b", {}, `${picked.size} selected`), moveTo,
    h("button", { class: "pri", onclick: () => guard(async () => { await api("/api/groups/assign", { method: "POST", json: { asset_ids: [...picked.keys()], group: moveTo.value.trim() } }); toast("Moved to group"); picked.clear(); load(); }) }, "Move to group"),
    h("button", { class: "pri", onclick: () => assessDialog([...picked.values()]) }, "Assess…"),
    h("button", { class: "dng", onclick: () => guard(async () => { if (!confirm(`Delete ${picked.size} asset${picked.size > 1 ? "s" : ""}, their ports and findings? This cannot be undone.`)) return; const r = await api("/api/assets/bulk-delete", { method: "POST", json: { ids: [...picked.keys()] } }); const j = await waitJob(r.job_id); if (j.status !== "done") return toast("Delete failed: open the run for the reason", true); toast((j.result && j.result.deleted) + " deleted"); picked.clear(); load(); }) }, "Delete…"),
    h("button", { onclick: () => { picked.clear(); load(); } }, "Clear"))] : []));
  const load = () => guard(async () => {
    const d = await api("/api/assets?" + qs({ q: f.q.value, type: f.type.value, coverage: f.cov.value, cdn: f.cdn.value, group: f.grp.value, children: kids.checked ? "1" : "", limit: 10, offset })); last = d.items;
    holder.replaceChildren(table([selAll, "Name", "Type", "Group", "Coverage", "Open findings", "Owner", ""], d.items.map((a) => ({ id: a.id, cells: [h("input", { type: "checkbox", checked: picked.has(a.id), onclick: (e) => { e.stopPropagation(); e.target.checked ? picked.set(a.id, a) : picked.delete(a.id); drawSel(); } }),
      h("span", {}, a.name, a.ports ? h("small", { class: "muted" }, " : " + a.ports) : null, a.children ? h("small", { class: "muted" }, ` · ${a.children} service${a.children > 1 ? "s" : ""}`) : null,
        (a.cdn || []).map((p) => badge("cdn", "behind " + p))), cap(a.type), a.group_name || "Ungrouped", badge(a.coverage), a.open_findings || "—", a.owner || "—",
      h("span", { class: "noprint" }, SCANNABLE.has(a.type) ? h("button", { class: "lnk", onclick: (e) => { e.stopPropagation(); assessDialog([a]); } },
        a.coverage === "assessed" ? "Re-assess" : "Assess…") : null)] })), (r) => go("#/asset/" + enc(r.id))),
      pager(d.total, offset, 10, (o) => { offset = o; load(); }));
    selAll.checked = last.length > 0 && last.every((a) => picked.has(a.id));
    selAll.indeterminate = !selAll.checked && last.some((a) => picked.has(a.id));
    drawSel();
  });
  [f.q].forEach((e) => e.addEventListener("input", () => { offset = 0; load(); })); [f.type, f.cov, f.cdn, f.grp, kids].forEach((e) => e.addEventListener("change", () => { offset = 0; load(); }));
  page("Assets", "Everything discovered or declared, with how much of it was actually checked.", addBtn(),
    h("div", { class: "bar" }, f.q, f.type, f.cov, f.cdn, f.grp, h("label", { class: "inl", style: "margin:0" }, kids, "Show ports and sub-items"), h("span", { class: "sp" })),
    selbar, holder);
  keepLive(load);                 // the table refreshes as batches land; filters, page and selection are kept
  load();
}
async function assetView(id) {
  const types = (await api("/api/types")).types, reload = () => assetView(id);
  // Live: the ownership form (inputs the user may be typing into) is built ONCE; only the data cards refresh in
  // place when a run ingests results, so watching an asset get assessed never resets what the user opened or typed.
  const dyn = h("div", {});                       // refreshed data cards (coverage, findings, gaps, checked, children)
  const form = h("div", {});                      // built once: type/ownership/fields (user state must survive)
  const buildForm = (a) => {
    const sel = h("select", { onchange: (e) => guard(async () => { await api("/api/assets/" + enc(id), { method: "PATCH", json: { type: e.target.value } }); toast("Type changed"); reload(); }) }, types.map((t) => h("option", { value: t.id, selected: t.id === a.type }, t.label)));
    const m = { owner: h("input", { type: "text", value: a.owner || "" }), team: h("input", { type: "text", value: a.team || "" }), criticality: h("select", {}, ["", "low", "medium", "high", "critical"].map((x) => h("option", { value: x, selected: x === (a.criticality || "") }, x ? cap(x) : "Not set"))), exposure: h("select", {}, ["unknown", "external", "internal"].map((x) => h("option", { value: x, selected: x === a.exposure }, cap(x)))) };
    const fields = a.fields.map((fv) => { const inp = h("input", { type: "text", value: fv.value == null ? "" : typeof fv.value === "object" ? JSON.stringify(fv.value) : fv.value }); const setf = (state) => guard(async () => { await api("/api/assets/" + enc(id), { method: "PATCH", json: { fields: { [fv.name]: { value: state === "not_applicable" ? null : inp.value, state } } } }); toast("Saved"); reload(); }); return { cells: [fv.label || cap(fv.name), badge(fv.state), inp, h("span", { class: "noprint" }, h("button", { class: "lnk", onclick: () => setf("confirmed") }, "Confirm"), h("button", { class: "lnk", onclick: () => setf("not_applicable") }, "Not applicable"))] }; });
    form.replaceChildren(h("div", { class: "row" }, h("div", {}, h("label", {}, "Type"), sel), h("div", {}, h("label", {}, "Owner"), m.owner), h("div", {}, h("label", {}, "Team"), m.team), h("div", {}, h("label", {}, "Criticality"), m.criticality), h("div", {}, h("label", {}, "Exposure"), m.exposure)),
      h("p", {}, h("button", { class: "pri", onclick: () => guard(async () => { await api("/api/assets/" + enc(id), { method: "PATCH", json: { owner: m.owner.value, team: m.team.value, criticality: m.criticality.value, exposure: m.exposure.value } }); toast("Saved"); }) }, "Save")),
      h("h3", {}, "Fields (confirmed, inferred, missing or not applicable)"), table(["Field", "State", "Value", ""], fields));
  };
  const buildDyn = (a) => {
    const open = a.findings.filter((f) => ["open", "triaged", "in_progress"].includes(f.status));
    const gaps = a.visibility_gaps || [], missing = a.coverage_detail.missing_methods || [], probs = a.coverage_records.filter((c) => c.result !== "success");
    const fixes = [...new Map([...missing, ...probs.map((p) => p.method)].map((mth) => [remedy(mth).text, remedy(mth)])).values()];
    fill(dyn, needsCard(a.needs),
      a.dns_only_pending && a.dns_only_pending.length ? h("div", { class: "card" }, h("h2", {}, "Hosts behind this zone that are not assets yet"),
        h("p", { class: "muted" }, `${a.dns_only_pending.length} DNS-only host${a.dns_only_pending.length === 1 ? "" : "s"} that ${a.dns_only_pending.length === 1 ? "is" : "are"} not behind the CDN. Private addresses are normal scan targets when this machine can route to them (for example over a VPN).`),
        h("p", {}, h("button", { class: "pri", onclick: () => guard(async () => { const r = await api(`/api/assets/${enc(id)}/add-dns-only`, { method: "POST", json: {} }); if (r.job_id) { toast("Opened the run: answer the questions there"); go("#/job/" + r.job_id); } else { toast("Nothing to add"); buildDyn(await api("/api/assets/" + enc(id))); } }) }, `Add the ${a.dns_only_pending.length} DNS-only host${a.dns_only_pending.length === 1 ? "" : "s"} as assets`),
          " ", h("span", { class: "help" }, "You choose the ports and whether to scan them."))) : null,
      h("div", { class: "card" }, h("div", { class: "row", style: "align-items:center" }, h("div", {}, "Coverage ", badge(a.coverage_status)), h("div", {}, `${open.length} open finding${open.length === 1 ? "" : "s"}`), h("div", {}, "Last assessed ", fmtT(a.last_assessed))), h("p", { class: "muted", style: "margin-bottom:0" }, a.statement)),
      fixes.length ? h("div", { class: "card" }, h("h2", {}, "To check more of this asset"), fixes.map((r) => h("div", { class: "step" }, h("div", {}, r.text), r.act === "route" ? h("button", { onclick: () => go(r.to) }, "Go") : r.act === "assess" ? h("button", { onclick: () => assessDialog([a]) }, "Assess…") : null))) : null,
      trackedDetails("asset:" + id, "children", !!a.children?.length, h("summary", {}, `Ports and sub-items (${(a.children || []).length})`), h("div", {}, table(["Name", "Type", "Coverage"], (a.children || []).map((c) => ({ id: c.id, cells: [c.name, cap(c.type), badge(c.coverage)] })), (r) => go("#/asset/" + enc(r.id))))),
      trackedDetails("asset:" + id, "findings", true, h("summary", {}, `Findings (${a.findings.length})`, a.findings.length ? h("a", { href: "#/findings?asset=" + enc(id), style: "margin-left:12px;font-weight:400", onclick: (e) => e.stopPropagation() }, "Open in Findings") : null), h("div", {}, table(["Priority", "Finding", "Status"], a.findings.map((f) => ({ id: f.id, cells: [badge(f.priority), f.title, badge(f.status)] })), (r) => go("#/findings/" + r.id)))),
      gaps.length ? trackedDetails("asset:" + id, "gaps", true, h("summary", {}, `What could not be seen (${gaps.length})`), h("div", {}, table(["Scope", "Gap", "Why it matters"], gaps.map((g) => ({ cells: [g.scope, g.gap, g.impact] }))))) : null,
      trackedDetails("asset:" + id, "checked", true, h("summary", {}, "What was checked"), h("div", {}, table(["Check", "Result", "Detail"], a.coverage_records.map((c) => ({ cells: [mlabel(c.method) + (c.scope ? " (" + c.scope + ")" : ""), badge(c.result), c.reason] })).concat(missing.map((x) => ({ cells: [mlabel(x), badge("not_assessed"), "Required for this type, not run"] })))))),
      trackedDetails("asset:" + id, "rels", false, h("summary", {}, `Relationships (${a.relationships.length})`), h("div", {}, table(["From", "Relation", "To"], a.relationships.map((r) => ({ id: r.from === id ? r.to : r.from, cells: [r.from_name, cap(r.kind), r.to_name] })), (r) => go("#/asset/" + enc(r.id))))));
  };
  const a0 = await api("/api/assets/" + enc(id));
  buildForm(a0);
  buildDyn(a0);
  page(a0.name, `${cap(a0.type)} · ${a0.class_state === "confirmed" ? "type confirmed" : "type inferred"}${a0.class_reason ? " (" + a0.class_reason + ")" : ""}`, h("div", { class: "fix" }, SCANNABLE.has(a0.type) ? h("button", { class: "pri", onclick: () => assessDialog([a0]) }, "Assess…") : null, h("button", { class: "dng", onclick: () => guard(async () => { if (!confirm(`Delete ${a0.name}${a0.children?.length ? " and its " + a0.children.length + " sub-items" : ""}, with their findings? This cannot be undone.`) ) return; await api("/api/assets/" + enc(id), { method: "DELETE" }); toast("Deleted"); go("#/assets"); }) }, "Delete")),
    h("p", {}, h("a", { href: "#/assets" }, "← Assets")), dyn,
    trackedDetails("asset:" + id, "form", false, h("summary", {}, "Details and ownership"), form));
  keepLive(() => guard(async () => buildDyn(await api("/api/assets/" + enc(id)))));   // data cards update; the form never rebuilds
}

// ------------------------------------------------------------------------------------------------------------ findings
const STATUSES = ["open", "triaged", "in_progress", "mitigated", "resolved", "accepted_risk", "false_positive"];
async function findingsView() {
  const pre = Object.fromEntries(new URLSearchParams((location.hash.split("?")[1] || "")));
  const owners = await api("/api/owners");
  const groups = (await api("/api/groups")).groups;
  const f = { q: h("input", { type: "text", placeholder: "Search findings" }), st: h("select", {}, h("option", { value: "" }, "Active"), STATUSES.map((s) => h("option", { value: s }, cap(s)))), pr: h("select", {}, h("option", { value: pre.priority || "" }, pre.priority ? "Priority " + pre.priority.replace(",", " and ") : "Any priority"), ["P0", "P1", "P2", "P3", "P4"].map((s) => h("option", { value: s }, s))), tr: h("select", {}, h("option", { value: "" }, "Any track"), ["classical_hygiene", "quantum_migration", "visibility_gap", "informational", "needs_investigation"].map((s) => h("option", { value: s }, cap(s)))), ac: h("select", {}, h("option", { value: "" }, "Any actionability"), ["yes_config_change", "yes_replace_or_reissue", "no_third_party", "none_yet_no_deployable_standard", "unknown"].map((s) => h("option", { value: s }, s.replace(/_/g, " ")))), gr: h("select", {}, h("option", { value: "" }, "Any group"), groups.map((g) => h("option", { value: g.name }, g.name))), ow: h("input", { type: "text", placeholder: "Owner", list: "ol" }), tm: h("input", { type: "text", placeholder: "Team", list: "tl" }) };
  const sel = new Set(), holder = h("div", {}), selbar = h("div", {}); let offset = 0;
  const assets = (await api("/api/assets?limit=2000")).items, byName = new Map(assets.map((a) => [a.name, a.id]));
  let assetId = pre.asset || "";
  f.as = h("input", { type: "text", placeholder: "Asset", list: "al", value: assets.find((a) => a.id === assetId)?.name || "" });
  f.as.addEventListener("input", () => { assetId = byName.get(f.as.value.trim()) || (f.as.value.trim() ? "none" : ""); offset = 0; load(); });
  let openId = null;
  const drawer = h("aside", { class: "drawer", style: "display:none", role: "dialog", "aria-label": "Finding details" });
  const closeF = () => { openId = null; drawer.style.display = "none"; drawer.replaceChildren(); holder.classList.remove("shrunk"); };
  const bulk = { st: h("select", {}, h("option", { value: "" }, "Set status…"), STATUSES.map((s) => h("option", { value: s }, cap(s)))), ow: h("input", { type: "text", placeholder: "Owner" }), tm: h("input", { type: "text", placeholder: "Team" }) };
  const drawSel = () => selbar.replaceChildren(sel.size ? h("div", { class: "sel noprint" }, h("b", {}, `${sel.size} selected`), bulk.st, bulk.ow, bulk.tm, h("button", { class: "pri", onclick: () => guard(async () => { const r = await api("/api/findings/bulk", { method: "POST", json: { ids: [...sel], status: bulk.st.value || null, owner: bulk.ow.value || null, team: bulk.tm.value || null } }); const j = await waitJob(r.job_id); if (j.status !== "done") return toast("Update failed: open the run for the reason", true); toast((j.result && j.result.updated) + " updated"); sel.clear(); load(); }) }, "Apply")) : "");
  const posObs = h("input", { type: "checkbox", checked: true });
  const cdnAttr = (await api("/api/cdn-ranges")).attribution || [];   // provider -> the endpoints behind it
  const cdnLabel = (p) => ({ arvancloud: "ArvanCloud", cloudflare: "Cloudflare", sotoon: "Sotoon" }[p] || cap(p));
  const epCache = new Map();                                          // endpoint asset id -> its findings, fetched once per visit
  // a filter is active when ANY of the filter inputs is set: the CDN grouping section is a no-filter
  // navigation aid, never a filter result - with a filter active, fronted endpoints join the main
  // filtered list instead (otherwise their matching findings would be invisible)
  const hasFilter = () => !!(f.q.value.trim() || f.st.value || f.pr.value || f.tr.value || f.ac.value || f.ow.value.trim() || f.tm.value.trim() || assetId);
  const load = () => guard(async () => {
    const d = await api("/api/findings?" + qs({ asset: assetId, q: f.q.value, status: f.st.value, priority: f.pr.value, track: f.tr.value, actionability: f.ac.value, group: f.gr.value, owner: f.ow.value, team: f.tm.value, limit: 10, offset, observations: posObs.checked ? "1" : "0", ...(assetId || hasFilter() ? {} : { nocdn: "1" }) }));
    const groups = new Map(); d.items.forEach((x) => { const g = groups.get(x.group_id) || { name: x.group_name, items: [] }; g.items.push(x); groups.set(x.group_id, g); });
    const rank = (g) => Math.min(...g.items.map((x) => String(x.priority).charCodeAt(1) || 9));
    const sorted = [...groups.entries()].sort((a, b) => rank(a[1]) - rank(b[1]) || a[1].name.localeCompare(b[1].name));
    // findings that differ only in their last value ("SSH host-key algorithm advertised: a" / ": b") are one row
    const mergeRows = (items) => { const m = new Map(); items.forEach((x) => { const k = x.title.lastIndexOf(": "), val = k > 0 ? x.title.slice(k + 2) : ""; const key = k > 0 && val.length < 60 ? [x.title.slice(0, k), x.priority, x.status].join("|") : x.id; const g = m.get(key) || { pre: k > 0 && val.length < 60 ? x.title.slice(0, k) : x.title, vals: [], items: [] }; g.items.push(x); if (val && k > 0 && val.length < 60) g.vals.push(val); m.set(key, g); }); return [...m.values()]; };
    // a positive/informational observation has NO risk on ANY track: classical none AND quantum none AND
    // hndl none. A classical weakness (e.g. "Server accepts TLSv1.0") is a RISK even though its quantum
    // side is "none" - it must never be badged "observed".
    const isObs = (x) => x.quantum_risk === "none" && x.hndl === "none" && x.classical_risk === "none";
  const row = (g) => { const x = g.items[0], ids = g.items.map((i) => i.id); return { id: x.id, ids, group: g, cells: [h("input", { type: "checkbox", checked: ids.every((i) => sel.has(i)), onclick: (e) => { e.stopPropagation(); ids.forEach((i) => (e.target.checked ? sel.add(i) : sel.delete(i))); drawSel(); } }), isObs(x) ? badge("observed") : badge(x.priority),
      h("span", {}, g.items.length > 1 && g.vals.length ? g.pre + ": " : x.title, g.items.length > 1 && g.vals.length ? h("b", {}, [...new Set(g.vals)].join(", ")) : null),
      badge(x.status), [x.owner, x.team].filter(Boolean).join(" / ") || "—"] }; };
    // one expandable entry per provider ("CDN:ArvanCloud (7)"); inside it every endpoint is expandable and
    // loads that endpoint's own findings - a fronted domain's findings live HERE, not as a separate group.
    // Rendered ONLY when no filter is active: with a filter, fronted endpoints are in the main list above.
    const kids = [];
    // the group's asset names (cached per group): the CDN section shows only THIS group's
    // fronted endpoints - never another group's CDN entries
    let cdnShown = cdnAttr;
    if (f.gr.value) {
      if (!epCache.has("group:" + f.gr.value)) {
        const ga = await api("/api/assets?" + qs({ group: f.gr.value, children: "1", limit: 2000 }));
        epCache.set("group:" + f.gr.value, new Set(ga.items.map((x) => x.name)));
      }
      const gnames = epCache.get("group:" + f.gr.value);
      cdnShown = cdnAttr.map((r) => ({ ...r, endpoints: r.endpoints.filter((ep) => gnames.has(ep.name)) })).filter((r) => r.endpoints.length);
    }
    if (!hasFilter() || f.gr.value) cdnShown.forEach((r) => {
      const epDetails = r.endpoints.map((ep) => {
        const body = h("div", {});
        const det = h("details", { class: "sub", ontoggle: () => guard(async () => {
          if (!det.open || body.childNodes.length) return;         // lazy: fetched once, on first open
          let items = epCache.get(ep.asset_id);
          if (!items) {
            const d2 = await api("/api/findings?" + qs({ asset: ep.asset_id, limit: 200, observations: posObs.checked ? "1" : "0" }));
            items = d2.items;
            epCache.set(ep.asset_id, items);
          }
          body.replaceChildren(table(["", "Priority", "Finding", "Status", "Owner"], mergeRows(items).map(row),
            (r2) => (openId === r2.id ? closeF() : openF(r2.id, r2.group.items)), (r2) => r2.group.items.some((i) => i.id === openId)));
        }) },
          h("summary", {}, ep.name, h("span", { class: "muted", style: "font-weight:400" }, ` · ${plural((ep.cidrs || []).length, "range")}: ${(ep.cidrs || []).join(", ")}`)),
          body);
        return det;
      });
      kids.push(trackedDetails("cdnat", r.provider, false,
        h("summary", {}, h("b", {}, `CDN:${cdnLabel(r.provider)} (${r.endpoints.length})`)),
        h("div", {}, epDetails)));
    });
    kids.push(...(sorted.length ? sorted.map(([gid, g], gi) => {
      const cards = new Map(); g.items.forEach((x) => cards.set(x.card, [...(cards.get(x.card) || []), x]));
      const counts = {}; g.items.forEach((x) => (counts[x.priority] = (counts[x.priority] || 0) + 1));
      // tracked: which asset groups / cards the user opened survives the live refresh (a plain <details> would collapse)
      return trackedDetails("fgrp", gid, !!assetId && sorted.length === 1 || (openId && g.items.some((x) => x.id === openId)),
        h("summary", {}, h("b", {}, g.name), "  ", Object.entries(counts).sort().map(([p, n]) => h("span", { style: "margin-right:6px" }, badge(p, `${p} · ${n}`))), h("a", { href: "#/asset/" + enc(gid), class: "small", style: "margin-left:8px;font-weight:400", onclick: (e) => e.stopPropagation() }, "Open asset")),
        h("div", {}, [...cards.entries()].map(([name, items]) => trackedDetails("fsub", gid + "#" + name, !!openId && items.some((x) => x.id === openId),
          h("summary", {}, name, h("span", { class: "muted", style: "font-weight:400" }, ` · ${plural(items.length, "finding")}`)),
          table(["", "Priority", "Finding", "Status", "Owner"], mergeRows(items).map(row), (r) => (openId === r.id ? closeF() : openF(r.id, r.group.items)), (r) => r.group.items.some((i) => i.id === openId))), "sub")), "grp");
    }) : [...(hasFilter() || !cdnAttr.length ? [h("div", { class: "card muted" }, hasFilter() ? "No findings match the current filters." : "No findings match.")] : [])]));
    holder.replaceChildren(...kids,
      pager(d.total, offset, 10, (o) => { offset = o; load(); }),
      h("p", { class: "help" }, "10 assets per page, with all their findings. The count above is assets, not individual findings."));
    drawSel();
  });
  const openF = (id, same) => guard(async () => { openId = id; drawer.style.display = "block"; holder.classList.add("shrunk");
    const others = (same || []).length > 1 ? h("div", { class: "note" }, h("b", {}, `${same.length} values grouped here: `), same.map((x) => h("a", { href: "#", style: "margin-right:10px;" + (x.id === id ? "font-weight:700" : ""), onclick: (e) => { e.preventDefault(); openF(x.id, same); } }, x.title.slice(x.title.lastIndexOf(": ") + 2)))) : null;
    drawer.replaceChildren(h("button", { class: "x", "aria-label": "Close", onclick: closeF }, "×"), ...(others ? [others] : []), findingPanel(await api("/api/findings/" + id), load, drawer)); load(); });
  const onKey = (e) => { if (e.key === "Escape" && openId) closeF(); };
  document.removeEventListener("keydown", window.__fk); window.__fk = onKey; document.addEventListener("keydown", onKey);
  [f.q, f.ow, f.tm].forEach((e) => e.addEventListener("input", () => { offset = 0; load(); })); [f.st, f.pr, f.tr, f.ac, f.gr, posObs].forEach((e) => e.addEventListener("change", () => { offset = 0; load(); }));
  page("Findings", "Each finding is tied to an asset, its evidence, when it was observed, how it was found and how sure we are. Priorities here are the scan-time values; generated reports recompute them with the rules in force at generation time.", null,
    h("datalist", { id: "al" }, assets.map((a) => h("option", { value: a.name }))), h("datalist", { id: "ol" }, owners.owners.map((o) => h("option", { value: o }))), h("datalist", { id: "tl" }, owners.teams.map((o) => h("option", { value: o }))),
    h("p", { class: "help", style: "margin:0 0 10px" }, "Priorities (docs/RISK_METHODOLOGY.md): ", badge("P0", "P0"), " critical classical weakness, externally exposed · ", badge("P1", "P1"), " high severity, or quantum-vulnerable key exchange with long confidentiality lifetime · ", badge("P2", "P2"), " long-lived quantum-vulnerable signatures/trust anchors, medium external exposure · ", badge("P3", "P3"), " lower severity, non-standard PQC, unresolved algorithms · ", badge("P4", "P4"), " informational — includes positive observations, no action expected"),
    h("div", { class: "bar" }, f.q, f.as, f.st, f.pr, h("label", { class: "inl", style: "margin:0" }, posObs, "Show positive observations"), h("details", { style: "border:0;margin:0;background:none" }, h("summary", { style: "padding:7px 4px" }, "More filters"), h("div", { style: "display:flex;gap:8px;padding:6px 0" }, f.tr, f.ac, f.gr, f.ow, f.tm))), selbar,
    holder, drawer);
  keepLive(load);                  // new findings land per batch; open groups, drawer and filters are kept
  load();
  const m = (location.hash.match(/findings\/([\w.:-]+)/) || [])[1]; if (m) openF(m);
}
function findingPanel(d, reload, host) {
  const w = d.workflow, fi = d.finding, why = d.why_flagged;
  const obs = fi.quantum_risk?.level === "none" && fi.hndl?.level === "none" && fi.classical_risk?.level === "none";   // same rule as the list badge
  const st = h("select", {}, STATUSES.map((s) => h("option", { value: s, selected: s === w.status }, cap(s))));
  const ow = h("input", { type: "text", value: w.owner || "", placeholder: "Owner" }), tm = h("input", { type: "text", value: w.team || "", placeholder: "Team" }), note = h("textarea", { rows: 2, placeholder: "Add a note (kept in the history)" });
  return h("div", {}, h("h2", {}, fi.title), h("div", {}, obs ? badge("observed") : badge(fi.priority?.tier || fi.priority), " ", badge(w.status), " ",
    ...(fi.priority?.needs_context ? [badge("needs context")] : []),
    ...(fi.priority?.actionability && fi.priority.actionability !== "unknown" ? [badge(fi.priority.actionability.replace(/_/g, " "))] : []),
    ...(d.cdn || []).map((p) => badge("cdn", "behind " + p)), " ",
    h("a", { href: "#/asset/" + enc(fi.asset_id) }, d.asset?.name || "Asset"),
    (d.cdn || []).length ? h("div", { class: "help" }, "This finding describes the CDN edge, not the origin server.") : null),
    // empty sections are never rendered: a positive observation shows one muted line instead of a header over nothing
    ...(why.why && why.why.length ? [h("h3", {}, "Why it was flagged"), list(why.why)] : [h("p", { class: "muted" }, "Observed, no action required; see What is known")]),
    h("h3", {}, "What is known"), list(why.known), h("h3", {}, "What is uncertain"), list(why.uncertain),
    ...(why.recommended && why.recommended.length ? [h("h3", {}, "Recommended"), list(why.recommended)] : []),
    h("p", { class: "help" }, `Evidence: ${cap(fi.evidence_quality)} · found by ${(fi.methods || []).join(", ")} · first seen ${fmtT(w.first_seen)} · last observed ${fmtT(w.last_seen)}`),
    h("h3", {}, "Track this finding"), h("div", { class: "row" }, st, ow, tm), h("div", { style: "margin-top:8px" }, note),
    h("p", {}, h("button", { class: "pri", onclick: () => guard(async () => { await api("/api/findings/" + fi.id, { method: "PATCH", json: { status: st.value, owner: ow.value, team: tm.value, note: note.value || null } }); toast("Saved"); reload(); host.replaceChildren(h("button", { class: "x", "aria-label": "Close", onclick: () => { host.style.display = "none"; host.replaceChildren(); } }, "×"), findingPanel(await api("/api/findings/" + fi.id), reload, host)); }) }, "Save")),
    h("p", { class: "help" }, "Changes to this finding are listed under Activity."));
}

// ------------------------------------------------------------------------------------------------------------ coverage
async function coverageView() {
  let offset = 0;
  const groups = (await api("/api/groups")).groups;
  const gr = h("select", {}, h("option", { value: "" }, "All groups"), groups.map((g) => h("option", { value: g.name }, g.name)));
  gr.addEventListener("change", () => { offset = 0; guard(async () => load(await api("/api/coverage?" + qs({ offset, limit: 10, group: gr.value })))); });
  const first = await api("/api/coverage?" + qs({ offset, limit: 10 }));
  const holder = h("div", {});
  const gapRow = (g) => {
    const ms = [...new Set([...g.missing_methods, ...g.problems.map((p) => p.method)])];
    const rs = ms.length ? [...new Map(ms.map((m) => [remedy(m).text, remedy(m)])).values()] : [{ text: "Nothing has been observed yet", act: "assess" }];
    const asset = { id: g.asset_id, name: g.asset, type: g.type };
    return { id: g.asset_id, cells: [g.asset, badge(g.status),
      h("div", {}, ms.length ? ms.slice(0, 3).map((m) => h("div", { class: "small" }, mlabel(m))) : h("div", { class: "small muted" }, "Declared only"), ms.length > 3 ? h("div", { class: "small muted" }, `and ${ms.length - 3} more`) : null),
      h("div", {}, rs.slice(0, 2).map((r) => h("div", { class: "small", style: "margin-bottom:4px" }, r.text, " ",
        r.act === "assess" && (SCANNABLE.has(g.type) || /^origin:/.test(g.asset)) ? h("button", { class: "lnk", onclick: (e) => { e.stopPropagation(); assessDialog([asset]); } }, "Assess…")
          : r.act === "route" ? h("a", { href: r.to, onclick: (e) => e.stopPropagation() }, "Go") : null)))] };
  };
  const load = (c) => {
    const gaps = c.gaps || [];
    const kids = [];
    if (gaps.length) {
      kids.push(table(["Asset", "Status", "What is missing", "How to close it"], gaps.map(gapRow), (r) => go("#/asset/" + enc(r.id))));
      kids.push(pager(c.gaps_total || 0, offset, 10, (o) => { offset = o; guard(async () => load(await api("/api/coverage?" + qs({ offset, limit: 10 })))); }));
    } else {
      kids.push(h("p", { class: "muted" }, "Every asset is fully checked."));
    }
    holder.replaceChildren(...kids);
  };
  load(first);
  page("Coverage", first.confidence_note, null,
    h("div", { class: "bar" }, gr),
    h("div", { class: "tiles" }, Object.entries(first.summary || {}).slice(0, 4).map(([k, v]) => h("div", { class: "tile" }, h("b", {}, v), h("span", {}, cap(k))))),
    h("div", { class: "card" }, h("h2", {}, "Assets that are not fully checked"), holder),
    h("details", {}, h("summary", {}, "What this tool cannot see at all"), h("div", {}, h("p", { class: "help" }, "These are limits of the approach, not of a particular asset. Anything here that matters to you needs another tool alongside this one."), list(first.blind_spots.map((b) => b.description)))));
  keepLive(() => guard(async () => { const c = await api("/api/coverage?" + qs({ offset, limit: 10, group: gr.value })); load(c); }));   // guard needs the FUNCTION: passing the already-invoked IIFE's promise threw 'fn is not a function' on every revision bump
}

// ------------------------------------------------------------------------------------------------------------ roadmap
async function roadmapView() {
  const holder = h("div", {});
  const groups = (await api("/api/groups")).groups;
  const gr = h("select", {}, h("option", { value: "" }, "All groups"), groups.map((g) => h("option", { value: g.name }, g.name)));
  gr.addEventListener("change", () => guard(refresh));
  const refresh = async () => {
    const [m, s] = await Promise.all([api("/api/migration?" + qs({ group: gr.value })), api("/api/summary")]);
    const PLAIN = { 0: "Fix weak classical settings first (old protocols, short keys, broken hashes). These are risky today, with or without quantum computers.", 1: "Close the blind spots: assets that could not be checked, so nothing can be said about them yet.",
      2: "Protect data that must stay secret for years: move key exchange to hybrid post-quantum methods, starting with the longest-lived data.", 3: "Plan signature and certificate changes (these take the longest to roll out).",
      4: "Items blocked by a vendor, a code change or a stack upgrade: raise them with the owners early.", 5: "Items nobody could identify yet: investigate what they are.", 6: "Keep checking: run assessments regularly and watch for regressions." };
    const pts = s.trend.map((t) => Object.values(t.open_by_priority || {}).reduce((a, b) => a + b, 0));
    const none = !m.phases.some((p) => p.total);
    fill(holder,
      none ? h("div", { class: "card muted" }, "Nothing to plan yet. Assess some assets first: the steps below fill in from what is found.") : null,
      m.phases.map((p, i) => trackedDetails("roadmap", i, p.total > 0, h("summary", { class: "plain" }, `${i + 1}. ${cap(p.name)}`, h("span", { class: "muted" }, p.total ? `  ·  ${p.done} of ${p.total} done` : "  ·  nothing found yet")),
        h("div", { class: p.total ? "" : "idle" }, h("p", {}, PLAIN[p.phase] || ""), p.progress_pct != null ? h("div", { class: "meter" }, h("div", { class: "t" }, h("i", { style: `width:${p.progress_pct}%` }))) : null,
          p.assets?.length ? table(["Asset", "Why"], p.assets.slice(0, 20).map((a) => ({ id: a.id, cells: [a.name, a.why] })), (r) => go("#/asset/" + enc(r.id))) : null,
          h("details", {}, h("summary", {}, "Before you start and how to verify"), h("div", { class: "two" }, h("div", {}, h("h3", {}, "Before you start"), list(p.dependencies)), h("div", {}, h("h3", {}, "How to verify"), list(p.verification))))))),
      pts.length >= 2 ? h("div", { class: "card" }, h("h2", {}, "Open findings over time"), spark(pts)) : null,
      h("details", {}, h("summary", {}, "How to read this roadmap"), h("div", {}, h("p", {}, m.statement), h("h3", {}, "What it will never tell you to do"), list(m.never))));
  };
  page("Roadmap", "A suggested order for moving to post-quantum cryptography, built from your own findings. Each step shows how many findings belong to it and how many are done.", null, h("div", { class: "bar" }, gr), holder);
  keepLive(() => guard(refresh));       // phases fill in while the run that feeds them is still going; open phases stay open
  await refresh();
}

// ------------------------------------------------------------------------------------------------------------ connections
async function cdnRangesCard() {
  const out = h("div", {});
  const draw = () => guard(async () => {
    const d = await api("/api/cdn-ranges");
    const listRow = (s) => h("div", { class: "step" }, h("div", {}, h("b", {}, s.provider), " ", badge(s.bundled_default ? "bundled" : "connected", s.bundled_default ? "default (bundled)" : s.list_kind), " ",
      s.off ? badge("not_assessed", "off") : null, " ",
      s.stale ? badge("not_assessed", `stale (${s.age_days} days)`) : (s.age_days != null ? h("span", { class: "muted small" }, `${s.age_days} days old`) : null)),
      h("div", { class: "muted small" }, `${s.valid} range(s)` + ((s.invalid || 0) ? ` · ${s.invalid} invalid line(s) skipped` : "") +
        ((s.private_flagged || []).length ? ` · ${(s.private_flagged || []).length} private/reserved (accepted, flagged)` : "") + (s.url ? ` · ${s.url}` : "")),
      h("div", { class: "fix" },
        h("button", { onclick: () => guard(async () => { await api(`/api/cdn-ranges/${enc(s.provider)}/restore`, { method: "POST", json: {} }); toast(`${s.provider} attribution back on`); draw(); }) }, "Use default"),
        " ",
        h("button", { class: "dng", onclick: () => guard(async () => { await api(`/api/cdn-ranges/${enc(s.provider)}/${s.list_kind}`, { method: "DELETE", json: {} }); toast("Removed"); draw(); }) }, "Remove")));
    const prov = h("input", { type: "text", placeholder: "provider name" });
    const url = h("input", { type: "text", placeholder: "https://example.com/ips.txt" });
    const pprov = h("input", { type: "text", placeholder: "provider name for the pasted ranges" });
    const ta = h("textarea", { rows: 4, placeholder: "203.0.113.0/24\n198.51.100.7\n# comments are fine" });
    out.replaceChildren(h("p", { class: "muted" }, d.note),
      ...(d.ranges.length ? d.ranges.map(listRow) : [h("p", { class: "muted" }, "No provider lists are in effect.")]),
      h("div", { class: "bar" }, h("label", { class: "inl", style: "margin:0" }, "Refresh a published list: "),
        Object.entries(d.presets).map(([p]) => h("button", { onclick: () => guard(async () => { toast(`Fetching ${p} ranges…`); const r = await api("/api/cdn-ranges/fetch", { method: "POST", json: { provider: p } }); const j = await waitJob(r.job_id); toast(j.status === "done" ? `Stored the ${p} range list` : "Fetch failed: open the run for the reason", j.status !== "done"); draw(); }) }, p))),
      h("div", { class: "bar" }, h("label", { class: "inl", style: "margin:0" }, "Or fetch your own "), prov, url,
        h("button", { onclick: () => guard(async () => {
          if (!prov.value || !/^https:\/\//i.test(url.value)) return toast("A provider name and an https URL are required", true);
          const r = await api("/api/cdn-ranges/fetch", { method: "POST", json: { provider: prov.value, url: url.value } });
          const j = await waitJob(r.job_id);
          toast(j.status === "done" ? `Stored the range list for ${prov.value}` : "Fetch failed: open the run for the reason", j.status !== "done"); draw();
        }) }, "Fetch URL")),
      h("details", { style: "margin-top:10px" }, h("summary", {}, "Paste ranges"),
        h("p", { class: "help" }, "One CIDR or IP per line. A 'provider: name' line switches the section; 'name: cidr' tags one line."),
        h("label", { class: "inl", style: "margin:0" }, pprov, ta),
        h("p", { style: "margin:2px 0 8px" }, h("button", { class: "pri", onclick: () => guard(async () => {
          if (!ta.value.trim() || !pprov.value) return toast("A provider name and at least one range are required", true);
          const r = await api("/api/cdn-ranges/paste", { method: "POST", json: { provider: pprov.value, text: ta.value } });
          toast(`Stored ${r.snapshot.valid} range(s)` + (r.invalid_count ? `, ${r.invalid_count} invalid line(s)` : "")); draw();
        }) }, "Save pasted ranges"))));
  });
  await draw();
  return h("div", { class: "card" }, h("h2", {}, "CDN ranges (edge attribution)"), out);
}
async function connectionsView() {
  const [c, s] = await Promise.all([api("/api/connectors"), api("/api/sources")]);
  const GROUPS = [["CDN", "cdn"]];
  const vault = c.vault_mode === "passphrase" ? "Keys are encrypted with a key derived from your passphrase (not stored on disk)." : "Keys are encrypted with a key file in your data folder. Start with --passphrase-env for stronger protection.";
  const row = (k) => {
    const mine = c.credentials.filter((x) => x.kind === k.kind), have = mine[0];
    const actions = h("div", { class: "fix", style: "display:flex;gap:8px;flex-wrap:wrap" });
    if (k.kind === "kubernetes") {
      const wrap = h("div", { style: "width:100%" });
      mine.forEach((x) => wrap.append(h("div", { class: "step" }, h("div", {}, h("b", {}, x.label), h("div", { class: "help" }, `Updated ${fmtT(x.updated)} · last used ${fmtT(x.last_used)}`)), h("div", { class: "fix" }, h("button", { class: "pri", onclick: () => guard(() => startJob({ credential_ids: [x.id] })) }, "Refresh"), h("button", { onclick: () => connectDialog(k, x) }, "Replace token"), h("button", { class: "dng", onclick: () => guard(async () => { if (confirm("Delete the stored token for this cluster?")) { await api("/api/credentials/" + x.id, { method: "DELETE" }); toast("Deleted"); connectionsView(); } }) }, "Remove")))));
      wrap.append(h("div", { style: "margin-top:8px" }, h("button", { class: mine.length ? "" : "pri", onclick: () => connectDialog(k, null) }, "Add a cluster"), " ", h("button", { class: "lnk", onclick: (e) => { const sl = e.target.closest(".conn").querySelector(".imp"); sl.firstChild ? sl.replaceChildren() : sl.replaceChildren(uploadTab()); } }, "Import an export instead")), h("div", { class: "imp", style: "margin-top:10px" }));
      return h("div", { class: "conn", style: "display:block" }, h("b", {}, k.label), " ", mine.length ? badge("connected", `${mine.length} stored`) : null, h("div", { class: "muted small", style: "margin-bottom:8px" }, k.description), wrap);
    }
    if (!k.live) actions.append(h("button", { onclick: () => go("#/add") }, "Import a file"));
    else {
      if (have) actions.append(h("button", { class: "pri", onclick: () => guard(() => startJob({ connectors: [k.kind] })) }, "Refresh"), h("button", { onclick: () => connectDialog(k, have) }, "Replace key"), h("button", { class: "dng", onclick: () => guard(async () => { if (confirm("Delete the stored key? This cannot be undone.")) { await api("/api/credentials/" + have.id, { method: "DELETE" }); toast("Key deleted"); connectionsView(); } }) }, "Remove"));
      else actions.append(h("button", { class: "pri", onclick: () => connectDialog(k, null) }, "Connect"));
      actions.append(h("button", { class: "lnk", onclick: (e) => { const sl = e.target.closest(".conn").querySelector(".imp"); sl.firstChild ? sl.replaceChildren() : sl.replaceChildren(uploadTab()); } }, "Import instead"));
    }
    return h("div", { class: "conn" }, h("div", {}, h("b", {}, k.label), " ", have ? badge("connected", "Key stored") : null, !k.live ? badge("unknown", "Import only") : null, h("div", { class: "muted small" }, k.description), have ? h("div", { class: "help" }, `Updated ${fmtT(have.updated)} · last used ${fmtT(have.last_used)}`) : null, h("div", { class: "imp", style: "margin-top:10px" })), actions);
  };
  const histBody = h("div", {});
  const hist = h("details", {}, h("summary", {}, "History"), histBody);
  const cdnCard = await cdnRangesCard();
  const refreshHist = async () => { const s2 = await api("/api/sources");
    histBody.replaceChildren(table(["Source", "Last run", "Result"], s2.sources.map((x) => ({ cells: [x.name, fmtT(x.last_run || x.created), x.last_status ? `${cap(x.last_status)} ${x.last_detail || ""}` : "Imported"] })))); };
  page("Connections", "Read-only connections that fetch configuration for you. Keys are stored encrypted, never shown again, and you can replace or delete them at any time.", null,
    h("div", { class: "note" }, vault), GROUPS.map(([t, key]) => c.connectors.some((k) => k.category === key) ? h("div", { class: "card" }, h("h2", {}, t), c.connectors.filter((k) => k.category === key).map(row)) : null),
    cdnCard, hist);
  keepLive(() => guard(refreshHist));           // run results land without rebuilding the cards (an open upload box stays)
  await refreshHist();
}
function connectDialog(k, replacing) {
  const inputs = {};
  const fields = k.fields.map((f) => { const i = fieldInput(f); inputs[f.name] = i; return fieldRow(f, i); });
  modal(h("h2", {}, replacing ? `Replace ${k.label} key` : `Connect ${k.label}`), h("p", { class: "muted" }, k.description), fields,
    h("p", { class: "help" }, "The values are encrypted before they are stored and are never shown again."),
    h("div", { class: "row", style: "margin-top:14px;justify-content:flex-end" }, h("div", { class: "fix" }, h("button", { onclick: closeModal }, "Cancel"), " ", h("button", { class: "pri", onclick: () => guard(async () => {
      const vals = Object.fromEntries(Object.entries(inputs).map(([n, i]) => [n, i.value]).filter(([, v]) => v));
      const miss = k.fields.filter((f) => f.required !== false && !vals[f.name]);
      if (miss.length) return toast("Fill in: " + miss.map((f) => f.label).join(", "), true);
      let cid = replacing?.id;
      if (replacing) await api("/api/credentials/" + replacing.id, { method: "PUT", json: { fields: vals } });
      else cid = (await api("/api/credentials", { method: "POST", json: { kind: k.kind, label: vals.name || k.label, fields: vals } })).id;
      toast("Stored encrypted");
      startJob(k.kind === "kubernetes" ? { credential_ids: [cid] } : { connectors: [k.kind] });
    }) }, "Save and fetch"))));
}

// ------------------------------------------------------------------------------------------------------------ groups
async function groupsView() {
  const holder = h("div", {});
  const refresh = async () => {
    const gs = (await api("/api/groups")).groups;
    fill(holder,
      h("div", { class: "card" }, h("h2", {}, "Groups"),
        h("p", { class: "muted" }, "Each asset belongs to one group. 'Ungrouped' is built in and cannot be renamed or deleted. Assess a group from the dialog; reports are generated per group."),
        table(["Group", "Assets", "Last assessed", "Status", ""], gs.map((g) => ({ id: g.id, cells: [
          h("span", {}, h("b", {}, g.name), g.builtin ? h("span", { class: "muted small" }, " (built in)") : null),
          g.asset_count || "—", g.last_assessed ? fmtT(g.last_assessed) : "never assessed", g.assessed ? badge("assessed") : badge("not assessed"),
          h("span", { class: "noprint" },
            h("button", { class: "lnk", onclick: (e) => { e.stopPropagation(); assessDialog([], g); } }, "Assess group"),
            g.builtin ? null : h("button", { class: "lnk", onclick: (e) => { e.stopPropagation(); guard(async () => { if (!confirm(`Delete group '${g.name}'? Its ${g.asset_count} asset(s) move to 'Ungrouped'. Assets are never deleted.`)) return; await api("/api/groups/" + enc(g.id), { method: "DELETE", json: {} }); toast("Deleted"); groupsView(); }); } }, "Delete"),
            g.builtin ? null : h("button", { class: "lnk", onclick: (e) => { e.stopPropagation(); guard(async () => { const nn = prompt("New group name", g.name); if (!nn) return; await api("/api/groups/" + enc(g.id), { method: "PATCH", json: { name: nn } }); toast("Renamed"); groupsView(); }); } }, "Rename")) ] })), (r) => go("#/assets?group=" + enc(gs.find((x) => x.id === r.id)?.name || r.id)))));
  };
  page("Groups", "Named collections of assets. Assessment and reports work per group; other groups are never touched by a run.",
    h("button", { class: "pri", onclick: () => {
      const nm = h("input", { type: "text", placeholder: "Group name (letters, digits, spaces, . _ -)" });
      const ds = h("input", { type: "text", placeholder: "Optional description" });
      const go2 = h("button", { class: "pri" }, "Create");
      go2.addEventListener("click", () => guard(async () => { await api("/api/groups", { method: "POST", json: { name: nm.value, description: ds.value } }); toast("Group created"); location.hash = "#/groups"; }));
      modal(h("h2", {}, "Create a group"), h("label", {}, "Name"), nm, h("label", {}, "Description"), ds, h("p", {}, go2));
    } }, "+ Create group"), holder);
  keepLive(() => guard(refresh));
  await refresh();
}

// ------------------------------------------------------------------------------------------------------------ reports + settings
async function reportsView() {
  const groups = (await api("/api/groups")).groups;
  const FILES = [["report.pdf", "Report (PDF)"], ["report.md", "Report (Markdown)"], ["summary.md", "One-page summary"], ["report.html", "Report (HTML, searchable)"],
                 ["inventory.csv", "Inventory (CSV)"], ["coverage.csv", "Coverage (CSV)"], ["findings.sarif", "SARIF"],
                 ["cbom.cdx.json", "CycloneDX CBOM"], ["findings.siem.jsonl", "SIEM events"], ["cmdb.csv", "CMDB import (CSV)"], ["run.json", "Full run (JSON)"]];
  const sel = h("select", {}, groups.map((g) => h("option", { value: g.id }, g.name + (g.assessed ? "" : " - not assessed yet"))));
  const holder = h("div", {});
  const draw = () => {
    const g = groups.find((x) => x.id === sel.value);
    if (!g) { fill(holder); return; }
    if (!g.assessed) {
      fill(holder, h("p", { class: "muted" }, "Group '" + g.name + "' has not been assessed yet: there is no report. Assess it from the Groups page first."));
      return;
    }
    const buttons = FILES.map((pair) => h("a", { href: "/api/groups/" + enc(g.id) + "/report/" + pair[0], download: pair[0] }, h("button", { class: "lnk" }, pair[1])));
    const zip = h("a", { href: "/api/groups/" + enc(g.id) + "/report/archive", download: "reports.zip" }, h("button", { class: "pri" }, "Download all formats (.zip)"));
    const gen = h("button", { onclick: () => guard(async () => {
      const r = await api("/api/groups/" + enc(g.id) + "/report", { method: "POST", json: {} });
      const j = await waitJob(r.job_id);
      toast(j.status === "done" ? "Reports generated - the downloads are fresh" : "Failed: open the run for the reason", j.status !== "done");
    }) }, "Generate / refresh reports");
    fill(holder,
      h("p", { class: "muted" }, "Reports for group '" + g.name + "', from its latest run" + (g.last_assessed ? " (" + fmtT(g.last_assessed) + ")" : "") + ". Each report covers only this group's assessed assets. Generate first if you have not yet, or to refresh with the current rules."),
      h("p", {}, gen),
      h("div", { class: "bar" }, buttons),
      h("p", {}, zip));
  };
  sel.addEventListener("change", draw);
  const groupCard = h("div", { class: "card" }, h("h2", {}, "Group reports"), sel, holder);
  page("Reports", "Every report is per group: pick the group, generate its reports, download any format or the whole folder as a zip. A never-assessed group has no report.", null, groupCard);
  draw();
}

async function settingsView() {
  const t = (await api("/api/types")).types;
  const cfg = await api("/api/settings");
  const f = { id: h("input", { type: "text", placeholder: "For example payment_terminal" }), label: h("input", { type: "text", placeholder: "Label" }), parent: h("select", {}, h("option", { value: "" }, "No parent"), t.map((x) => h("option", { value: x.id }, x.label))), attrs: h("input", { type: "text", placeholder: "Optional attributes, comma separated" }) };
  const L = await api("/api/llm"), lc = L.config;
  const inc = h("input", { type: "checkbox", checked: cfg.inaccessible_is_failure !== false });
  const par = h("input", { type: "number", min: 1, max: 10, value: cfg.scan_parallel ?? 3 });
  const rtr = h("input", { type: "number", min: 1, max: 5, value: cfg.scan_retries ?? 3 });
  const lf = { on: h("input", { type: "checkbox", checked: lc.enabled }), prov: h("select", {}, Object.entries(L.providers).map(([k, v]) => h("option", { value: k, selected: k === lc.provider }, v.label))), model: h("input", { type: "text", value: lc.model, placeholder: "Exactly as the endpoint expects, e.g. vendor/model-name" }), base: h("input", { type: "text", value: lc.base_url, placeholder: "" }), mt: h("input", { type: "text", value: String(lc.max_tokens || 8000) }), key: h("input", { type: "password", autocomplete: "off", placeholder: lc.has_key ? "A key is stored. Type to replace it." : "API key" }) };
  const defs = () => { const d = L.providers[lf.prov.value]; lf.model.placeholder = d.model; lf.base.placeholder = d.base_url; }; lf.prov.addEventListener("change", defs); defs();
  const auth = await api("/api/auth/state");
  const logoutCard = auth.mode === "multi" ? h("div", { class: "card" }, h("h2", {}, "Account"),
    h("p", { class: "muted" }, `Logged in as ${auth.user ? auth.user.username : "?"}. Each user sees only their own assets, findings and runs.`),
    h("p", {}, h("button", { class: "dng", onclick: () => guard(async () => { await api("/api/auth/logout", { method: "POST", json: {} }); location.hash = "#/login"; location.reload(); }) }, "Log out"))) : null;
  const saveLlm = (extra) => api("/api/llm", { method: "PUT", json: { enabled: lf.on.checked, provider: lf.prov.value, max_tokens: lf.mt.value, model: lf.model.value, base_url: lf.base.value, api_key: lf.key.value || undefined, ...extra } });
  page("Settings", "Asset types are data, not code: add one and it is available everywhere straight away.", null,
    logoutCard,
    auth.mode === "multi" ? tokenCard() : null,
    h("div", { class: "card" }, h("h2", {}, "Plain-language report (optional)"), h("p", { class: "muted" }, "Off by default. The assessment itself never uses an AI model. When on, a model only rewrites your findings as a readable briefing. Sent: counts, asset names and types, finding titles, priorities and coverage. Never keys, certificates' private material, configuration contents or raw evidence."),
      h("label", { class: "inl" }, lf.on, "Make the report writer available"),
      h("div", { class: "row" }, h("div", {}, h("label", {}, "Provider"), lf.prov), h("div", {}, h("label", {}, "Model ", h("small", {}, "(required for a custom endpoint)")), lf.model)), h("label", {}, "Endpoint ", h("small", {}, "(optional)")), lf.base, h("label", {}, "Max output tokens ", h("small", {}, "(reasoning models need a lot; raise it if reports come back empty)")), lf.mt, h("label", {}, "API key"), lf.key,
      h("div", { class: "row", style: "margin-top:12px" }, h("div", { class: "fix" }, h("button", { class: "pri", onclick: () => guard(async () => { await saveLlm({}); toast("Saved"); settingsView(); }) }, "Save"), " ",
        h("button", { onclick: () => guard(async () => { await saveLlm({}); toast("Testing…"); const r = await api("/api/llm/test", { method: "POST", json: {} }); const j = await waitJob(r.job_id); if (j.status !== "done") return toast("Failed: open the run for the reason", true); toast("Works: " + (j.result && j.result.model) + " answered"); }) }, "Test connection"), lc.has_key ? h("button", { class: "dng", onclick: () => guard(async () => { if (confirm("Delete the stored API key?")) { await saveLlm({ delete_key: true }); toast("Key deleted"); settingsView(); } }) }, "Delete key") : null)), h("p", { class: "help" }, "Reports are written per run (Assess dialog) and kept under Reports.")),
    h("div", { class: "card" }, h("h2", {}, "Assessment"),
      h("label", { class: "inl" }, inc, h("span", {}, "Count 'not reachable' as failed",
        h("div", { class: "help" }, "On: a host whose saved ports were probed but could not be reached is shown as assessment failed. Off: it stays not assessed. Reachability depends on where this machine runs (for example a VPN), so neither state says anything about the cryptography itself."))),
      h("div", { class: "row" }, h("div", {}, h("label", {}, "Batches scanned at once"), par, h("div", { class: "help" }, "1 to 10. Set 1 for no parallel scanning. The total request rate you authorised is never exceeded: parallel batches share it.")),
        h("div", {}, h("label", {}, "Back-off retries"), rtr, h("div", { class: "help" }, "1 to 5. When a batch comes back mostly unreachable (the target looks rate-limited), wait 5, then 10, then 15 seconds; after that many slow waves, continue one batch at a time."))),
      h("p", { class: "muted" }, "Reference timeline: NIST IR 8547 (quantum-vulnerable public-key algorithms deprecated after 2030-12-31, disallowed after 2035-12-31). Hub scans always use this profile; an experimental cnsa-2.0 profile (dates not verified against the primary source, heuristic category mapping) exists only for scope configuration files and is not used here."),
      h("p", {}, h("button", { class: "pri", onclick: () => guard(async () => { await api("/api/settings", { method: "POST", json: { inaccessible_is_failure: inc.checked, scan_parallel: par.value, scan_retries: rtr.value } }); toast("Saved"); }) }, "Save"))),
    h("details", {}, h("summary", {}, `All asset types (${t.length})`), h("div", {}, table(["Type", "Group", "Assets"], t.map((x) => ({ cells: [x.label, cap(x.group), x.assets || "—"] }))))));
}
route();
