/* DefSIEM console - dependency-free, works fully offline.
 * All untrusted data is inserted with textContent (never innerHTML). */
"use strict";

const S = { token: sessionStorage.getItem("defsiem.token"), role: sessionStorage.getItem("defsiem.role"),
            user: sessionStorage.getItem("defsiem.user"), view: "overview", alertQuery: { offset: 0 } };
const RANK = { viewer: 0, analyst: 1, admin: 2 };
const $ = (sel) => document.querySelector(sel);

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k === "style") el.style.cssText = v; /* CSSOM: allowed under style-src 'self' */
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
const sev = (s) => h("span", { class: `sev sev-${s || "info"}` }, s || "info");
const can = (role) => RANK[S.role] >= RANK[role];
const fmt = (ts) => (ts ? ts.replace("T", " ").replace(/\.\d+\+0000$/, "Z") : "");
const val = (v) => (v === null || v === undefined || v === "" ? "—" : v);

function toast(msg, err) {
  const t = $("#toast");
  t.textContent = msg; t.className = "toast" + (err ? " err" : ""); t.hidden = false;
  clearTimeout(toast.timer); toast.timer = setTimeout(() => (t.hidden = true), 3500);
}

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (S.token) headers.Authorization = "Bearer " + S.token;
  if (opts.json !== undefined) { headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(opts.json); }
  const res = await fetch(path, { method: opts.method || "GET", headers, body: opts.body });
  if (res.status === 401 && path !== "/api/v1/auth/login") { logout(); throw new Error("session expired"); }
  const data = res.headers.get("content-type")?.includes("json") ? await res.json() : await res.text();
  if (!res.ok) throw new Error((data && data.detail) ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail)) : res.statusText);
  return data;
}

/* ---------------------------------------------------------------- session */
function logout() {
  sessionStorage.clear(); S.token = S.role = S.user = null;
  $("#app").hidden = true; $("#login").hidden = false; closeDrawer();
}
$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    const r = await api("/api/v1/auth/login", { method: "POST", json: { username: f.get("username"), password: f.get("password") } });
    S.token = r.token; S.role = r.role; S.user = f.get("username");
    sessionStorage.setItem("defsiem.token", S.token); sessionStorage.setItem("defsiem.role", S.role);
    sessionStorage.setItem("defsiem.user", S.user);
    $("#login-error").textContent = ""; e.target.reset(); start();
  } catch (err) { $("#login-error").textContent = err.message; }
});
$("#logout").addEventListener("click", logout);
$("#drawer-close").addEventListener("click", () => closeDrawer());
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

function openDrawer(title, body) {
  $("#drawer-title").textContent = title; const b = $("#drawer-body"); b.replaceChildren(body); $("#drawer").hidden = false;
}
function closeDrawer() { $("#drawer").hidden = true; }

/* ------------------------------------------------------------------ router */
const VIEWS = {};
function go(view) {
  S.view = view; location.hash = view;
  document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === view));
  const main = $("#view"); main.replaceChildren(h("p", { class: "muted" }, "Loading…"));
  VIEWS[view](main).catch((err) => main.replaceChildren(h("p", { class: "error" }, err.message)));
}
document.querySelectorAll("#nav a").forEach((a) => a.addEventListener("click", () => go(a.dataset.view)));

async function start() {
  $("#login").hidden = true; $("#app").hidden = false;
  $("#who").textContent = `${S.user} · ${S.role}`;
  document.querySelectorAll("[data-role]").forEach((el) => (el.hidden = !can(el.dataset.role)));
  try { const st = await api("/api/v1/status"); $("#site").textContent = `site ${st.site} · v${st.version}`; } catch (e) { /* shown per view */ }
  const v = location.hash.slice(1); go(VIEWS[v] && (v !== "admin" || can("admin")) ? v : "overview");
}

/* ---------------------------------------------------------------- overview */
VIEWS.overview = async (main) => {
  const [stats, st] = await Promise.all([api("/api/v1/stats?hours=24"), api("/api/v1/status")]);
  const total = Object.values(stats.by_severity).reduce((a, b) => a + b, 0);
  const cards = h("div", { class: "cards" },
    h("div", { class: "card" }, h("div", { class: "n" }, total), h("div", { class: "l" }, "Alerts · 24h")),
    ...["critical", "high", "medium", "low"].map((s) => h("div", { class: "card" },
      h("div", { class: "n" }, stats.by_severity[s] || 0), h("div", { class: "l" }, sev(s)))),
    h("div", { class: "card" }, h("div", { class: "n" }, (stats.by_status.new || 0)), h("div", { class: "l" }, "Untriaged")),
    h("div", { class: "card" }, h("div", { class: "n" }, st.agents_connected), h("div", { class: "l" }, "Agents online")),
    h("div", { class: "card" }, h("div", { class: "n" }, st.engine.events), h("div", { class: "l" }, "Events processed")));
  const counts = Object.fromEntries(stats.timeline.map((t) => [t.hour, t.n]));
  const slots = [];
  for (let i = 23; i >= 0; i--) {
    const d = new Date(Date.now() - i * 3600e3);
    const key = d.toISOString().slice(0, 13);
    slots.push({ key, label: key.slice(11, 13) + ":00", n: counts[key] || 0 });
  }
  const max = Math.max(1, ...slots.map((s) => s.n));
  const timeline = h("div", { class: "panel" }, h("h2", {}, "Alerts per hour, last 24h (UTC)"),
    h("div", { class: "bars" }, slots.map((s) => h("div", { style: `height:${Math.max(1, Math.round((s.n / max) * 100))}%`, class: s.n ? "" : "empty", title: `${s.key}:00Z — ${s.n} alert(s)` }))),
    h("div", { class: "axis" }, slots.filter((_, i) => i % 6 === 0 || i === 23).map((s) => h("span", {}, s.label))));
  const bars = (rows, label, key) => {
    const m = Math.max(1, ...rows.map((r) => r.n));
    return rows.length ? rows.map((r) => h("div", { class: "hbar" },
      h("div", { class: "track" }, h("div", { class: "fill", style: `width:${(r.n / m) * 100}%` }), h("span", { class: "lbl" }, label(r))),
      h("div", { class: "v" }, r.n))) : [h("p", { class: "muted" }, "Nothing yet.")];
  };
  main.replaceChildren(h("h1", {}, "Overview"), cards, timeline,
    h("div", { class: "grid2" },
      h("div", { class: "panel" }, h("h2", {}, "Top detections"), bars(stats.top_rules, (r) => `${r.rule_id} · ${r.rule_name}`)),
      h("div", { class: "panel" }, h("h2", {}, "Top sources"), bars(stats.top_sources, (r) => r.source_ip))),
    h("div", { class: "panel" }, h("h2", {}, "Platform"), h("dl", { class: "kv" },
      h("dt", {}, "Rules loaded"), h("dd", {}, st.rules),
      h("dt", {}, "Indicators"), h("dd", {}, Object.entries(st.intel).map(([k, v]) => `${k}: ${v}`).join(" · ")),
      h("dt", {}, "Queue depth"), h("dd", {}, st.queue_depth),
      h("dt", {}, "Last bundle"), h("dd", {}, st.bundle ? `#${st.bundle.sequence} · ${st.bundle.created} · ${st.bundle.description || ""}` : "none"),
      h("dt", {}, "Uptime"), h("dd", {}, `${Math.floor(st.uptime_seconds / 3600)}h ${Math.floor((st.uptime_seconds % 3600) / 60)}m`))));
};

/* ------------------------------------------------------------------ alerts */
VIEWS.alerts = async (main) => {
  const q = S.alertQuery;
  const status = h("select", {}, ["", "new", "acknowledged", "in_progress", "closed", "false_positive"].map((s) => h("option", { value: s, selected: q.status === s }, s || "any status")));
  const severity = h("select", {}, ["", "critical", "high", "medium", "low", "info"].map((s) => h("option", { value: s, selected: q.severity === s }, s || "any severity")));
  const search = h("input", { class: "grow", placeholder: "Search summary, host, source IP, user…", value: q.q || "" });
  const apply = () => { Object.assign(q, { status: status.value, severity: severity.value, q: search.value, offset: 0 }); go("alerts"); };
  search.addEventListener("keydown", (e) => e.key === "Enter" && apply());
  const params = new URLSearchParams({ limit: 50, offset: q.offset || 0 });
  for (const k of ["status", "severity", "q"]) if (q[k]) params.set(k, q[k]);
  const data = await api("/api/v1/alerts?" + params);
  const rows = data.items.map((a) => h("tr", { onclick: () => showAlert(a.id) },
    h("td", { class: "nowrap mono" }, fmt(a.ts)), h("td", {}, sev(a.severity)), h("td", { class: "mono" }, a.rule_id),
    h("td", {}, a.summary), h("td", {}, val(a.host || a.agent_name)), h("td", { class: "mono" }, val(a.source_ip)),
    h("td", {}, h("span", { class: "pill" }, a.status)), h("td", {}, val(a.assignee))));
  const pager = h("div", { class: "pager" }, `${data.total} alert(s)`,
    h("button", { disabled: (q.offset || 0) === 0, onclick: () => { q.offset = Math.max(0, q.offset - 50); go("alerts"); } }, "‹ Prev"),
    h("button", { disabled: (q.offset || 0) + 50 >= data.total, onclick: () => { q.offset = (q.offset || 0) + 50; go("alerts"); } }, "Next ›"));
  main.replaceChildren(h("h1", {}, "Alerts"),
    h("div", { class: "toolbar" }, search, status, severity, h("button", { class: "primary", onclick: apply }, "Apply")),
    h("table", {}, h("thead", {}, h("tr", {}, ["Time", "Severity", "Rule", "Summary", "Host", "Source", "Status", "Assignee"].map((c) => h("th", {}, c)))),
      h("tbody", {}, rows.length ? rows : h("tr", {}, h("td", { colspan: 8, class: "muted" }, "No alerts match.")))), pager);
};

async function showAlert(id) {
  const a = await api(`/api/v1/alerts/${encodeURIComponent(id)}`);
  const setStatus = (s) => async () => { await api(`/api/v1/alerts/${id}`, { method: "PATCH", json: { status: s } }); toast(`Alert ${s}`); showAlert(id); if (S.view === "alerts") go("alerts"); };
  const note = h("textarea", { placeholder: "Add an investigation note…", style: "min-height:70px" });
  const caseSel = h("select", {}, h("option", { value: "" }, "— add to case —"));
  if (can("analyst")) api("/api/v1/cases?status=open").then((c) => c.items.forEach((x) => caseSel.append(h("option", { value: x.id }, x.title))));
  const mitre = a.rule.mitre || {};
  const body = h("div", {},
    h("div", { class: "actions" }, sev(a.rule.severity), h("span", { class: "pill" }, a.status), a.case_id ? h("span", { class: "pill" }, a.case_id) : null),
    h("dl", { class: "kv" },
      h("dt", {}, "Rule"), h("dd", {}, `${a.rule.id} — ${a.rule.name} (level ${a.rule.level})`),
      h("dt", {}, "Description"), h("dd", {}, a.rule.description),
      h("dt", {}, "MITRE ATT&CK"), h("dd", {}, [...(mitre.tactics || []), ...(mitre.techniques || [])].map((t) => h("span", { class: "tag" }, t))),
      h("dt", {}, "Time"), h("dd", {}, `${fmt(a["@timestamp"])} (event ${fmt(a.event_time)})`),
      h("dt", {}, "Agent / host"), h("dd", {}, `${val(a.agent && a.agent.name)} / ${val(a.host && a.host.hostname)}`),
      h("dt", {}, "Source"), h("dd", { class: "mono" }, val(a.source && a.source.ip)),
      h("dt", {}, "User"), h("dd", {}, val(a.user && a.user.name)),
      h("dt", {}, "Assignee"), h("dd", {}, val(a.assignee)),
      a.correlation ? [h("dt", {}, "Correlation"), h("dd", {}, `${a.correlation.type}: ${a.correlation.count || a.correlation.steps} event(s) over ${a.correlation.span_seconds}s` + (a.correlation.distinct_count ? `, ${a.correlation.distinct_count} distinct ${a.correlation.distinct_field}` : ""))] : null,
      a.threat ? [h("dt", {}, "Threat intel"), h("dd", {}, a.threat.indicator.map((i) => `${i.type} ${i.value} (${i.source})`).join("; "))] : null),
    can("analyst") ? h("div", { class: "actions" },
      h("button", { onclick: setStatus("acknowledged") }, "Acknowledge"),
      h("button", { onclick: async () => { await api(`/api/v1/alerts/${id}`, { method: "PATCH", json: { assignee: S.user, status: "in_progress" } }); toast("Assigned to you"); showAlert(id); } }, "Assign to me"),
      h("button", { onclick: setStatus("closed") }, "Close"),
      h("button", { class: "danger", onclick: setStatus("false_positive") }, "False positive"),
      caseSel, h("button", { onclick: async () => { if (!caseSel.value) return; await api(`/api/v1/alerts/${id}`, { method: "PATCH", json: { case_id: caseSel.value } }); toast("Added to case"); showAlert(id); } }, "Link")) : null,
    h("h3", {}, "Raw log"), h("pre", {}, a.full_log || "(structured event)"),
    h("h3", {}, "Notes"), (a.notes || []).map((n) => h("div", { class: "note" }, h("div", { class: "meta" }, `${n.author} · ${fmt(n.ts)}`), n.text)),
    can("analyst") ? h("div", {}, note, h("div", { class: "actions" }, h("button", { class: "primary", onclick: async () => {
      if (!note.value.trim()) return; await api(`/api/v1/alerts/${id}/notes`, { method: "POST", json: { text: note.value } }); showAlert(id); } }, "Add note"))) : null,
    h("h3", {}, "Normalised event"), h("pre", {}, JSON.stringify(a.data, null, 2)));
  openDrawer(a.rule.summary || a.rule.name, body);
}

/* ------------------------------------------------------------------- cases */
VIEWS.cases = async (main) => {
  const data = await api("/api/v1/cases");
  const title = h("input", { placeholder: "Case title", class: "grow" });
  const severity = h("select", {}, ["critical", "high", "medium", "low", "info"].map((s) => h("option", { value: s, selected: s === "medium" }, s)));
  const create = can("analyst") ? h("div", { class: "toolbar" }, title, severity, h("button", { class: "primary", onclick: async () => {
    try { await api("/api/v1/cases", { method: "POST", json: { title: title.value, severity: severity.value } }); toast("Case created"); go("cases"); } catch (e) { toast(e.message, true); } } }, "New case")) : null;
  main.replaceChildren(h("h1", {}, "Cases"), create,
    h("table", {}, h("thead", {}, h("tr", {}, ["Updated", "Severity", "Title", "Status", "Assignee", "Alerts", "Created by"].map((c) => h("th", {}, c)))),
      h("tbody", {}, data.items.length ? data.items.map((c) => h("tr", { onclick: () => showCase(c.id) },
        h("td", { class: "nowrap mono" }, fmt(c.updated)), h("td", {}, sev(c.severity)), h("td", {}, c.title),
        h("td", {}, h("span", { class: "pill" }, c.status)), h("td", {}, val(c.assignee)), h("td", {}, c.alert_count), h("td", {}, c.created_by)))
        : h("tr", {}, h("td", { colspan: 7, class: "muted" }, "No cases.")))));
};

async function showCase(id) {
  const c = await api(`/api/v1/cases/${encodeURIComponent(id)}`);
  const upd = (json) => async () => { await api(`/api/v1/cases/${id}`, { method: "PATCH", json }); toast("Case updated"); showCase(id); go("cases"); };
  openDrawer(c.title, h("div", {},
    h("div", { class: "actions" }, sev(c.severity), h("span", { class: "pill" }, c.status)),
    h("dl", { class: "kv" }, h("dt", {}, "Case"), h("dd", { class: "mono" }, c.id), h("dt", {}, "Assignee"), h("dd", {}, val(c.assignee)),
      h("dt", {}, "Created"), h("dd", {}, `${fmt(c.created)} by ${c.created_by}`), h("dt", {}, "Description"), h("dd", {}, val(c.description))),
    can("analyst") ? h("div", { class: "actions" },
      h("button", { onclick: upd({ assignee: S.user, status: "in_progress" }) }, "Take case"),
      h("button", { class: "primary", onclick: upd({ status: "closed" }) }, "Close case (and its alerts)")) : null,
    h("h3", {}, `Linked alerts (${c.alerts.length})`),
    h("table", {}, h("tbody", {}, c.alerts.map((a) => h("tr", { onclick: () => showAlert(a.id) },
      h("td", { class: "nowrap mono" }, fmt(a.ts)), h("td", {}, sev(a.severity)), h("td", {}, a.summary), h("td", {}, h("span", { class: "pill" }, a.status))))))));
}

/* ------------------------------------------------------------------ agents */
VIEWS.agents = async (main) => {
  const data = await api("/api/v1/agents");
  const tokenBox = h("div", {});
  const enroll = can("admin") ? h("div", { class: "panel" }, h("h2", {}, "Enroll agents"),
    h("p", { class: "muted" }, "Create a one-time enrollment token and run on the endpoint: defsiem agent enroll --enrollment <server>:1515 --ca ca.pem --token-file <file>"),
    h("button", { class: "primary", onclick: async () => {
      const r = await api("/api/v1/enrollment-tokens", { method: "POST", json: { ttl_hours: 24, uses: 1, description: "console" } });
      tokenBox.replaceChildren(h("p", { class: "muted" }, "Token (shown once, valid 24h, single use):"), h("div", { class: "secret" }, r.token)); } }, "Create token"), tokenBox) : null;
  main.replaceChildren(h("h1", {}, "Agents"), enroll,
    h("table", {}, h("thead", {}, h("tr", {}, ["Name", "ID", "Status", "Online", "Last seen", "Address", "OS", "Version", "Events", ""].map((c) => h("th", {}, c)))),
      h("tbody", {}, data.items.length ? data.items.map((a) => h("tr", {},
        h("td", {}, a.name), h("td", { class: "mono" }, a.id), h("td", {}, h("span", { class: "pill " + (a.status === "active" ? "ok" : "bad") }, a.status)),
        h("td", {}, a.connected ? h("span", { class: "pill ok" }, "online") : h("span", { class: "pill" }, "offline")),
        h("td", { class: "nowrap mono" }, fmt(a.last_seen)), h("td", { class: "mono" }, val(a.ip)), h("td", {}, val(a.os)), h("td", {}, val(a.version)),
        h("td", {}, a.events_received),
        h("td", {}, can("admin") && a.status === "active" ? h("button", { class: "danger", onclick: async (e) => { e.stopPropagation();
          if (!confirm(`Revoke agent ${a.name}? It will be disconnected and must re-enroll.`)) return;
          await api(`/api/v1/agents/${a.id}/revoke`, { method: "POST" }); toast("Agent revoked"); go("agents"); } }, "Revoke") : null)))
        : h("tr", {}, h("td", { colspan: 10, class: "muted" }, "No agents enrolled.")))));
};

/* --------------------------------------------------------------- detection */
VIEWS.rules = async (main) => {
  const data = await api("/api/v1/rules");
  const filter = h("input", { class: "grow", placeholder: "Filter rules…" });
  const tbody = h("tbody", {});
  const render = () => {
    const f = filter.value.toLowerCase();
    tbody.replaceChildren(...data.items.filter((r) => !f || JSON.stringify(r).toLowerCase().includes(f)).map((r) => h("tr", { onclick: () => { ruleId.value = r.id; ruleYaml.value = ""; } },
      h("td", { class: "mono nowrap" }, r.id), h("td", {}, sev(r.severity)), h("td", {}, r.name, h("div", { class: "muted" }, r.description)),
      h("td", {}, h("span", { class: "pill" }, r.kind)), h("td", {}, [...(r.mitre.tactics || []), ...(r.mitre.techniques || [])].map((t) => h("span", { class: "tag" }, t))))));
  };
  filter.addEventListener("input", render);
  const ruleId = h("input", { placeholder: "Existing rule id (or paste YAML below)", style: "width:100%" });
  const ruleYaml = h("textarea", { placeholder: "id: TEST-0001\nname: My rule\nlevel: 8\nmatch:\n  all:\n    - {field: event.module, equals: sshd}" });
  const logs = h("textarea", { placeholder: "One raw log line per row" });
  const out = h("div", {});
  const tester = can("analyst") ? h("div", { class: "panel" }, h("h2", {}, "Rule tester"),
    h("p", { class: "muted" }, "Replay sample logs through the decoder and a rule — nothing is stored."),
    ruleId, h("h3", {}, "Rule YAML"), ruleYaml, h("h3", {}, "Sample logs"), logs,
    h("div", { class: "actions" }, h("button", { class: "primary", onclick: async () => {
      try {
        const r = await api("/api/v1/rules/test", { method: "POST", json: { rule_id: ruleId.value || null, rule_yaml: ruleYaml.value || null, logs: logs.value.split("\n").filter((l) => l.trim()) } });
        out.replaceChildren(h("p", {}, `${r.alerts.length} alert(s) from ${r.events.length} event(s)`), h("pre", {}, JSON.stringify({ alerts: r.alerts.map((a) => ({ rule: a.rule.id, summary: a.rule.summary, correlation: a.correlation })), first_event: r.events[0] }, null, 2)));
      } catch (e) { out.replaceChildren(h("p", { class: "error" }, e.message)); } } }, "Run test")), out) : null;
  render();
  main.replaceChildren(h("h1", {}, `Detection rules (${data.items.length})`), tester, h("div", { class: "toolbar" }, filter),
    h("table", {}, h("thead", {}, h("tr", {}, ["ID", "Severity", "Rule", "Type", "MITRE ATT&CK"].map((c) => h("th", {}, c)))), tbody));
};

/* ------------------------------------------------------------------- admin */
VIEWS.admin = async (main) => {
  const [users, audit] = await Promise.all([api("/api/v1/users"), api("/api/v1/audit?limit=100")]);
  const uname = h("input", { placeholder: "username" });
  const upw = h("input", { type: "password", placeholder: "password (12+ chars)" });
  const urole = h("select", {}, users.roles.map((r) => h("option", { value: r, selected: r === "analyst" }, r)));
  const file = h("input", { type: "file", accept: ".tar.gz,.tgz" });
  const bundleOut = h("div", {});
  main.replaceChildren(h("h1", {}, "Administration"),
    h("div", { class: "grid2" },
      h("div", { class: "panel" }, h("h2", {}, "Users"),
        h("table", {}, h("tbody", {}, users.items.map((u) => h("tr", {}, h("td", {}, u.username), h("td", {}, h("span", { class: "pill" }, u.role)),
          h("td", { class: "mono" }, fmt(u.last_login) || "never"), h("td", {}, u.disabled ? h("span", { class: "pill bad" }, "disabled")
            : (u.username !== S.user ? h("button", { class: "danger", onclick: async () => { await api(`/api/v1/users/${u.username}/disable`, { method: "POST" }); go("admin"); } }, "Disable") : null)))))),
        h("div", { class: "form-row" }, uname, upw, urole, h("button", { class: "primary", onclick: async () => {
          try { await api("/api/v1/users", { method: "POST", json: { username: uname.value, password: upw.value, role: urole.value } }); toast("User saved"); go("admin"); } catch (e) { toast(e.message, true); } } }, "Add / update"))),
      h("div", { class: "panel" }, h("h2", {}, "Offline update bundle"),
        h("p", { class: "muted" }, "Import a signed bundle (rules, threat intel, packages) carried across the air gap. Signature, hashes and sequence are verified before anything is installed."),
        h("div", { class: "form-row" }, file, h("button", { class: "primary", onclick: async () => {
          if (!file.files[0]) return; const fd = new FormData(); fd.append("file", file.files[0]);
          try { const r = await api("/api/v1/bundles", { method: "POST", body: fd }); bundleOut.replaceChildren(h("pre", {}, JSON.stringify(r, null, 2))); toast("Bundle imported"); }
          catch (e) { bundleOut.replaceChildren(h("p", { class: "error" }, e.message)); } } }, "Verify & import")), bundleOut)),
    h("div", { class: "panel" }, h("h2", {}, "Audit log"),
      h("table", {}, h("thead", {}, h("tr", {}, ["Time", "Actor", "Action", "Target", "Detail"].map((c) => h("th", {}, c)))),
        h("tbody", {}, audit.items.map((e) => h("tr", {}, h("td", { class: "nowrap mono" }, fmt(e.ts)), h("td", {}, e.actor), h("td", { class: "mono" }, e.action),
          h("td", { class: "mono" }, val(e.target)), h("td", { class: "mono" }, val(e.detail))))))));
};

if (S.token) start(); else logout();
