"use strict";

// Every figure on this page comes from GET /dashboard/stats and GET /audit.
const SERIES = [
  { key: "authenticated", label: "Authenticated", cls: "s1" },
  { key: "step_up_required", label: "Step-up required", cls: "s2" },
  { key: "failed", label: "Failed (password or factor)", cls: "s3" },
  { key: "blocked", label: "Blocked (risk deny or throttled)", cls: "s4" },
];
const SVGNS = "http://www.w3.org/2000/svg";
let auditCursor = null;
let timer = null;
let lastStats = null;

function svg(tag, attrs = {}) {
  const n = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  return n;
}

function cssVar(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }

function bucketLabel(iso, bucket, full) {
  const d = new Date(iso);
  if (bucket === "hour") return full ? d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })
                                    : d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

function niceMax(v) {
  if (v <= 5) return 5;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

// Rect with only the top corners rounded (data end), flat at the baseline.
function topRoundedPath(x, y, w, h, r) {
  r = Math.min(r, w / 2, h);
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
}

function drawTimeline(stats) {
  const box = clear($("timeline"));
  const data = stats.logins.timeline;
  const W = 820, H = 260, L = 40, R = 8, T = 10, B = 28;
  const pw = W - L - R, ph = H - T - B;
  const totals = data.map((d) => SERIES.reduce((s, x) => s + d[x.key], 0));
  const max = niceMax(Math.max(1, ...totals));
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img",
    "aria-label": `Login outcomes per ${stats.bucket}, last ${stats.window_hours} hours. Peak ${Math.max(0, ...totals)} attempts.` });

  for (let i = 0; i <= 4; i++) {          // recessive gridlines + ticks
    const v = (max / 4) * i, y = T + ph - (v / max) * ph;
    root.append(svg("line", { x1: L, x2: W - R, y1: y, y2: y, stroke: cssVar(i === 0 ? "--axis" : "--grid"), "stroke-width": 1 }));
    const t = svg("text", { x: L - 6, y: y + 4, "text-anchor": "end" }); t.textContent = Number.isInteger(v) ? v : v.toFixed(1); root.append(t);
  }

  const slot = pw / data.length, bw = Math.max(2, Math.min(28, slot * 0.7));
  const labelEvery = Math.ceil(data.length / 8);
  const colors = SERIES.map((s) => cssVar(`--${s.cls}`));
  const tip = el("div", { class: "tooltip hidden" });

  data.forEach((d, i) => {
    const x = L + i * slot + (slot - bw) / 2;
    let y = T + ph;
    const stack = SERIES.map((s, k) => ({ ...s, v: d[s.key], color: colors[k] })).filter((s) => s.v > 0);
    stack.forEach((s, k) => {
      const h = (s.v / max) * ph;
      const segH = Math.max(0, h - (k < stack.length - 1 ? 2 : 0));  // 2px surface gap between segments
      y -= h;
      const top = k === stack.length - 1;
      root.append(top ? svg("path", { d: topRoundedPath(x, y, bw, segH, 4), fill: s.color })
                      : svg("rect", { x, y: y + (h - segH), width: bw, height: segH, fill: s.color }));
    });
    if (i % labelEvery === 0) {
      const t = svg("text", { x: x + bw / 2, y: H - 8, "text-anchor": "middle" }); t.textContent = bucketLabel(d.bucket, stats.bucket, false); root.append(t);
    }
    // Hit target: the whole column, wider than the bar.
    const hit = svg("rect", { x: L + i * slot, y: T, width: slot, height: ph, fill: "transparent" });
    hit.addEventListener("mouseenter", () => {
      clear(tip).append(el("b", { text: bucketLabel(d.bucket, stats.bucket, true) }),
        ...SERIES.map((s) => el("div", { class: "r" }, el("span", { text: s.label }), el("span", { text: d[s.key] }))),
        el("div", { class: "r" }, el("span", { text: "Total" }), el("b", { text: totals[i] })));
      tip.classList.remove("hidden");
      const bx = box.getBoundingClientRect(), scale = bx.width / W;
      const left = (L + i * slot + slot) * scale + 8;
      tip.style.left = `${Math.min(left, bx.width - 190)}px`;
      tip.style.top = "8px";
    });
    hit.addEventListener("mouseleave", () => tip.classList.add("hidden"));
    root.append(hit);
  });
  box.append(root, tip);
  if (!totals.some((t) => t > 0)) box.append(el("p", { class: "empty", text: "No login attempts in this window." }));

  // Table view of the same data (accessibility and exact values).
  const tb = el("tbody");
  data.filter((_, i) => totals[i] > 0).forEach((d) => tb.append(el("tr", {},
    el("td", { text: bucketLabel(d.bucket, stats.bucket, true) }), ...SERIES.map((s) => el("td", { class: "num", text: d[s.key] })))));
  clear($("timelineTable")).append(el("table", {},
    el("thead", {}, el("tr", {}, el("th", { text: stats.bucket === "hour" ? "Hour" : "Day" }), ...SERIES.map((s) => el("th", { class: "num", text: s.label })))), tb));
}

function hbars(target, rows, total, opts = {}) {
  const box = clear($(target));
  const max = Math.max(1, ...rows.map((r) => r.value));
  if (!rows.length) return box.append(el("p", { class: "empty", text: opts.empty || "None in this window." }));
  for (const r of rows) {
    const fill = el("div", { class: `fill ${r.cls || ""}` });
    fill.style.width = `${(100 * r.value) / (opts.scaleTo || max)}%`;
    box.append(el("div", { class: `hbar ${r.value === 0 ? "zero" : ""}`, title: r.title || r.label },
      el("span", { class: r.mono ? "mono" : "", text: r.label }), el("div", { class: "track" }, fill),
      el("span", { class: "val", text: total ? `${r.value}` : r.value })));
  }
}

function renderStats(s) {
  lastStats = s;
  $("generated").textContent = `Window: last ${s.window_hours} h · generated ${fmtTime(s.generated_at)} from the lab database`;
  const o = s.logins.by_outcome;
  $("kAttempts").textContent = s.logins.attempts;
  $("kAuth").textContent = o.authenticated;
  $("kBlocked").textContent = o.denied_by_risk + o.throttled;
  $("kStepUp").textContent = `${s.step_up.completed} / ${s.step_up.started}`;
  $("kActive").textContent = s.sessions.active_now;
  $("kLatency").textContent = s.risk.latency_ms.p95 ?? "—";

  drawTimeline(s);

  $("evalCount").textContent = `${s.risk.evaluations} EVALUATIONS`;
  const bandCls = { LOW: "good", MEDIUM: "warning", HIGH: "critical" };
  hbars("bands", Object.entries(s.risk.by_band).map(([k, v]) => ({ label: k, value: v, cls: bandCls[k] })), true);
  const actCls = { ALLOW: "good", STEP_UP: "warning", DENY: "critical" };
  hbars("actions", Object.entries(s.risk.by_action).map(([k, v]) => ({ label: k, value: v, cls: actCls[k] })), true);
  $("meanScore").textContent = s.risk.mean_score === null ? "No evaluations in this window."
    : `Mean risk score ${s.risk.mean_score}. Latency mean ${s.risk.latency_ms.mean} ms, max ${s.risk.latency_ms.max} ms over ${s.risk.latency_ms.samples} evaluations.`;

  const fm = clear($("factorMeans"));
  if (!s.risk.factor_mean_points.length) fm.append(el("p", { class: "empty", text: "No evaluations in this window." }));
  for (const f of s.risk.factor_mean_points) {
    const fill = el("div", { class: "fill" });
    fill.style.width = `${f.weight ? (100 * f.mean_points) / f.weight : 0}%`;
    fm.append(el("div", { class: "meter" }, el("span", { text: f.factor.replace("_", " ") }), el("div", { class: "track" }, fill), el("span", { class: "val", text: `${f.mean_points} / ${f.weight}` })));
  }
  hbars("rules", s.risk.rules_applied.map((r) => ({ label: r.rule, value: r.count, mono: true })), true, { empty: "No mandatory rules fired in this window." });

  const ev = Object.entries(s.security_events.by_type).map(([k, v]) => ({ label: k, value: v, mono: true })).sort((a, b) => b.value - a.value);
  hbars("eventCounts", ev, true);
  const labels = { authenticated: "Authenticated", step_up_required: "Step-up required", failed_password: "Wrong password",
    failed_factor: "Failed factor", denied_by_risk: "Denied by risk policy", throttled: "Throttled (locked out)" };
  hbars("outcomes", Object.entries(o).map(([k, v]) => ({ label: labels[k] || k, value: v })), true);
  hbars("methods", Object.entries(s.sessions.by_method).map(([k, v]) => ({ label: k, value: v, mono: true })).sort((a, b) => b.value - a.value), true, { empty: "No sessions created." });
  hbars("revoked", Object.entries(s.sessions.revoked_by_reason).map(([k, v]) => ({ label: k, value: v, mono: true })).sort((a, b) => b.value - a.value), true, { empty: "No sessions ended." });

  const tb = clear($("critical"));
  if (!s.security_events.recent_critical.length) emptyRow(tb, 6, "No critical events in this window.");
  for (const e of s.security_events.recent_critical) tb.append(auditRow(e, false));
}

function auditRow(e, withSeverity = true) {
  return el("tr", {},
    el("td", { text: fmtTime(e.created_at) }), el("td", { class: "mono", text: e.event_type }),
    withSeverity ? el("td", {}, badge(e.severity)) : null,
    el("td", { text: e.username || "—" }), el("td", { class: "mono", text: e.source_ip || "—" }),
    el("td", { text: e.description || "" }),
    el("td", {}, e.correlation_id ? el("button", { class: "secondary small", text: shortId(e.correlation_id), onclick: () => trace(e.correlation_id) }) : "—"));
}

async function loadAudit(append = false) {
  const p = new URLSearchParams({ limit: "50" });
  for (const [id, key] of [["fSeverity", "severity"], ["fType", "event_type"], ["fUser", "username"], ["fCorr", "correlation_id"]]) {
    const v = $(id).value.trim(); if (v) p.set(key, v);
  }
  if (append && auditCursor) p.set("before_id", auditCursor);
  const r = await api(`/audit?${p}`);
  const tb = $("audit");
  if (!append) clear(tb);
  $("auditScope").textContent = r.scope === "all_users" ? "ALL USERS" : "YOUR EVENTS ONLY";
  if (!r.events.length && !append) emptyRow(tb, 7, "No matching events.");
  r.events.forEach((e) => tb.append(auditRow(e)));
  auditCursor = r.next_before_id;
  $("more").disabled = !auditCursor;
}

async function trace(correlationId) {
  const body = clear($("traceBody"));
  $("traceId").textContent = correlationId;
  $("tracePanel").classList.remove("hidden");
  try {
    const t = await api(`/audit/trace/${encodeURIComponent(correlationId)}`);
    const ev = t.risk_evaluation;
    if (ev) {
      body.append(el("p", {}, el("b", { text: `${ev.username}: risk ${ev.score} (${ev.band}) → ${ev.policy_action}` }),
        el("span", { class: "sub", text: ` · required ${ev.required_auth || "—"}${ev.rules_applied.length ? " · rules " + ev.rules_applied.join(", ") : ""} · ${ev.latency_ms} ms` })));
      for (const f of ev.factors) body.append(el("div", { class: "sub", text: `${f.factor}: +${f.points}/${f.max_points} · ${f.reason}` }));
    }
    if (t.transaction) body.append(el("p", { class: "sub", text: `Step-up ${t.transaction.status}; completed with ${t.transaction.completed_method || "—"}` }));
    const tb = el("tbody");
    t.audit_events.forEach((e) => tb.append(auditRow(e)));
    body.append(el("div", { class: "scroll mt" }, el("table", {}, el("thead", {}, el("tr", {}, ...["Time", "Event", "Severity", "User", "Source IP", "Description", ""].map((h) => el("th", { text: h })))), tb)));
    $("tracePanel").scrollIntoView({ behavior: "smooth" });
  } catch (e) {
    body.append(el("p", { class: "empty", text: e.message }));
  }
}

async function loadSimulations() {
  const sc = clear($("simScenarios")), cs = clear($("simCases"));
  let r;
  try { r = await api("/dashboard/simulations"); } catch (e) { emptyRow(sc, 4, `Could not load: ${e.message}`); return; }
  if (!r.available) { $("simRun").textContent = "no run"; emptyRow(sc, 4, r.message); return; }
  $("simRun").textContent = `${r.totals.cases} cases, attacker got in ${r.totals.attacker_got_in} · ${fmtTime(r.generated_at)}`;
  for (const s of r.scenarios) {
    sc.append(el("tr", {}, el("td", { class: "mono", text: s.scenario }), el("td", { text: String(s.cases) }),
      el("td", {}, badge(String(s.attacker_got_in), s.attacker_got_in ? "bad" : "ok")),
      el("td", { text: `${s.detected} of ${s.cases}` })));
  }
  for (const c of r.cases) {
    const ms = c.time_to_detection_ms;
    cs.append(el("tr", {}, el("td", { class: "mono", text: c.scenario }), el("td", { text: c.case }),
      el("td", {}, badge(c.outcome, c.attacker_obtained_session ? "bad" : "ok")),
      el("td", { class: "mono", text: c.detection_events.join(", ") || "—" }),
      el("td", { text: ms === null || ms === undefined ? "—" : `${ms} ms` })));
  }
}

async function load() {
  try {
    const s = await api(`/dashboard/stats?hours=${$("window").value}`);
    $("denied").classList.add("hidden");
    $("content").classList.remove("hidden");
    renderStats(s);
    await loadAudit(false);
    await loadSimulations();
  } catch (e) {
    $("content").classList.add("hidden");
    const d = $("denied");
    d.classList.remove("hidden");
    clear(d);
    if (e.status === 401) d.append("Sign in first. ", el("a", { href: "/infrastructure-portal", text: "Open the portal" }), ".");
    else if (e.status === 403) d.append("Security monitoring is limited to privileged roles (administrator). Your own events are on ", el("a", { href: "/dashboard", text: "your security dashboard" }), ".");
    else d.append(`Could not load monitoring data: ${e.message}`);
  }
}

function schedule() {
  if (timer) clearInterval(timer);
  const s = Number($("auto").value);
  if (s > 0) timer = setInterval(load, s * 1000);
}

$("window").addEventListener("change", load);
$("auto").addEventListener("change", schedule);
$("refresh").addEventListener("click", load);
$("fApply").addEventListener("click", () => loadAudit(false));
$("more").addEventListener("click", () => loadAudit(true));
$("traceClose").addEventListener("click", () => $("tracePanel").classList.add("hidden"));
$("tableToggle").addEventListener("click", () => {
  const t = $("timelineTable"), hidden = t.classList.toggle("hidden");
  $("tableToggle").textContent = hidden ? "Show table" : "Hide table";
});
$("logoutLink").addEventListener("click", (e) => { e.preventDefault(); logout(); });
window.addEventListener("resize", () => { if (lastStats) drawTimeline(lastStats); });
load();
