"use strict";

let pendingRevoke = null;

function meters(factors) {
  return el("div", {}, (factors || []).map((f) => {
    const fill = el("div", { class: "fill" });
    fill.style.width = `${f.max_points ? Math.round((100 * f.points) / f.max_points) : 0}%`;
    return el("div", { class: "meter", title: f.reason || "" },
      el("span", { text: f.factor.replace("_", " ") }),
      el("div", { class: "track" }, fill),
      el("span", { class: "val", text: `${f.points} / ${f.max_points}` }));
  }));
}

function renderEvaluations(list) {
  const box = clear($("evals"));
  if (!list.length) return box.append(el("p", { class: "empty", text: "No risk evaluations recorded for this account yet." }));
  for (const e of list) {
    box.append(el("div", { class: "eval" },
      el("div", { class: "top" },
        el("span", { class: "score", text: e.score }), badge(e.band), badge(e.policy_action),
        el("span", { class: "sub", text: `${fmtTime(e.created_at)} · ${e.source_ip || "no IP"}${e.country_code ? " (" + e.country_code + ")" : ""} · device ${e.device_status || "—"}` }),
        el("button", { class: "secondary small", text: "Trace", onclick: () => trace(e.correlation_id) })),
      meters(e.factors),
      el("div", { class: "sub", text:
        `Required: ${e.required_auth || "—"}${e.allowed_methods && e.allowed_methods.length ? " · allowed: " + e.allowed_methods.join(", ") : ""}` +
        `${e.rules_applied && e.rules_applied.length ? " · rules: " + e.rules_applied.join(", ") : ""}` +
        `${e.latency_ms !== null ? " · evaluated in " + e.latency_ms + " ms" : ""}` })));
  }
}

function renderHistory(rows) {
  const tb = clear($("history"));
  if (!rows.length) return emptyRow(tb, 9, "No sign-in attempts recorded.");
  for (const a of rows) {
    tb.append(el("tr", {},
      el("td", { text: fmtTime(a.created_at) }),
      el("td", {}, badge(a.outcome.replaceAll("_", " "), a.outcome === "authenticated" ? "ok" : (a.outcome.startsWith("step") ? "STEP_UP" : "bad"))),
      el("td", { class: "num", text: a.risk_level === "N/A" ? "—" : a.risk_score }),
      el("td", { text: a.risk_level }),
      el("td", { text: a.authentication_method || "—" }),
      el("td", { class: "mono", text: a.source_ip || "—" }),
      el("td", { text: a.country_code || "—" }),
      el("td", { text: a.device_status || "—" }),
      el("td", {}, a.correlation_id ? el("button", { class: "secondary small", text: shortId(a.correlation_id), onclick: () => trace(a.correlation_id) }) : "—")));
  }
}

function renderEvents(rows) {
  const tb = clear($("events"));
  if (!rows.length) return emptyRow(tb, 3, "No warning or critical events for this account.");
  for (const ev of rows) {
    tb.append(el("tr", { title: ev.description || "" },
      el("td", { text: fmtTime(ev.created_at) }), el("td", { class: "mono", text: ev.event_type }), el("td", {}, badge(ev.severity))));
  }
}

async function trace(correlationId) {
  const body = clear($("traceBody"));
  $("traceId").textContent = correlationId;
  $("tracePanel").classList.remove("hidden");
  try {
    const t = await api(`/audit/trace/${encodeURIComponent(correlationId)}`);
    if (t.risk_evaluation) body.append(el("h2", { text: `Risk ${t.risk_evaluation.score} (${t.risk_evaluation.band}) → ${t.risk_evaluation.policy_action}` }), meters(t.risk_evaluation.factors));
    if (t.transaction) body.append(el("p", { class: "sub", text: `Step-up: ${t.transaction.status}, required ${t.transaction.required_auth}, completed with ${t.transaction.completed_method || "—"}` }));
    const tb = el("tbody");
    for (const ev of t.audit_events) tb.append(el("tr", {}, el("td", { text: fmtTime(ev.created_at) }), el("td", { class: "mono", text: ev.event_type }), el("td", {}, badge(ev.severity)), el("td", { text: ev.description || "" })));
    body.append(el("div", { class: "scroll" }, el("table", {}, el("thead", {}, el("tr", {}, el("th", { text: "Time" }), el("th", { text: "Event" }), el("th", { text: "Severity" }), el("th", { text: "Description" }))), tb)));
    $("tracePanel").scrollIntoView({ behavior: "smooth" });
  } catch (e) {
    body.append(el("p", { class: "empty", text: e.message }));
  }
}

async function loadSessions() {
  const r = await api("/auth/sessions");
  const tb = clear($("sessions"));
  if (!r.sessions.length) return emptyRow(tb, 7, "No sessions.");
  for (const s of r.sessions) {
    tb.append(el("tr", {},
      el("td", { text: fmtTime(s.created_at) }), el("td", { text: s.authentication_method || "—" }),
      el("td", { class: "mono", text: s.source_ip || "—" }), el("td", { text: fmtTime(s.last_seen_at) }),
      el("td", { text: fmtTime(s.expires_at) }),
      el("td", {}, s.current ? badge("current", "ok") : (s.active ? badge("active", "ok") : badge(s.revoked_reason || "ended", "bad"))),
      el("td", {}, s.active && !s.current ? el("button", { class: "danger small", text: "Revoke", onclick: () => revokeSession(s.id) }) : "")));
  }
}

async function revokeSession(id) {
  try { const r = await api(`/auth/sessions/${id}/revoke`, { method: "POST" }); notice($("sessMsg"), r.message, "good"); }
  catch (e) { notice($("sessMsg"), e.message, "bad"); }
  load();
}

async function loadFactors() {
  const r = await api("/mfa/methods");
  const tb = clear($("factors"));
  if (!r.methods.length) return emptyRow(tb, 5, "No factors enrolled. Enroll one in the portal.");
  for (const m of r.methods) {
    tb.append(el("tr", {},
      el("td", { text: m.method_type }), el("td", { text: m.device_name || m.name || "—" }),
      el("td", { text: fmtTime(m.created_at) }), el("td", { text: fmtTime(m.last_used_at) }),
      el("td", {}, el("button", { class: "danger small", text: "Remove", onclick: () => askRevoke(m) }))));
  }
}

function askRevoke(m) {
  pendingRevoke = m;
  $("revokeWhat").textContent = m.method_type;
  $("revokePw").value = "";
  $("revokeBox").classList.remove("hidden");
  $("revokePw").focus();
}

async function doRevoke() {
  if (!pendingRevoke) return;
  try {
    const r = await api(`/mfa/methods/${pendingRevoke.id}/revoke`, { method: "POST", body: JSON.stringify({ password: $("revokePw").value }) });
    notice($("factorMsg"), r.message, "good");
  } catch (e) {
    notice($("factorMsg"), e.message, "bad");
  }
  $("revokePw").value = "";
  pendingRevoke = null;
  $("revokeBox").classList.add("hidden");
  load();
}

async function loadDevices() {
  const r = await api("/devices");
  const tb = clear($("devices"));
  if (!r.devices.length) return emptyRow(tb, 5, "No trusted devices yet. A device becomes trusted after a sign-in completed with a factor.");
  for (const d of r.devices) {
    tb.append(el("tr", {},
      el("td", {}, d.name || "—", d.current ? el("span", { class: "sub", text: " (this browser)" }) : ""),
      el("td", { text: d.trusted_via || "—" }), el("td", { text: fmtTime(d.last_seen_at) }),
      el("td", {}, d.trusted ? badge("trusted", "ok") : badge("revoked", "bad")),
      el("td", {}, d.trusted ? el("button", { class: "danger small", text: "Revoke", onclick: () => revokeDevice(d) }) : "")));
  }
}

async function revokeDevice(d) {
  try {
    const r = await api(`/devices/${d.id}/revoke`, { method: "POST" });
    notice($("deviceMsg"), r.message + (d.current ? " This browser's session has ended." : ""), "good");
  } catch (e) { notice($("deviceMsg"), e.message, "bad"); }
  load();
}

async function load() {
  try {
    const me = await api("/dashboard/me");
    $("signedOut").classList.add("hidden");
    $("content").classList.remove("hidden");
    $("who").textContent = `${me.user.username} · ${me.user.role}`;
    const cs = me.current_session;
    $("sessionLine").textContent = `Signed in with ${cs.authentication_method} at ${fmtTime(cs.created_at)}. Session expires ${fmtTime(cs.expires_at)}, or after ${Math.round(cs.idle_timeout_seconds / 60)} minutes idle.`;
    $("tSessions").textContent = me.counts.active_sessions;
    $("tFactors").textContent = me.counts.enabled_factors;
    $("tDevices").textContent = me.counts.trusted_devices;
    $("tLastRisk").textContent = me.risk_evaluations.length ? `${me.risk_evaluations[0].score} · ${me.risk_evaluations[0].band}` : "—";
    $("monLink").classList.toggle("hidden", !me.user.privileged);
    renderEvaluations(me.risk_evaluations);
    renderHistory(me.login_history);
    renderEvents(me.security_events);
    await Promise.all([loadSessions(), loadFactors(), loadDevices()]);
  } catch (e) {
    if (e.status === 401) {
      $("content").classList.add("hidden");
      $("signedOut").classList.remove("hidden");
    } else {
      notice($("sessMsg"), `Could not load dashboard: ${e.message}`, "bad");
    }
  }
}

$("logoutLink").addEventListener("click", (e) => { e.preventDefault(); logout(); });
$("revokeOthers").addEventListener("click", async () => {
  try { const r = await api("/auth/sessions/revoke-others", { method: "POST" }); notice($("sessMsg"), r.message, "good"); }
  catch (e) { notice($("sessMsg"), e.message, "bad"); }
  load();
});
$("revokeGo").addEventListener("click", doRevoke);
$("revokeCancel").addEventListener("click", () => { pendingRevoke = null; $("revokePw").value = ""; $("revokeBox").classList.add("hidden"); });
$("traceClose").addEventListener("click", () => $("tracePanel").classList.add("hidden"));
load();
