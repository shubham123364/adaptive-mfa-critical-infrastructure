// Shared helpers for the Phase 6 pages. All data comes from the backend APIs;
// nothing on these pages is hardcoded sample data.
"use strict";

const $ = (id) => document.getElementById(id);

class ApiError extends Error {
  constructor(status, message, payload) { super(message); this.status = status; this.payload = payload; }
}

async function api(path, opts = {}) {
  const r = await fetch(path, {
    credentials: "same-origin",
    ...opts,
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
  });
  let body;
  try { body = await r.json(); } catch { body = { detail: r.statusText }; }
  if (!r.ok) {
    const d = body.detail;
    let msg;
    if (typeof d === "string") msg = d;
    else if (Array.isArray(d)) msg = d.map((e) => e.msg).join("; ");
    else msg = (d && d.message) || `HTTP ${r.status}`;
    throw new ApiError(r.status, msg, d);
  }
  return body;
}

// Build DOM nodes with textContent only, so API text is never parsed as HTML.
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }

function fmtTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function badge(value, cls) { return el("span", { class: `badge ${cls || value || ""}`, text: value ?? "—" }); }

function notice(node, message, kind = "") {
  node.className = `notice ${kind}`;
  node.textContent = message;
}

function emptyRow(tbody, cols, text) {
  tbody.append(el("tr", {}, el("td", { colspan: cols, class: "empty", text })));
}

async function logout() {
  try { await api("/auth/logout", { method: "POST" }); } catch { /* already signed out */ }
  location.href = "/infrastructure-portal";
}

function shortId(id) { return id ? id.slice(0, 8) : "—"; }
