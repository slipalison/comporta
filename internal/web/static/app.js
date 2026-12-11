// Comporta admin UI. No framework and no build step: the file is embedded in
// the Go binary and served under a CSP without 'unsafe-inline', so all markup
// is built here and every value from the API goes through esc(). Every text
// comes from i18n.js.

import { t, lang, setLang, locale, applyStatic, LANGUAGES } from "./i18n.js";

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
// iconNode is icon() as a DOM node, for text set with textContent.
function iconNode(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", `#i-${name}`);
  svg.append(use);
  return svg;
}

// showMessage replaces el's content with an icon and text. Text from the
// server goes in as a text node, never as markup.
function showMessage(el, iconName, text) {
  el.replaceChildren(iconNode(iconName), document.createTextNode(` ${text}`));
}

const icon = (name, cls = "icon") => `<svg class="${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;

const state = {
  meta: { db_types: {}, mcp_clients: [] },
  conns: [],
  activity: {},
  route: "connections",
  auditCursor: 0,
  auditPages: 0,
  auditTimer: null,
  statsTimer: null,
  formDirty: false,
  editing: null,
  masks: [], // the form's protected columns, sorted
  maskMissing: new Set(), // keys the picker found in no column, until the form closes
};

const OPS = [
  { field: "allow_insert", key: "insert", sql: "INSERT" },
  { field: "allow_update", key: "update", sql: "UPDATE" },
  { field: "allow_delete", key: "delete", sql: "DELETE", risky: true },
  { field: "allow_ddl", key: "ddl", sql: "DDL", risky: true },
];
const opLabel = (op) => t("op." + op.key);
const opRisk = (op) => t("risk." + op.key);

// --------------------------------------------------------------------- api
class ApiError extends Error {
  constructor(message, field, status, code, params) {
    super(message);
    this.field = field;
    this.status = status;
    this.code = code;
    this.params = params;
  }

  // localized is the server's message in the current language, when the
  // server sent a code for it; otherwise the server's (English) text.
  get localized() {
    if (!this.code) return this.message;
    const text = t(`srv.${this.code}`, this.params || {});
    return text === `srv.${this.code}` ? this.message : text;
  }
}

// testError is a failed connection test as an ApiError: POST /api/test
// answers 200 {ok: false}, and a validation error also carries the field,
// code and params a 400 would.
const testError = (res) => new ApiError(res.error, res.field, 200, res.code, res.params);

async function api(method, path, body) {
  const opts = { method, headers: {} };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, opts);
  } catch {
    throw new ApiError(t("error.offline"));
  }
  if (res.status === 204) return null;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(data.error || t("error.status", { status: res.status }), data.field, res.status, data.code, data.params);
  return data;
}

// ------------------------------------------------------------------ format
const fmtNumber = (n) => Number(n || 0).toLocaleString(locale());

function fmtAbsolute(ts) {
  const d = new Date(ts);
  return d.toLocaleString(locale(), { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function fmtRelative(ts) {
  const sec = Math.round((Date.now() - new Date(ts).getTime()) / 1000);
  if (sec < 45) return t("time.now");
  const min = Math.round(sec / 60);
  if (min < 60) return t("time.min", { n: min });
  const h = Math.round(min / 60);
  if (h < 24) return t("time.h", { n: h });
  const d = Math.round(h / 24);
  return d === 1 ? t("time.yesterday") : t("time.days", { n: d });
}

function fmtDuration(ms) {
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toLocaleString(locale(), { maximumFractionDigits: 1 })} s`;
}

// Same rule as web.NormalizeName on the server: lower case, spaces, dots and
// hyphens become "_".
const normalizeName = (s) => s.trim().toLowerCase().replace(/[\s.-]+/g, "_");
const NAME_RE = /^[a-z][a-z0-9_]{1,62}$/;

// ------------------------------------------------------------------ toasts
function toast(message, { error = false, action } = {}) {
  const el = document.createElement("div");
  el.className = "toast" + (error ? " is-error" : "");
  if (error) el.setAttribute("role", "alert");
  const text = document.createElement("span");
  text.textContent = message;
  el.append(text);
  if (action) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "btn btn-sm";
    b.textContent = action.label;
    b.addEventListener("click", () => {
      el.remove();
      action.run();
    });
    el.append(b);
  }
  $("#toasts").append(el);
  setTimeout(() => el.remove(), error || action ? 8000 : 4000);
}

// ----------------------------------------------------------------- confirm
function confirmDialog({ title, body, ok }) {
  const dlg = $("#dlg-confirm");
  $("#confirm-title").textContent = title;
  $("#confirm-body").innerHTML = body;
  $("#confirm-ok").textContent = ok;
  dlg.returnValue = "";
  dlg.showModal();
  $("#confirm-cancel").focus();
  return new Promise((resolve) => {
    dlg.addEventListener("close", () => resolve(dlg.returnValue === "ok"), { once: true });
  });
}

// ------------------------------------------------------------------ router
const ROUTES = ["connections", "audit", "clients"];
// Links saved before the routes were in English still open the right page.
const ROUTE_ALIASES = new Map([["conexoes", "connections"], ["auditoria", "audit"], ["clientes", "clients"]]);
const ROUTE_SET = new Set(ROUTES);
const ROUTE_TITLES = { connections: "nav.connections", audit: "nav.audit", clients: "nav.clients" };

function parseHash() {
  const [raw, query = ""] = location.hash.replace(/^#\/?/, "").split("?");
  const path = ROUTE_ALIASES.get(raw) || raw;
  return { route: ROUTE_SET.has(path) ? path : "connections", params: new URLSearchParams(query) };
}

function navigate(fromUser) {
  const { route, params } = parseHash();
  const changed = route !== state.route;
  state.route = route;
  for (const r of ROUTES) $(`#view-${r}`).hidden = r !== route;
  for (const a of $$(".mainnav a")) {
    if (a.dataset.route === route) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  setTitle();
  if (route === "connections") {
    applyConnFilters(params);
    renderConnections();
  }
  if (route === "audit") {
    applyFiltersFromParams(params);
    void loadAudit(true);
  }
  scheduleAudit();
  // Moving focus to the new heading tells screen reader users the page changed.
  if (fromUser && changed) $(`#h-${route}`).focus({ preventScroll: true });
}

function setTitle() {
  document.title = `${t(ROUTE_TITLES[state.route])} · Comporta`;
}

// ------------------------------------------------------------------- stats
async function loadStats() {
  try {
    const s = await api("GET", "api/audit/stats");
    state.activity = s.connections || {};
    state.stats = s;
    renderPulse();
    $("#pulse").hidden = false;
    if (state.route === "connections") renderActivity();
  } catch {
    // The header summary is a convenience: a failed refresh keeps the last values.
  }
}

function renderPulse() {
  const s = state.stats;
  if (!s) return;
  const set = (id, n, key) => {
    const el = $(id);
    const b = document.createElement("b");
    b.textContent = fmtNumber(n);
    el.replaceChildren(b, document.createTextNode(` ${t(key, { n })}`));
    el.classList.toggle("has-value", n > 0);
  };
  set("#pulse-total", s.total, "pulse.calls");
  set("#pulse-denied", s.denied, "pulse.denied");
  set("#pulse-error", s.error, "pulse.errors");
}

// ------------------------------------------------------------- connections
function accessOf(c) {
  if (c.allow_ddl) return "full";
  if (c.allow_insert || c.allow_update || c.allow_delete) return "write";
  return "read";
}

const RISK = {
  full: { cls: "badge-risk-full", icon: "alert" },
  write: { cls: "badge-risk-write", icon: "edit" },
  read: { cls: "badge-risk-read", icon: "lock" },
};

function riskOf(c) {
  const key = accessOf(c);
  return { ...RISK[key], text: t("risk." + key) };
}

function activityHTML(c) {
  const a = state.activity[c.name];
  if (!a?.last_call) return `<span>${esc(t("activity.none"))}</span>`;
  const parts = [`<span>${esc(t("activity.calls", { n: a.calls_24h }))}</span>`];
  if (a.denied_24h) parts.push(`<span class="is-denied">${icon("deny")} ${esc(t("activity.denied", { n: a.denied_24h }))}</span>`);
  if (a.errors_24h) parts.push(`<span class="is-error">${icon("error")} ${esc(t("activity.errors", { n: a.errors_24h }))}</span>`);
  parts.push(`<span title="${esc(fmtAbsolute(a.last_call))}">${esc(t("activity.last", { when: fmtRelative(a.last_call) }))}</span>`);
  return parts.join("");
}

function connCard(c) {
  const info = state.meta.db_types[c.type] || {};
  const risk = riskOf(c);
  const chips = OPS.map((op) => {
    const on = !!c[op.field];
    return `<button type="button" class="chip${op.risky ? " is-risky" : ""}" data-act="perm" data-field="${op.field}" aria-pressed="${on}"
      aria-label="${esc(t("conn.permAria", { sql: op.sql, label: opLabel(op).toLowerCase(), name: c.name }))}" title="${esc(t(on ? "conn.permOn" : "conn.permOff"))}">${icon("check")}${op.sql}</button>`;
  }).join("");
  return `<li class="conn${c.enabled ? "" : " is-off"}" data-id="${c.id}">
    <div class="conn-main">
      <div class="conn-title">
        <h2 class="conn-name">${esc(c.name)}</h2>
        <span class="badge badge-type">${icon("db")}${esc(info.label || c.type)}</span>
        <span class="badge ${risk.cls}">${icon(risk.icon)}${esc(risk.text)}</span>
        ${c.auth === "entra" ? `<span class="badge badge-auth">${icon("lock")}${esc(t("conn.entra"))}</span>` : ""}
        ${maskBadge(c.masks)}
        ${c.enabled ? "" : `<span class="badge">${esc(t("conn.disabled"))}</span>`}
      </div>
      <p class="conn-desc${c.description ? "" : " is-missing"}">${esc(c.description || t("conn.noDescription"))}</p>
      <div class="conn-meta">
        <code class="conn-dsn" title="${esc(c.dsn_masked)}">${esc(c.dsn_masked)}</code>
        ${c.database ? `<span>database: <code>${esc(c.database)}</code></span>` : ""}
        <span>${esc(t("conn.limits", { rows: fmtNumber(c.max_rows), sec: c.timeout_sec }))}</span>
      </div>
    </div>
    <div class="conn-state">
      <label class="switch-label">
        <input type="checkbox" class="switch" data-act="enabled" ${c.enabled ? "checked" : ""} aria-describedby="state-${c.id}">
        <span id="state-${c.id}">${esc(t(c.enabled ? "conn.visible" : "conn.hidden"))}</span>
      </label>
    </div>
    <div class="conn-perms" role="group" aria-label="${esc(t("conn.permsLabel", { name: c.name }))}">
      <span class="conn-perms-label">${esc(t("conn.aiCan"))}</span>
      <span class="chip is-locked" title="${esc(t("conn.selectAlways"))}">${icon("check")}SELECT</span>
      ${chips}
    </div>
    <div class="conn-foot">
      <div class="conn-activity" data-activity>${activityHTML(c)}</div>
      <span class="spacer"></span>
      <button type="button" class="btn btn-sm" data-act="test">${icon("plug")}${esc(t("conn.test"))}</button>
      <button type="button" class="btn btn-sm" data-act="edit">${icon("edit")}${esc(t("conn.edit"))}</button>
      <button type="button" class="btn btn-sm btn-quiet-danger" data-act="delete" aria-label="${esc(t("conn.deleteAria", { name: c.name }))}">${icon("trash")}${esc(t("conn.delete"))}</button>
    </div>
  </li>`;
}

// maskBadge says how many columns of a connection the AI sees only as codes.
// The list is in the tooltip and, for keyboards, touch and screen readers,
// in visually hidden text. Nothing when there are none.
const MASK_TITLE_MAX = 15;
function maskBadge(masks) {
  if (!masks?.length) return "";
  const names = masks.map(maskLabel).sort(byLabel);
  const rest = names.length - MASK_TITLE_MAX;
  const shown = names.slice(0, MASK_TITLE_MAX);
  if (rest > 0) shown.push(t("mask.more", { n: rest }));
  return `<span class="badge badge-mask" title="${esc(t("mask.badgeTitle", { list: shown.join("\n") }))}">${icon("shield")}${esc(t("mask.badge", { n: masks.length }))}<span class="sr-only">${esc(t("mask.badgeList", { list: shown.join(", ") }))}</span></span>`;
}

// ----------------------------------------------------- connection filters
// The list is filtered here, in the page: it holds every connection already,
// and a gateway has tens of them, not thousands.
const CONN_FILTERS = ["q", "type", "access", "state"];

// fold lowers the case and drops accents, so "conexao" finds "Conexão".
const fold = (s) => String(s ?? "").normalize("NFD").replace(/\p{M}/gu, "").toLocaleLowerCase();

function connFilterValues() {
  const f = {};
  for (const k of CONN_FILTERS) f[k] = $(`#cf-${k}`).value.trim();
  return f;
}

const connFiltersActive = () => Object.values(connFilterValues()).some(Boolean);

// connMatches tells whether c passes the filters. Every word of the search
// must appear in the name, description, database, masked address or type;
// "entra" also finds the connections that sign in with Entra ID.
function connMatches(c, f) {
  if (f.type && c.type !== f.type) return false;
  if (f.access && accessOf(c) !== f.access) return false;
  if (f.state === "visible" && !c.enabled) return false;
  if (f.state === "hidden" && c.enabled) return false;
  if (!f.q) return true;
  const label = state.meta.db_types[c.type]?.label || "";
  const entra = c.auth === "entra" ? ["entra id", c.entra?.tenant_id, c.entra?.client_id] : [];
  const hay = fold([c.name, c.description, c.database, c.dsn_masked, c.type, label, ...entra].join("\n"));
  return fold(f.q).split(/\s+/).every((w) => hay.includes(w));
}

// fillConnTypes offers only the database types in use, with how many of each.
function fillConnTypes() {
  const sel = $("#cf-type");
  const cur = sel.value;
  const counts = new Map();
  for (const c of state.conns) counts.set(c.type, (counts.get(c.type) || 0) + 1);
  if (cur && !counts.has(cur)) counts.set(cur, 0);
  const label = (type) => state.meta.db_types[type]?.label || type;
  const types = [...counts.keys()].sort((a, b) => label(a).localeCompare(label(b), locale()));
  sel.replaceChildren(new Option(t("audit.all"), ""), ...types.map((type) => new Option(`${label(type)} (${counts.get(type)})`, type)));
  sel.value = cur;
}

function applyConnFilters(params) {
  for (const k of CONN_FILTERS) {
    const el = $(`#cf-${k}`);
    const v = params.get(k) || "";
    if (el.tagName === "SELECT" && v && ![...el.options].some((o) => o.value === v)) el.add(new Option(v, v));
    el.value = v;
  }
}

function syncConnHash() {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(connFilterValues())) if (v) p.set(k, v);
  const q = p.toString();
  history.replaceState(null, "", "#/connections" + (q ? "?" + q : ""));
}

function clearConnFilters() {
  for (const k of CONN_FILTERS) $(`#cf-${k}`).value = "";
  syncConnHash();
  renderConnections();
  $("#cf-q").focus();
}

let connSearchTimer;
$("#conn-filters").addEventListener("input", (e) => {
  clearTimeout(connSearchTimer);
  const wait = e.target.id === "cf-q" ? 150 : 0;
  connSearchTimer = setTimeout(() => { syncConnHash(); renderConnections(); }, wait);
});
$("#conn-filters").addEventListener("submit", (e) => e.preventDefault());
$("#conn-filters").addEventListener("reset", (e) => { e.preventDefault(); clearConnFilters(); });
$("#cf-clear").addEventListener("click", clearConnFilters);

function renderConnections() {
  $("#conn-loading").hidden = true;
  const total = state.conns.length;
  $("#conn-empty").hidden = total > 0;
  fillConnTypes();
  const active = connFiltersActive();
  // One connection needs no filter; a link with filters still shows them.
  $("#conn-filters").hidden = total < 2 && !active;
  $("#cf-reset").hidden = !active;
  const f = connFilterValues();
  const shown = active ? state.conns.filter((c) => connMatches(c, f)) : state.conns;
  $("#conn-list").innerHTML = shown.map(connCard).join("");
  $("#conn-nomatch").hidden = !(total > 0 && shown.length === 0);
  $("#conn-summary").textContent = active && total > 0 ? t("connf.count", { shown: fmtNumber(shown.length), n: total }) : "";
  const sel = $("#f-connection");
  const cur = sel.value;
  sel.innerHTML = `<option value="">${esc(t("audit.all"))}</option>` + state.conns.map((c) => `<option>${esc(c.name)}</option>`).join("");
  sel.value = cur;
}

function renderActivity() {
  for (const li of $$("#conn-list .conn")) {
    const c = state.conns.find((x) => x.id === Number(li.dataset.id));
    if (c) $("[data-activity]", li).innerHTML = activityHTML(c);
  }
}

async function loadConnections() {
  try {
    state.conns = await api("GET", "api/connections");
    renderConnections();
  } catch (err) {
    showMessage($("#conn-loading"), "error", t("conn.loadFailed", { msg: err.localized }));
  }
}

// savedAuth is how a saved connection signs in, as the API takes it: the
// secret goes blank, which keeps the one on the server.
function savedAuth(c) {
  if (c.auth !== "entra" || !c.entra) return { auth: "" };
  const { tenant_id, client_id, credential, username } = c.entra;
  return { auth: "entra", entra: { tenant_id, client_id, credential, username, secret: "" } };
}

// payload is a saved connection as a PUT body that changes nothing: the
// connection string and the Entra secret go blank, which keeps them.
function payload(c) {
  return {
    name: c.name, type: c.type, description: c.description, dsn: "", database: c.database, enabled: c.enabled,
    allow_insert: c.allow_insert, allow_update: c.allow_update, allow_delete: c.allow_delete, allow_ddl: c.allow_ddl,
    max_rows: c.max_rows, timeout_sec: c.timeout_sec, ...savedAuth(c),
  };
}

// putField saves one field of a connection and offers to undo it.
async function putField(c, field, value, control, { undo = true } = {}) {
  const body = payload(c);
  body[field] = value;
  control?.setAttribute("aria-busy", "true");
  if (control) control.disabled = true;
  try {
    const saved = await api("PUT", `api/connections/${c.id}`, body);
    Object.assign(c, saved);
    renderConnections();
    const op = OPS.find((o) => o.field === field);
    let message = t(value ? "toast.visible" : "toast.hidden", { name: c.name });
    if (op) message = t("toast.permChanged", { sql: op.sql, state: t(value ? "toast.allowed" : "toast.blocked"), name: c.name });
    toast(message, undo ? { action: { label: t("common.undo"), run: () => undoField(c.id, field, !value) } } : {});
    void loadStats();
  } catch (err) {
    if (control) {
      control.removeAttribute("aria-busy");
      control.disabled = false;
      if (control.type === "checkbox") control.checked = !value;
    }
    toast(err.localized, { error: true });
  }
}

function undoField(id, field, value) {
  const c = state.conns.find((x) => x.id === id);
  if (!c) return;
  // The card may be filtered out by now (the change moved it out of the
  // filter); the undo still applies, with no control to mark busy.
  const li = $(`#conn-list .conn[data-id="${id}"]`);
  let control = null;
  if (li) control = field === "enabled" ? $('[data-act="enabled"]', li) : $(`[data-field="${field}"]`, li);
  void putField(c, field, value, control, { undo: false });
}

async function togglePerm(c, field, chip) {
  const op = OPS.find((o) => o.field === field);
  const next = !c[field];
  if (next && op.risky) {
    const ok = await confirmDialog({
      title: t("confirm.allowTitleOn", { sql: op.sql, name: c.name }),
      body: `<p>${esc(opRisk(op))}</p><p>${esc(t("confirm.allowNote"))}</p>`,
      ok: t("confirm.allowOk", { sql: op.sql }),
    });
    if (!ok) return chip.focus();
  }
  await putField(c, field, next, chip);
  ($(`#conn-list .conn[data-id="${c.id}"] [data-field="${field}"]`) || $("#cf-q")).focus();
}

async function testSaved(c, button) {
  button.setAttribute("aria-busy", "true");
  button.disabled = true;
  const label = button.innerHTML;
  button.innerHTML = `<span class="spinner" aria-hidden="true"></span>${esc(t("toast.testing"))}`;
  try {
    const r = await api("POST", "api/test", { id: c.id, type: c.type, database: c.database, ...savedAuth(c) });
    if (r.ok) toast(t("toast.testOk", { name: c.name, ms: fmtDuration(r.ms) }));
    else toast(t("toast.testFail", { name: c.name, msg: testError(r).localized }), { error: true });
  } catch (err) {
    toast(err.localized, { error: true });
  } finally {
    button.innerHTML = label;
    button.removeAttribute("aria-busy");
    button.disabled = false;
  }
}

async function deleteConn(c) {
  const ok = await confirmDialog({
    title: t("confirm.deleteTitle", { name: c.name }),
    body: `<p>${esc(t("confirm.deleteBody1"))}</p><p>${esc(t("confirm.deleteBody2"))}</p>`,
    ok: t("confirm.deleteOk"),
  });
  if (!ok) return;
  try {
    await api("DELETE", `api/connections/${c.id}`);
    toast(t("toast.deleted", { name: c.name }));
    await loadConnections();
    $("#new-conn").focus();
  } catch (err) {
    toast(err.localized, { error: true });
  }
}

$("#conn-list").addEventListener("click", (e) => {
  const el = e.target.closest("[data-act]");
  if (!el || el.dataset.act === "enabled") return;
  const c = state.conns.find((x) => x.id === Number(el.closest(".conn").dataset.id));
  if (!c) return;
  switch (el.dataset.act) {
    case "perm": return togglePerm(c, el.dataset.field, el);
    case "test": return testSaved(c, el);
    case "edit": return openForm(c);
    case "delete": return deleteConn(c);
  }
});

$("#conn-list").addEventListener("change", (e) => {
  if (e.target.dataset.act !== "enabled") return;
  const c = state.conns.find((x) => x.id === Number(e.target.closest(".conn").dataset.id));
  if (!c) return;
  void putField(c, "enabled", e.target.checked, e.target).then(() => {
    ($(`#conn-list .conn[data-id="${c.id}"] [data-act="enabled"]`) || $("#cf-q")).focus();
  });
});

$("#view-connections").addEventListener("click", (e) => {
  if (e.target.closest('[data-act="new"]')) openForm();
});
$("#new-conn").addEventListener("click", () => openForm());

// -------------------------------------------------------------------- form
const form = $("#conn-form");
const dlg = $("#dlg-conn");

function fillTypes() {
  $("#c-type").innerHTML = Object.entries(state.meta.db_types)
    .sort((a, b) => a[1].label.localeCompare(b[1].label))
    .map(([k, v]) => `<option value="${esc(k)}">${esc(v.label)}</option>`)
    .join("");
}

// ------------------------------------------------------ Entra ID (form)
// A service principal signs in with a client secret or a certificate; the
// server gets the token. The fields show only for the types the server says
// support it (meta.db_types[type].entra) and only once Entra ID is chosen.
const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;
const PEM_MAX_BYTES = 32 * 1024; // a certificate with its key is a few KB

const entraSupported = (type) => !!state.meta.db_types[type]?.entra;
const authValue = () => (entraSupported($("#c-type").value) && $("#c-auth-entra").checked ? "entra" : "");
const credValue = () => ($("#c-entra-cred-cert").checked ? "certificate" : "secret");
// normalizeGuid accepts a GUID pasted with braces or spaces around it.
const normalizeGuid = (s) => s.trim().replace(/^\{(.*)\}$/, "$1").trim();

// entraTexts holds what changes with the database type: the one-line help on
// what must exist on the Azure side, and what the username is. SQL Server
// takes no username: the token itself says who the app is.
function entraTexts(type) {
  switch (type) {
    case "postgres":
      return { help: t("entra.helpPostgres"), user: t("entra.userPostgres"), userHint: t("entra.userPostgresHint"), userEmpty: t("valid.userPostgres") };
    case "mysql":
      return { help: t("entra.helpMysql"), user: t("entra.userMysql"), userHint: t("entra.userMysqlHint"), userEmpty: t("valid.userMysql") };
    case "redis":
      return { help: t("entra.helpRedis"), user: t("entra.userRedis"), userHint: t("entra.userRedisHint"), userEmpty: t("valid.userRedis") };
    case "sqlserver":
      return { help: t("entra.helpSqlserver"), none: t("entra.userSqlserver") };
    default:
      return { help: "" };
  }
}

// secretSaved tells whether a blank secret keeps the saved one: the server
// keeps it only while the connection stays on Entra ID with the same kind of
// credential.
function secretSaved() {
  const e = state.editing?.auth === "entra" ? state.editing.entra : null;
  return !!(e?.has_secret && e.credential === credValue());
}

function hintWithSaved(el, saved, text) {
  if (saved) el.replaceChildren(iconNode("ok"), document.createTextNode(` ${t("entra.saved")} ${text}`));
  else el.textContent = text;
}

// updateAuthUI shows the fields for the chosen way to sign in and fits the
// connection string hint to it.
function updateAuthUI() {
  const type = $("#c-type").value;
  const info = state.meta.db_types[type] || {};
  const supported = entraSupported(type);
  const entra = authValue() === "entra";
  $("#auth-field").hidden = !supported;
  $("#entra-fields").hidden = !entra;

  const keep = state.editing ? t("form.dsnKeep") : "";
  const example = (entra && info.entra_dsn_example) || info.dsn_example || "";
  $("#c-dsn-hint").innerHTML = `${esc(keep)}${entra ? esc(t("form.dsnEntra")) + " " : ""}${esc(t("form.dsnFormat"))}<code>${esc(example)}</code>`;
  $("#c-dsn").placeholder = example;
  $("#c-dsn-user-hint").textContent = t(entra ? "form.dsnUserHintEntra" : "form.dsnUserHint");
  setSecretVisible($("#c-dsn"), $("#toggle-dsn"), $("#c-dsn").type === "text");
  setSecretVisible($("#c-entra-secret"), $("#toggle-entra-secret"), $("#c-entra-secret").type === "text");
  if (!entra) return;

  const tx = entraTexts(type);
  $("#entra-help").textContent = tx.help;
  const cert = credValue() === "certificate";
  $("#entra-secret-field").hidden = cert;
  $("#entra-cert-field").hidden = !cert;
  const saved = secretSaved();
  hintWithSaved($("#c-entra-secret-hint"), saved, t("entra.secretHint"));
  hintWithSaved($("#c-entra-cert-hint"), saved, t("entra.certHint"));
  $("#entra-user-field").hidden = !!tx.none;
  $("#entra-user-none").hidden = !tx.none;
  $("#entra-user-none").textContent = tx.none || "";
  if (!tx.none) {
    $("#c-entra-user-label").textContent = tx.user;
    $("#c-entra-user-hint").textContent = tx.userHint;
  }
}

// pemProblem checks the PEM before it goes to the server, for the mistakes
// that are easy to see here: no certificate, no key, or a key with a password.
function pemProblem(pem) {
  if (!pem.includes("-----BEGIN CERTIFICATE-----")) return t("valid.pemNoCert");
  if (/-----BEGIN ENCRYPTED PRIVATE KEY-----|Proc-Type:\s*4,ENCRYPTED/.test(pem)) return t("valid.pemEncrypted");
  if (!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(pem)) return t("valid.pemNoKey");
  return "";
}

// The checks of the Entra fields: each returns the problem with its value,
// or "". An empty field only counts on submit, never just because focus
// left it.
const emptyProblem = (submit, message) => (submit ? message : "");

// secretInput is where the secret is typed: the PEM box for a certificate.
const secretInput = () => (credValue() === "certificate" ? $("#c-entra-cert") : $("#c-entra-secret"));

function tenantProblem(submit) {
  const v = $("#c-entra-tenant").value.trim();
  if (!v) return emptyProblem(submit, t("valid.tenantEmpty"));
  return GUID_RE.test(normalizeGuid(v)) || DOMAIN_RE.test(v) ? "" : t("valid.tenantInvalid");
}

function clientProblem(submit) {
  const v = normalizeGuid($("#c-entra-client").value);
  if (!v) return emptyProblem(submit, t("valid.clientEmpty"));
  return GUID_RE.test(v) ? "" : t("valid.clientInvalid");
}

function userProblem(submit) {
  const type = $("#c-type").value;
  const tx = entraTexts(type);
  if (tx.none) return ""; // SQL Server: no user
  const v = $("#c-entra-user").value.trim();
  if (!v) return emptyProblem(submit, tx.userEmpty);
  return type === "redis" && !GUID_RE.test(normalizeGuid(v)) ? t("valid.objectId") : "";
}

function secretProblem(submit) {
  const cert = credValue() === "certificate";
  const v = secretInput().value.trim();
  if (v) return cert ? pemProblem(v) : "";
  if (!submit || secretSaved()) return "";
  return t(cert ? "valid.certEmpty" : "valid.secretEmpty");
}

const ENTRA_CHECKS = {
  "entra.tenant_id": tenantProblem,
  "entra.client_id": clientProblem,
  "entra.username": userProblem,
  "entra.secret": secretProblem,
};

// checkEntraField validates one Entra field and shows or clears its error.
function checkEntraField(field, { submit = false, quiet = false } = {}) {
  const problem = ENTRA_CHECKS[field](submit);
  if (problem && quiet) return false;
  setFieldError(field, problem);
  return !problem;
}

const ENTRA_FIELDS = ["entra.tenant_id", "entra.client_id", "entra.secret", "entra.username"];

// validateEntra checks every Entra field and returns whether all are fine.
function validateEntra() {
  if (authValue() !== "entra") return true;
  let ok = true;
  for (const f of ENTRA_FIELDS) ok = checkEntraField(f, { submit: true }) && ok;
  return ok;
}

function entraBody(type) {
  return {
    tenant_id: $("#c-entra-tenant").value.trim(),
    client_id: normalizeGuid($("#c-entra-client").value),
    credential: credValue(),
    secret: secretInput().value.trim(),
    username: entraTexts(type).none ? "" : $("#c-entra-user").value.trim(),
  };
}

async function loadPemFile(file) {
  if (file.size > PEM_MAX_BYTES) {
    setFieldError("entra.secret", t("valid.fileTooBig"));
    return $("#c-entra-cert").focus();
  }
  let text;
  try {
    text = await file.text();
  } catch {
    setFieldError("entra.secret", t("valid.fileRead"));
    return $("#c-entra-cert").focus();
  }
  $("#c-entra-cert").value = text.trim();
  $("#c-entra-file-name").textContent = t("entra.fileLoaded", { name: file.name });
  state.formDirty = true;
  clearTest();
  if (!checkEntraField("entra.secret")) $("#c-entra-cert").focus();
}

function onTypeChange() {
  const type = $("#c-type").value;
  // A type without Entra ID goes back to the user and password in the string.
  if (!entraSupported(type)) $("#c-auth-password").checked = true;
  for (const f of ["auth", "entra.username"]) setFieldError(f, "");
  updateAuthUI();
  $("#db-field").hidden = type !== "mongodb";
  setFieldError("masks", "");
  updateMaskUI();
  clearTest();
}

// --------------------------------------------- protected columns (form)
// The AI sees the values of these columns only as stable codes (masked:…).
// The fieldset shows for the types the server says can do it
// (meta.db_types[type].mask); this release knows two ways.
const MASK_MODES = new Set(["origin", "strict"]);
// More chips than this fold behind "+N more": a few lines at any width.
const narrow = matchMedia("(max-width: 720px)");
const maskChipsShown = () => (narrow.matches ? 4 : 8);
const maskField = $("#mask-field");
const maskChips = $("#mask-chips");
const maskMore = $("#mask-more");
const maskChoose = $("#mask-choose");
// The "+N more" toggle: aria-expanded is the one place its state lives.
const maskOpen = () => maskMore.getAttribute("aria-expanded") === "true";
const setMaskOpen = (open) => maskMore.setAttribute("aria-expanded", String(open));

function maskMode(type) {
  const mode = state.meta.db_types[type]?.mask;
  return MASK_MODES.has(mode) ? mode : "";
}
const maskLabel = (m) => `${m.object}.${m.field}`;
// maskKey tells two columns apart the way the server does: any case.
const maskKey = (m) => `${m.object}\u0000${m.field}`.toLowerCase();
const byLabel = (a, b) => a.localeCompare(b, locale(), { numeric: true });
const byMaskLabel = (a, b) => byLabel(maskLabel(a), maskLabel(b));
const plainMask = ({ object, field }) => ({ object, field });

// setMasks keeps one of each column, sorted, so a long list reads in order.
function setMasks(list) {
  const seen = new Map();
  for (const m of list) seen.set(maskKey(m), plainMask(m));
  state.masks = [...seen.values()].sort(byMaskLabel);
}

// missingNote marks a column the database does not have: an icon, and the
// words for screen readers (the title carries them for the mouse).
const missingNote = () => `<span class="mask-missing">${icon("alert")}<span class="sr-only">${esc(t("mask.missing"))}</span></span>`;

function maskChip(m, i) {
  const name = maskLabel(m);
  const missing = state.maskMissing.has(maskKey(m));
  const title = missing ? `${name}: ${t("mask.missing")}` : name;
  return `<li class="chip mask-chip" title="${esc(title)}"><span class="mask-name"><span class="mask-obj">${esc(m.object)}.</span><span>${esc(m.field)}</span></span>${missing ? missingNote() : ""}<button type="button" class="mask-x" data-i="${i}" aria-label="${esc(t("mask.remove", { col: name }))}" title="${esc(t("mask.remove", { col: name }))}">${icon("close")}</button></li>`;
}

function renderMasks() {
  const n = state.masks.length;
  const shown = maskChipsShown();
  const rest = n - shown;
  if (rest <= 0) setMaskOpen(false);
  const open = maskOpen();
  maskChips.innerHTML = (open ? state.masks : state.masks.slice(0, shown)).map((m, i) => maskChip(m, i)).join("");
  maskChips.hidden = n === 0;
  maskMore.hidden = rest <= 0;
  maskMore.textContent = open ? t("mask.less") : t("mask.more", { n: rest });
  if (open || rest <= 0) maskMore.removeAttribute("aria-label");
  else maskMore.setAttribute("aria-label", t("mask.moreAria", { n: rest }));
  $("span", maskChoose).textContent = t(n ? "mask.edit" : "mask.protect");
  renderMaskHelp(n);
}

// renderMaskHelp: while nothing is protected the section is one line, an
// invitation and the button; what the AI gets is said once there is a chip.
function renderMaskHelp(n) {
  const mode = maskMode($("#c-type").value);
  const help = $("#mask-help");
  // Markup from i18n.js only: the sentence shows what a code looks like.
  const sentence = mode === "strict" ? "mask.strict" : "mask.origin";
  help.innerHTML = mode && n ? t(sentence) : "";
  help.hidden = !n;
  $("#mask-none").hidden = n > 0;
  maskField.setAttribute("aria-describedby", n ? "mask-help" : "mask-none");
}

function updateMaskUI() {
  maskField.hidden = !maskMode($("#c-type").value);
  renderMasks();
}

// Removing a chip moves focus to the next one, or the one before, or the
// button, so the keyboard never lands on nothing.
maskChips.addEventListener("click", (e) => {
  const x = e.target.closest(".mask-x");
  if (!x) return;
  const i = Number(x.dataset.i);
  state.masks.splice(i, 1);
  state.formDirty = true;
  setFieldError("masks", "");
  renderMasks();
  const xs = $$(".mask-x", maskChips);
  (xs[i] || xs[i - 1] || maskChoose).focus();
});
maskMore.addEventListener("click", () => {
  setMaskOpen(!maskOpen());
  renderMasks();
});
maskChoose.addEventListener("click", () => openPicker());

// FIELDS maps the API's field names (fieldError.Field) to the control that
// shows the error. The Entra secret is the input or the PEM box, whichever is
// in use; a radio group puts the error on its checked radio.
const FIELDS = {
  name: () => "c-name", dsn: () => "c-dsn", max_rows: () => "c-rows", timeout_sec: () => "c-timeout", type: () => "c-type",
  auth: () => ["c-auth-entra", "c-auth-err"],
  "entra.tenant_id": () => "c-entra-tenant",
  "entra.client_id": () => "c-entra-client",
  "entra.credential": () => [credValue() === "certificate" ? "c-entra-cred-cert" : "c-entra-cred-secret", "c-entra-cred-err"],
  "entra.secret": () => (credValue() === "certificate" ? "c-entra-cert" : "c-entra-secret"),
  "entra.username": () => "c-entra-user",
  masks: () => ["mask-choose", "c-masks-err"],
};

function setFieldError(name, message) {
  const ids = FIELDS[name]?.();
  if (!ids) return false;
  const [id, errId] = Array.isArray(ids) ? ids : [ids, `${ids}-err`];
  const input = $(`#${id}`);
  // A field the form is not showing cannot hold the error: the caller falls
  // back to the message at the top of the form.
  if (!input || (message && input.closest("[hidden]"))) return false;
  if (message) input.setAttribute("aria-invalid", "true");
  else input.removeAttribute("aria-invalid");
  const box = $(`#${errId}`);
  if (box) {
    box.textContent = message || "";
    box.hidden = !message;
  }
  return true;
}

function clearErrors() {
  for (const f of Object.keys(FIELDS)) setFieldError(f, "");
  // The radios that are not checked may still carry an old mark.
  for (const el of $$('input[type="radio"][aria-invalid]', form)) el.removeAttribute("aria-invalid");
  $("#form-error").hidden = true;
}

// focusFirstError moves focus to the first field with an error, in the
// order of the form.
function focusFirstError() {
  $('[aria-invalid="true"]', form)?.focus();
}

function clearTest() {
  const r = $("#test-result");
  r.className = "test-result";
  r.textContent = "";
}

function openForm(c) {
  state.editing = c || null;
  clearErrors();
  form.reset();
  $("#dlg-conn-title").textContent = c ? t("form.editTitle", { name: c.name }) : t("form.newTitle");
  $("#save-btn").textContent = t(c ? "form.save" : "form.create");
  $("#c-type").value = c?.type || "postgres";
  $("#c-name").value = c?.name || "";
  $("#c-desc").value = c?.description || "";
  $("#c-dsn").value = "";
  $("#c-dsn").required = !c;
  setSecretVisible($("#c-dsn"), $("#toggle-dsn"), false);
  const e = c?.auth === "entra" ? c.entra || {} : null;
  $("#c-auth-entra").checked = !!e;
  $("#c-auth-password").checked = !e;
  $("#c-entra-tenant").value = e?.tenant_id || "";
  $("#c-entra-client").value = e?.client_id || "";
  $("#c-entra-cred-cert").checked = e?.credential === "certificate";
  $("#c-entra-cred-secret").checked = e?.credential !== "certificate";
  $("#c-entra-user").value = e?.username || "";
  // The secret is write-only, like the connection string.
  $("#c-entra-secret").value = "";
  $("#c-entra-cert").value = "";
  $("#c-entra-file-name").textContent = "";
  setSecretVisible($("#c-entra-secret"), $("#toggle-entra-secret"), false);
  $("#c-db").value = c?.database || "";
  $("#c-rows").value = c?.max_rows || Math.min(100, state.meta.max_rows_cap || 100);
  $("#c-rows").max = state.meta.max_rows_cap;
  $("#c-rows-hint").textContent = t("form.rowsHint", { cap: fmtNumber(state.meta.max_rows_cap) });
  $("#c-timeout").value = c?.timeout_sec || 30;
  for (const op of OPS) $(`#c-${op.key}`).checked = !!c?.[op.field];
  $("#c-enabled").checked = c ? c.enabled : true;
  setMasks(c?.masks || []);
  state.maskMissing = new Set();
  setMaskOpen(false);
  onTypeChange();
  state.formDirty = false;
  dlg.showModal();
  (c ? $("#c-desc") : $("#c-type")).focus();
}

function formBody() {
  const type = $("#c-type").value;
  const auth = authValue();
  return {
    name: normalizeName($("#c-name").value), type, description: $("#c-desc").value.trim(), dsn: $("#c-dsn").value.trim(),
    database: type === "mongodb" ? $("#c-db").value.trim() : "", enabled: $("#c-enabled").checked,
    allow_insert: $("#c-insert").checked, allow_update: $("#c-update").checked,
    allow_delete: $("#c-delete").checked, allow_ddl: $("#c-ddl").checked,
    max_rows: Number($("#c-rows").value), timeout_sec: Number($("#c-timeout").value),
    auth, ...(auth ? { entra: entraBody(type) } : {}),
    // Sent even for a type that cannot mask: the server then refuses a
    // non-empty list, rather than the form dropping it without a word.
    masks: state.masks.map(plainMask),
  };
}

// testBody is what POST /api/test and POST /api/columns take: the saved
// connection's id when editing (its secrets stay on the server), plus what
// the form holds now.
function testBody() {
  const b = formBody();
  return { id: state.editing?.id || 0, type: b.type, dsn: b.dsn, database: b.database, auth: b.auth, ...(b.entra ? { entra: b.entra } : {}) };
}

function validateName({ quiet = false } = {}) {
  const input = $("#c-name");
  const value = normalizeName(input.value);
  if (value !== input.value && value) input.value = value;
  let problem = "";
  if (!value) problem = t("valid.nameEmpty");
  else if (!NAME_RE.test(value)) problem = t("valid.nameInvalid");
  if (problem) {
    if (!quiet) setFieldError("name", problem);
    return false;
  }
  setFieldError("name", "");
  return true;
}

// setSecretVisible shows or masks a write-only input (the connection string,
// the client secret) and labels its toggle button.
function setSecretVisible(input, button, show) {
  input.type = show ? "text" : "password";
  button.setAttribute("aria-pressed", String(show));
  $("span", button).textContent = t(show ? "form.hide" : "form.show");
}

$("#c-type").addEventListener("change", onTypeChange);
$("#c-name").addEventListener("blur", () => { if ($("#c-name").value) validateName(); });
$("#c-name").addEventListener("input", () => { if ($("#c-name").getAttribute("aria-invalid")) validateName({ quiet: true }); });
$("#c-dsn").addEventListener("input", () => { setFieldError("dsn", ""); clearTest(); });
$("#toggle-dsn").addEventListener("click", () => setSecretVisible($("#c-dsn"), $("#toggle-dsn"), $("#c-dsn").type === "password"));
$("#toggle-entra-secret").addEventListener("click", () => {
  setSecretVisible($("#c-entra-secret"), $("#toggle-entra-secret"), $("#c-entra-secret").type === "password");
});
form.addEventListener("input", () => { state.formDirty = true; });

// Choosing how to sign in, or the kind of credential, redraws the fields.
form.addEventListener("change", (e) => {
  const name = e.target.name;
  if (name !== "auth" && name !== "entra_credential") return;
  state.formDirty = true;
  setFieldError(name === "auth" ? "auth" : "entra.credential", "");
  if (name === "entra_credential") setFieldError("entra.secret", "");
  clearTest();
  updateAuthUI();
});

// Each Entra field is checked when focus leaves it (format only) and its
// error goes away while typing, as soon as the value is right.
const ENTRA_INPUTS = { "c-entra-tenant": "entra.tenant_id", "c-entra-client": "entra.client_id", "c-entra-user": "entra.username", "c-entra-secret": "entra.secret", "c-entra-cert": "entra.secret" };
for (const [id, field] of Object.entries(ENTRA_INPUTS)) {
  const input = $(`#${id}`);
  input.addEventListener("blur", () => {
    if (id === "c-entra-tenant" || id === "c-entra-client" || id === "c-entra-user") {
      const v = input.value.trim();
      // Show the canonical form of a pasted GUID: no braces, no spaces.
      if (GUID_RE.test(normalizeGuid(v))) input.value = normalizeGuid(v);
    }
    if (input.value.trim()) checkEntraField(field);
  });
  input.addEventListener("input", () => {
    clearTest();
    if (input.getAttribute("aria-invalid")) checkEntraField(field, { quiet: true });
  });
}
$("#c-entra-load").addEventListener("click", () => $("#c-entra-file").click());
$("#c-entra-file").addEventListener("change", (e) => {
  const file = e.target.files?.[0];
  if (file) void loadPemFile(file);
  e.target.value = ""; // choosing the same file again reads it again
});

// Turning on a risky permission in the form explains what it means.
for (const op of OPS.filter((o) => o.risky)) {
  $(`#c-${op.key}`).addEventListener("change", async (e) => {
    if (!e.target.checked) return;
    const ok = await confirmDialog({ title: t("confirm.allowTitle", { sql: op.sql }), body: `<p>${esc(opRisk(op))}</p>`, ok: t("confirm.allowOk", { sql: op.sql }) });
    e.target.checked = ok;
    e.target.focus();
  });
}

$("#test-btn").addEventListener("click", async () => {
  const r = $("#test-result");
  const b = testBody();
  clearTest();
  const entraOk = validateEntra();
  if (!b.dsn && !state.editing) setFieldError("dsn", t("valid.dsnTest"));
  if (!entraOk || (!b.dsn && !state.editing)) return focusFirstError();
  const btn = $("#test-btn");
  btn.setAttribute("aria-busy", "true");
  btn.disabled = true;
  r.className = "test-result";
  r.innerHTML = `<span class="spinner" aria-hidden="true"></span>${esc(t("form.testing"))}`;
  try {
    const res = await api("POST", "api/test", b);
    if (!res.ok) throw testError(res);
    r.className = "test-result is-ok";
    showMessage(r, "ok", t("form.testOk", { ms: fmtDuration(res.ms) }));
  } catch (err) {
    // A validation error points at a field; anything else shows here.
    if (err.field && setFieldError(err.field, err.localized)) {
      r.className = "test-result";
      r.textContent = "";
      focusFirstError();
    } else {
      r.className = "test-result is-error";
      showMessage(r, "error", err.localized);
    }
  } finally {
    btn.removeAttribute("aria-busy");
    btn.disabled = false;
  }
});

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearErrors();
  const body = formBody();
  const nameOk = validateName();
  const entraOk = validateEntra();
  if (!body.dsn && !state.editing) setFieldError("dsn", t("valid.dsnEmpty"));
  if (!nameOk || !entraOk || (!body.dsn && !state.editing)) return focusFirstError();
  const save = $("#save-btn");
  save.setAttribute("aria-busy", "true");
  save.disabled = true;
  try {
    if (state.editing) await api("PUT", `api/connections/${state.editing.id}`, body);
    else await api("POST", "api/connections", body);
    state.formDirty = false;
    dlg.close();
    clearSecrets();
    toast(t(state.editing ? "toast.updated" : "toast.created", { name: body.name }));
    await loadConnections();
    void loadStats();
  } catch (err) {
    nameMaskInError(err, body.masks);
    if (err.field && setFieldError(err.field, err.localized)) {
      focusFirstError();
    } else {
      const box = $("#form-error");
      box.textContent = err.localized;
      box.hidden = false;
      box.scrollIntoView({ block: "nearest" });
    }
  } finally {
    save.removeAttribute("aria-busy");
    save.disabled = false;
  }
});

// nameMaskInError gives srv.mask_invalid the column it is about: the server
// sends only its position in the list.
function nameMaskInError(err, masks) {
  if (err.code !== "mask_invalid") return;
  const i = Number(err.params?.index);
  err.params = { ...err.params, column: masks[i] ? maskLabel(masks[i]) : `#${i + 1}` };
}

async function closeForm() {
  if (state.formDirty) {
    const ok = await confirmDialog({ title: t("confirm.discardTitle"), body: `<p>${esc(t("confirm.discardBody"))}</p>`, ok: t("confirm.discardOk") });
    if (!ok) return;
  }
  state.formDirty = false;
  dlg.close();
}

// clearSecrets empties what the form must not keep once closed: the
// connection string and the Entra ID secret or PEM, write-only like on the
// server. A closed dialog is still in the page.
function clearSecrets() {
  for (const id of ["c-dsn", "c-entra-secret", "c-entra-cert", "c-entra-file"]) $(`#${id}`).value = "";
  $("#c-entra-file-name").textContent = "";
}

for (const b of $$("[data-close]", dlg)) b.addEventListener("click", closeForm);
dlg.addEventListener("close", () => {
  clearSecrets();
  state.masks = [];
  state.maskMissing = new Set();
});
dlg.addEventListener("cancel", (e) => {
  e.preventDefault();
  void closeForm();
});

// ----------------------------------------------------------- column picker
// A dialog over the form: one search across every table (POST /api/columns,
// the test's body plus q), the suggested columns first, and a box to add a
// column by name when the database does not answer or does not list it.
// What is ticked here reaches the form only with "Use N columns".
const pickDlg = $("#dlg-mask");
const pickQ = $("#pick-q");
const pickStatus = $("#pick-status");
const pickResults = $("#pick-results");
const pickManual = $("#pick-manual");
const pickManualField = $("#pick-manual-field");
const PICK_WAIT_MS = 250;
const MASK_PART_MAX = 200; // the server's limit for object and field

// pick is the picker's state while it is open: the chosen columns by key (in
// the order chosen), the last answer, a problem to show instead, and the rows
// drawn, which the checkboxes point at by index.
// missing holds the keys of chosen columns the database last said it lacks.
const pick = { sel: new Map(), res: null, problem: null, rows: [], seq: 0, timer: 0, first: true, missing: new Set() };

function openPicker() {
  resetPicker();
  pick.sel = new Map(state.masks.map((m) => [maskKey(m), m]));
  updatePickUse();
  pickDlg.showModal();
  pickQ.focus();
  void searchColumns();
}

// resetPicker forgets everything the picker held; an answer still on its
// way is dropped when it arrives.
function resetPicker() {
  clearTimeout(pick.timer);
  pick.seq++;
  Object.assign(pick, { sel: new Map(), res: null, problem: null, rows: [], first: true, missing: new Set() });
  pickQ.value = "";
  pickManual.value = "";
  setManualError("");
  pickResults.replaceChildren();
  pickResults.after(pickManualField);
  pickResults.removeAttribute("aria-busy");
  setPickStatus("");
  setSearchShown(true);
  pickDlg.classList.remove("has-list");
}

// setPickStatus shows a count or a note, or an error: an alert, with the
// database's own message on a second, smaller line.
function setPickStatus(text, { error = false, detail = "" } = {}) {
  pickStatus.classList.toggle("is-error", error);
  if (error) pickStatus.setAttribute("role", "alert");
  else pickStatus.removeAttribute("role");
  if (!error) {
    pickStatus.textContent = text;
    return;
  }
  const line = document.createElement("span");
  showMessage(line, "error", text);
  pickStatus.replaceChildren(line);
  if (!detail) return;
  const small = document.createElement("small");
  small.className = "pick-detail";
  small.textContent = detail;
  pickStatus.append(small);
}

// The primary button says what it does: apply the choice, or just close
// when there is nothing to apply.
function updatePickUse() {
  const n = pick.sel.size;
  const same = n === state.masks.length && state.masks.every((m) => pick.sel.has(maskKey(m)));
  $("#pick-use").textContent = n === 0 && same ? t("common.close") : t("pick.apply", { n });
}

// Without a connection string there is nothing to search: adding by name
// is the way, so the search box steps aside.
function setSearchShown(shown) {
  pickQ.closest(".input-icon").hidden = !shown;
  $('label[for="pick-q"]').hidden = !shown;
}

// columnsProblem is what to say instead of the list, or null.
function columnsProblem(res) {
  if (!res.ok) return { text: t("pick.failed"), detail: testError(res).localized, error: true };
  return res.supported === false ? { text: t("pick.unsupported") } : null;
}

async function searchColumns() {
  clearTimeout(pick.timer);
  const seq = ++pick.seq;
  // Nothing to connect to yet: a note, not an error.
  if (!state.editing && !$("#c-dsn").value.trim()) {
    setSearchShown(false);
    showColumns(null, { text: t("pick.needDsn") });
    return pickManual.focus();
  }
  pickResults.setAttribute("aria-busy", "true");
  if (!pick.res && !pick.problem) pickStatus.innerHTML = `<span class="spinner" aria-hidden="true"></span>${esc(t("pick.searching"))}`;
  let res = null;
  let problem;
  try {
    // The chosen columns go along: the answer says which match no column.
    res = await api("POST", "api/columns", { ...testBody(), q: pickQ.value.trim(), masks: [...pick.sel.values()] });
    problem = columnsProblem(res);
  } catch (err) {
    problem = { text: t("pick.failed"), detail: err.localized, error: true };
  }
  // A newer search, or closing the picker, makes this answer stale.
  if (seq !== pick.seq) return;
  pickResults.removeAttribute("aria-busy");
  showColumns(problem ? null : res, problem);
  // The database did not answer the first search: adding by name is next.
  if (problem?.error && pick.first) pickManual.focus();
  pick.first = false;
}

function showColumns(res, problem) {
  pick.res = res;
  pick.problem = problem;
  // No "missing" in the answer means the server could not tell: mark none.
  if (res) pick.missing = new Set((res.missing || []).map(maskKey));
  renderPick();
}

function pickStatusText() {
  const n = pick.res?.columns?.length || 0;
  if (!pick.res) return "";
  if (n === 0) return t("pick.empty");
  return t(pick.res.truncated ? "pick.truncated" : "pick.count", { n });
}

function pickRow(c) {
  const i = pick.rows.push(c) - 1;
  const type = c.type ? `<small class="pick-type">${esc(c.type)}</small>` : "";
  return `<li><label class="pick-row" title="${esc(maskLabel(c))}"><input type="checkbox" data-i="${i}"${pick.sel.has(maskKey(c)) ? " checked" : ""}>
    <span class="pick-name"><b>${esc(c.field)}</b> <span class="muted">${esc(c.object)}</span></span>${type}${pickMissing(c)}</label></li>`;
}

// pickMissing tells, inside the row (so in its accessible name too), that
// the database has no such column.
function pickMissing(c) {
  if (!pick.missing.has(maskKey(c))) return "";
  return `<small class="pick-missing">${icon("alert")}${esc(t("mask.missing"))}</small>`;
}

function pickGroup(title, list, all = "") {
  if (!list.length) return "";
  return `<fieldset class="pick-group"><legend>${esc(title)}</legend>${all}<ul class="pick-list">${list.map((c) => pickRow(c)).join("")}</ul></fieldset>`;
}

// renderPick draws the answer: first the chosen columns it does not hold
// (saved, added by name or ticked in an earlier search) that match the
// search, then the suggested ones, then the rest.
function renderPick() {
  const cols = pick.res?.columns || [];
  const listed = new Set(cols.map(maskKey));
  const q = fold(pickQ.value.trim());
  const chosen = [...pick.sel.values()].filter((m) => !listed.has(maskKey(m)) && fold(maskLabel(m)).includes(q)).sort(byMaskLabel);
  const suggested = cols.filter((c) => c.suggested);
  const others = cols.filter((c) => !c.suggested);
  const all = `<button type="button" class="btn btn-ghost btn-sm pick-all" data-pick-all aria-label="${esc(t("pick.selectSuggestedAria", { n: suggested.length }))}">${esc(t("pick.selectSuggested"))}</button>`;
  pick.rows = [];
  pickResults.innerHTML = pickGroup(t("pick.chosen"), chosen)
    + pickGroup(t("pick.suggested"), suggested, all)
    + pickGroup(suggested.length ? t("pick.other") : t("pick.columns"), others);
  // A full height only once there is a list, so it does not jump while
  // searching; a note or an error alone keeps the picker short.
  pickDlg.classList.toggle("has-list", !!pick.res || pick.rows.length > 0);
  // With no list from the database, adding by name comes first, right under
  // the message, in the reading and tab order too.
  if (pick.problem) pickResults.before(pickManualField);
  else pickResults.after(pickManualField);
  if (pick.problem) setPickStatus(pick.problem.text, pick.problem);
  else setPickStatus(pickStatusText());
}

function choose(c, on) {
  if (on) pick.sel.set(maskKey(c), plainMask(c));
  else pick.sel.delete(maskKey(c));
}

pickResults.addEventListener("change", (e) => {
  const c = pick.rows[Number(e.target.dataset.i)];
  if (!c) return;
  choose(c, e.target.checked);
  updatePickUse();
});

pickResults.addEventListener("click", (e) => {
  const button = e.target.closest("[data-pick-all]");
  if (!button) return;
  const boxes = $$('input[type="checkbox"]', button.closest(".pick-group"));
  for (const box of boxes) {
    box.checked = true;
    choose(pick.rows[Number(box.dataset.i)], true);
  }
  updatePickUse();
  setPickStatus(t("pick.selectedAll", { n: boxes.length }));
});

pickQ.addEventListener("input", () => {
  clearTimeout(pick.timer);
  pick.timer = setTimeout(searchColumns, PICK_WAIT_MS);
});
// Enter searches now; it must not take the picker's submit ("Use").
pickQ.addEventListener("keydown", (e) => {
  if (e.key !== "Enter") return;
  e.preventDefault();
  void searchColumns();
});

// parseManual reads "table.column" or "schema.table.column": the object is
// everything before the last dot. null when it is not one of those.
function parseManual(text) {
  const v = text.trim();
  const cut = v.lastIndexOf(".");
  const object = v.slice(0, cut).trim();
  const field = v.slice(cut + 1).trim();
  const parts = object.split(".");
  if (cut < 0 || !field || parts.length > 2 || parts.some((p) => !p.trim())) return null;
  if (object.length > MASK_PART_MAX || field.length > MASK_PART_MAX) return null;
  // [...v] walks code points, so astral characters come whole (never control).
  const control = [...v].some((ch) => ch.codePointAt(0) < 32 || ch.codePointAt(0) === 127);
  return control ? null : { object, field };
}

function setManualError(message) {
  const box = $("#pick-manual-err");
  box.textContent = message;
  box.hidden = !message;
  if (!message) return pickManual.removeAttribute("aria-invalid");
  pickManual.setAttribute("aria-invalid", "true");
  box.scrollIntoView({ block: "nearest" });
}

// addManual adds the typed column; false when it is not a valid name.
function addManual() {
  const m = parseManual(pickManual.value);
  if (!m) {
    setManualError(t("pick.manualInvalid"));
    pickManual.focus();
    return false;
  }
  setManualError("");
  choose(m, true);
  pickManual.value = "";
  renderPick();
  updatePickUse();
  setPickStatus(t("pick.added", { col: maskLabel(m) }));
  return true;
}

$("#pick-add").addEventListener("click", () => {
  addManual();
  pickManual.focus();
});
pickManual.addEventListener("keydown", (e) => {
  if (e.key !== "Enter") return;
  e.preventDefault();
  addManual();
});
pickManual.addEventListener("input", () => setManualError(""));

// "Use N columns" hands the choice to the form; a name still in the box
// counts, so typing it and pressing Use is enough.
$("#pick-form").addEventListener("submit", (e) => {
  e.preventDefault();
  if (pickManual.value.trim() && !addManual()) return;
  const before = state.masks.map(maskKey).join("\n");
  setMasks([...pick.sel.values()]);
  state.maskMissing = new Set([...pick.missing].filter((k) => pick.sel.has(k)));
  if (state.masks.map(maskKey).join("\n") !== before) {
    state.formDirty = true;
    setFieldError("masks", "");
  }
  pickDlg.close();
  renderMasks();
});

for (const b of $$("[data-close]", pickDlg)) b.addEventListener("click", () => pickDlg.close());
pickDlg.addEventListener("close", () => {
  resetPicker();
  maskChoose.focus();
});

// ------------------------------------------------------------------- audit
const STATUS = {
  ok: { icon: "ok", cls: "badge-ok" },
  denied: { icon: "deny", cls: "badge-denied" },
  error: { icon: "error", cls: "badge-error" },
};
const FILTERS = ["q", "status", "connection", "tool", "operation", "since"];

function applyFiltersFromParams(params) {
  for (const k of FILTERS) {
    const el = $(`#f-${k}`);
    const v = params.get(k) || "";
    if (el.tagName === "SELECT" && v && ![...el.options].some((o) => o.value === v)) el.add(new Option(v, v));
    el.value = v;
  }
  $("#f-reset").hidden = !FILTERS.some((k) => params.get(k));
}

function filterParams() {
  const p = new URLSearchParams();
  for (const k of FILTERS) {
    const v = $(`#f-${k}`).value.trim();
    if (v) p.set(k, v);
  }
  return p;
}

// apiParams converts the form to what the API reads: `since` goes as an
// absolute instant, so the server's time zone does not shift the filter.
function apiParams() {
  const p = filterParams();
  if (p.get("since")) p.set("since", new Date(p.get("since")).toISOString());
  return p;
}

function syncHash() {
  const q = filterParams().toString();
  history.replaceState(null, "", "#/audit" + (q ? "?" + q : ""));
  $("#f-reset").hidden = !q;
}

function auditRow(e) {
  const st = STATUS[e.status] || { icon: "alert", cls: "" };
  const statusLabel = STATUS[e.status] ? t(`status.${e.status}`) : e.status;
  const admin = e.tool === "admin";
  const open = state.openDetails.has(String(e.id));
  const messageLabel = t(e.status === "ok" ? "audit.message" : "audit.reason");
  return `<tr class="entry${open ? " is-open" : ""}" data-id="${e.id}">
    <td class="when c-when"><span title="${esc(fmtAbsolute(e.ts))}">${esc(fmtRelative(e.ts))}</span><small>${esc(new Date(e.ts).toLocaleTimeString(locale()))}</small></td>
    <td class="c-status"><span class="badge ${st.cls}">${icon(st.icon)}${esc(statusLabel)}</span></td>
    <td data-label="${esc(t("audit.connection"))}"><code>${esc(e.connection) || "—"}</code></td>
    <td data-label="${esc(t("audit.tool"))}">${admin ? `<span class="tool-admin">${esc(t("audit.adminChange"))}</span>` : `<code>${esc(e.tool)}</code>`}<br><small class="muted">${esc(e.operation)}</small></td>
    <td class="c-stmt"><div class="stmt">
      <button type="button" class="disclose" aria-expanded="${open}" aria-controls="detail-${e.id}" aria-label="${esc(t("audit.details", { id: e.id }))}">${icon("chevron")}</button>
      <code title="${esc(e.statement)}">${esc(e.statement) || "—"}</code></div></td>
    <td class="num" data-label="${esc(t("audit.rows"))}">${fmtNumber(e.rows)}</td>
    <td class="num" data-label="${esc(t("audit.duration"))}">${fmtDuration(e.duration_ms)}</td>
    <td class="client" data-label="${esc(t("audit.client"))}">${esc(e.client)}</td>
  </tr>
  <tr class="detail" id="detail-${e.id}" data-for="${e.id}" ${open ? "" : "hidden"}><td colspan="8"><dl class="detail-grid">
    <dt>${esc(t("audit.command"))}</dt><dd><pre id="stmt-${e.id}">${esc(e.statement) || "—"}</pre>
      <div class="detail-actions"><button type="button" class="btn btn-sm" data-copy="#stmt-${e.id}">${icon("copy")}${esc(t("audit.copyCommand"))}</button></div></dd>
    ${e.params ? `<dt>${esc(t("audit.params"))}</dt><dd><pre>${esc(e.params)}</pre></dd>` : ""}
    ${e.message ? `<dt>${esc(messageLabel)}</dt><dd><pre>${esc(e.message)}</pre></dd>` : ""}
    <dt>${esc(t("audit.client"))}</dt><dd>${esc(e.client) || "—"}</dd>
    <dt>${esc(t("audit.record"))}</dt><dd>#${e.id} · ${esc(e.db_type || t("audit.noDb"))} · ${esc(fmtAbsolute(e.ts))}</dd>
  </dl></td></tr>`;
}

state.openDetails = new Set();

async function loadAudit(reset) {
  const p = apiParams();
  p.set("limit", "100");
  if (!reset && state.auditCursor) p.set("before_id", String(state.auditCursor));
  $("#export").href = "api/audit/export?" + apiParams();
  try {
    const rows = await api("GET", "api/audit?" + p);
    const tb = $("#audit-rows");
    const html = rows.map(auditRow).join("");
    if (reset) {
      tb.innerHTML = html;
      state.auditPages = 1;
    } else {
      tb.insertAdjacentHTML("beforeend", html);
      state.auditPages++;
    }
    if (rows.length) state.auditCursor = rows.at(-1).id;
    else if (reset) state.auditCursor = 0;
    const count = $$("tr.entry", tb).length;
    $("#audit-empty").hidden = count > 0;
    $(".table-wrap").hidden = count === 0;
    $("#audit-more").hidden = rows.length < 100;
    const live = $("#live").checked && state.auditPages === 1;
    let note = "";
    if (state.auditPages > 1) note = t("audit.paused");
    else if (live) note = t("audit.every5");
    $("#audit-summary").textContent = count ? t("audit.count", { n: count }) + note : "";
  } catch (err) {
    $("#audit-summary").textContent = t("audit.loadFailed", { msg: err.localized });
  }
}

$("#audit-rows").addEventListener("click", (e) => {
  if (e.target.closest("[data-copy]")) return;
  const tr = e.target.closest("tr.entry");
  if (!tr || (e.target.closest("tr.detail"))) return;
  if (window.getSelection()?.toString() && !e.target.closest(".disclose")) return; // selecting text, not opening
  const id = tr.dataset.id;
  const d = $(`#detail-${id}`);
  const open = d.hidden;
  d.hidden = !open;
  tr.classList.toggle("is-open", open);
  $(".disclose", tr).setAttribute("aria-expanded", String(open));
  if (open) state.openDetails.add(id);
  else state.openDetails.delete(id);
});

let searchTimer;
$("#filters").addEventListener("input", (e) => {
  clearTimeout(searchTimer);
  const wait = e.target.id === "f-q" ? 300 : 0;
  searchTimer = setTimeout(() => { syncHash(); void loadAudit(true); }, wait);
});
$("#filters").addEventListener("submit", (e) => e.preventDefault());
$("#filters").addEventListener("reset", () => {
  setTimeout(() => { syncHash(); void loadAudit(true); $("#f-q").focus(); });
});
$("#load-more").addEventListener("click", () => loadAudit(false));
$("#live").addEventListener("change", () => { scheduleAudit(); void loadAudit(true); });

function scheduleAudit() {
  clearInterval(state.auditTimer);
  if (state.route !== "audit" || !$("#live").checked) return;
  state.auditTimer = setInterval(() => {
    if (document.hidden || state.auditPages > 1 || $("#dlg-conn").open) return;
    void loadAudit(true);
  }, 5000);
}

// ----------------------------------------------------------------- clients
function renderClients() {
  const url = new URL("mcp", location.href).href;
  $("#endpoint").textContent = url;
  const labels = state.meta.mcp_clients || [];
  const badges = labels.map((l) => {
    const b = document.createElement("span");
    b.className = "badge badge-type";
    b.textContent = l;
    return b;
  });
  const hint = document.createElement("span");
  hint.className = "hint";
  hint.textContent = t("clients.tokens");
  $("#client-labels").replaceChildren(...(labels.length ? [hint, ...badges] : []));
  const token = t("clients.token");
  const auth = { Authorization: `Bearer ${token}` };
  $("#snip-claude").textContent = `claude mcp add --transport http --scope user comporta ${url} \\\n  --header "Authorization: Bearer ${token}"`;
  $("#snip-vscode").textContent = JSON.stringify({ servers: { comporta: { type: "http", url, headers: auth } } }, null, 2);
  $("#snip-generic").textContent = JSON.stringify({ mcpServers: { comporta: { type: "http", url, headers: auth } } }, null, 2);
}

document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-copy]");
  if (!b) return;
  try {
    await navigator.clipboard.writeText($(b.dataset.copy).textContent);
    toast(t("toast.copied"));
  } catch {
    toast(t("toast.copyFailed"), { error: true });
  }
});

// --------------------------------------------------------------- shortcuts
document.addEventListener("keydown", (e) => {
  if (e.ctrlKey || e.metaKey || e.altKey || document.querySelector("dialog[open]")) return;
  if (e.target.closest("input, textarea, select, [contenteditable]")) return;
  if (e.key === "n" && state.route === "connections") {
    e.preventDefault();
    openForm();
  } else if (e.key === "/") {
    e.preventDefault();
    if (state.route === "connections" && !$("#conn-filters").hidden) return $("#cf-q").focus();
    if (state.route !== "audit") location.hash = "#/audit";
    setTimeout(() => $("#f-q").focus());
  }
});

// -------------------------------------------------------------------- boot
window.addEventListener("hashchange", () => navigate(true));
document.addEventListener("visibilitychange", () => { if (!document.hidden) void loadStats(); });

// ----------------------------------------------------------------- storage
const STORAGE_NOTE_KEY = "comporta.storageNoteDismissed";

// renderStorageNote warns when the data dies with the container. Dismissing
// it is remembered for that data path only.
function renderStorageNote() {
  const st = state.meta.storage;
  let dismissed = false;
  try {
    dismissed = localStorage.getItem(STORAGE_NOTE_KEY) === st?.path;
  } catch {
    // storage blocked: show the note every time
  }
  $("#storage-note").hidden = !st || st.persistent || dismissed;
}

$("#storage-dismiss").addEventListener("click", () => {
  try {
    localStorage.setItem(STORAGE_NOTE_KEY, state.meta.storage?.path || "");
  } catch {
    // nothing to remember it in
  }
  $("#storage-note").hidden = true;
  $("#new-conn").focus();
});

// ---------------------------------------------------------------- language
// renderTexts redraws everything that holds text, in the current language.
function renderTexts() {
  applyStatic();
  setTitle();
  updateAuthUI();
  updateMaskUI();
  if (state.meta.retention_days) $("#retention").textContent = t("audit.retention", { days: state.meta.retention_days });
  renderPulse();
  renderClients();
  renderConnections();
  if (state.route === "audit") void loadAudit(true);
}

function setupLanguage() {
  const sel = $("#lang");
  sel.replaceChildren(...LANGUAGES.map((l) => new Option(l.label, l.code)));
  sel.value = lang();
  sel.addEventListener("change", () => {
    setLang(sel.value);
    renderTexts();
  });
}

// app.js is a module: top-level await runs once, after the document parsed.
async function boot() {
  setupLanguage();
  applyStatic();
  state.meta = await api("GET", "api/meta");
  $("#version").textContent = state.meta.version;
  $("#retention").textContent = t("audit.retention", { days: state.meta.retention_days });
  fillTypes();
  renderClients();
  renderStorageNote();
  await loadStats();
  await loadConnections();
  navigate(false);
  state.statsTimer = setInterval(() => { if (!document.hidden) void loadStats(); }, 15000);
}

try {
  await boot();
} catch (err) {
  showMessage($("#conn-loading"), "error", err.message);
}
