"use strict";
// ByeIntruder UI. Talks to the Python backend via window.pywebview.api.*

let API = null;
let CFG = null;
let ROUTER = { state: "checking" };
let LAST = null;          // last scan result
let FILTER = "all";
let SELECTED = null;      // MAC of the device picked in the list or on the map
let scanning = false;
let firstRun = false;

const $ = (s) => document.querySelector(s);
const el = (t, cls, html) => { const e = document.createElement(t); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; };
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function toast(msg, kind = "") {
  const t = el("div", "toast " + kind, esc(msg));
  $("#toasts").appendChild(t);
  setTimeout(() => t.remove(), 5000);
}
function setMsg(sel, ok, text) {
  const m = $(sel);
  m.className = "msg " + (ok === null ? "" : ok ? "ok" : "err");
  m.textContent = text;
}
function showPane(name) {
  ["map", "router", "pw", "steps"].forEach(p => $("#pane-" + p).classList.toggle("hidden", p !== name));
}
function routerHost() { try { return new URL(CFG.router_url).hostname; } catch (_) { return ""; } }

// ---------------------------------------------------------------- router status
const TONE = { linked: "ok", manual: "warn", not_linked: "warn", login_failed: "bad", unreachable: "bad" };
const SHORT = {
  linked: "Router linked", manual: "Router found · no automatic control yet",
  not_linked: "Router found, not linked", login_failed: "Router login failed",
  unreachable: "Router not found", checking: "Checking your router…",
};
const ACT = { linked: "Settings", manual: "Details", not_linked: "Link router", login_failed: "Fix login", unreachable: "Check address" };

function setRouterUI(r) {
  $("#rstat").className = "rstat " + (TONE[r.state] || "");
  $("#rstat-text").textContent = (r.state === "linked" && r.brand ? r.brand + " router linked" : SHORT[r.state]) || "Router";
  const act = $("#rstat-act");
  act.classList.toggle("hidden", !ACT[r.state]);
  act.textContent = ACT[r.state] || "";
  // Long explanations only when something is actually wrong.
  const bad = r.state === "login_failed" || r.state === "unreachable";
  $("#banner").className = "banner " + (bad ? "bad" : "hidden");
  $("#banner-text").textContent = bad ? r.message : "";
  if (LAST) renderMap(LAST);
}
async function checkRouter() {
  setRouterUI({ state: "checking" });
  try { ROUTER = await API.router_status(); }
  catch (e) { ROUTER = { state: "unreachable", message: String(e) }; }
  setRouterUI(ROUTER);
}
// Why the app can't do something by itself — shown before any manual steps.
function routerNote() {
  const host = ROUTER.host || "your router";
  switch (ROUTER.state) {
    case "not_linked": return ["warn", "Your router isn't linked, so ByeIntruder can't do this for you. Follow the steps below, or link your router first."];
    case "login_failed": return ["bad", "Your router rejected the saved login, so ByeIntruder can't do this for you. Follow the steps below, or fix the login."];
    case "unreachable": return ["bad", `We can't reach ${host} right now. Once it opens in your browser, follow these steps:`];
    case "manual": return ["warn", "ByeIntruder can't control your router model automatically yet. Follow these steps:"];
    case "linked": return ROUTER.automates ? null : ["warn", "Automatic control isn't supported on your router model yet. Follow these steps:"];
    default: return null;
  }
}

// ---------------------------------------------------------------- router pane (link / settings)
function routerFields(cfg) {
  const types = (cfg.router_types || []).map(t =>
    `<option value="${esc(t.id)}" ${t.id === cfg.router_type ? "selected" : ""}>${esc(t.name)}</option>`).join("");
  return `
    <label class="field"><span>Router address</span>
      <input id="f-url" value="${esc(cfg.router_url || "")}" placeholder="http://192.168.1.1" spellcheck="false"></label>
    <label class="field"><span>Router model</span><select id="f-type">${types}</select></label>
    <label class="field"><span>Admin user</span>
      <input id="f-user" value="${esc(cfg.router_user || "")}" placeholder="Often on a sticker under the router" spellcheck="false"></label>
    <label class="field"><span>Admin password${cfg.has_password ? " · saved, leave empty to keep it" : ""}</span>
      <input id="f-pass" type="password" placeholder="${cfg.has_password ? "••••••••" : ""}"></label>`;
}
function readRouterFields() {
  const d = { router_url: $("#f-url").value.trim(), router_type: $("#f-type").value, router_user: $("#f-user").value.trim() };
  const pw = $("#f-pass").value;
  if (pw) d.router_pass = pw;
  return d;
}
function openRouter(first = false) {
  firstRun = first;
  const host = routerHost();
  $("#router-title").textContent = first ? "Link your router" : "Router";
  $("#router-intro").textContent = first
    ? (host
      ? `Found your router at ${host}. Add its admin login so ByeIntruder can kick devices out and change your Wi‑Fi password for you. Without it you still see everyone, and you get step-by-step instructions instead.`
      : "We couldn't find your router automatically. Type its address (often 192.168.1.1 or 192.168.0.1), or skip — you'll still see everyone connected.")
    : "";
  const st = $("#router-state");
  const showState = !first && ROUTER.message;
  st.className = "state " + (showState ? (TONE[ROUTER.state] || "") : "");
  st.textContent = showState ? ROUTER.message : "";
  $("#router-fields").innerHTML = routerFields(CFG);
  $("#f-watch").value = CFG.watch_minutes || 5;
  $("#router-skip").classList.toggle("hidden", !first);
  document.querySelector("#pane-router .back").classList.toggle("hidden", first);
  setMsg("#router-msg", null, "");
  showPane("router");
}
async function testLogin() {
  setMsg("#router-msg", null, "Trying the login…");
  const r = await API.test_router(readRouterFields());
  setMsg("#router-msg", r.ok, r.ok ? `Login works · ${r.adapter}` : r.message);
  checkRouter();
}
async function saveRouter() {
  const d = { ...readRouterFields(), watch_minutes: parseInt($("#f-watch").value, 10) || 5 };
  const saved = await API.save_config(d);
  CFG = await API.get_config();
  // changed login details are checked once, right away (never retried on their own)
  if (saved.login_changed && CFG.has_password && CFG.router_user) {
    const r = await API.test_router();
    toast(r.ok ? "Router linked." : r.message, r.ok ? "" : "err");
  } else {
    toast("Saved.");
  }
  showPane("map");
  await checkRouter();
  if (firstRun) { firstRun = false; scan(); }
}
async function skipRouter() {
  await API.save_config({});
  CFG = await API.get_config();
  firstRun = false;
  showPane("map");
  checkRouter();
  scan();
}

// ---------------------------------------------------------------- scanning
window.onScanProgress = (done, total) => {
  if (!scanning) return;
  $("#progress").style.width = (done / total * 100) + "%";
  $("#sum").textContent = `Scanning… ${done} of ${total} addresses checked.`;
};

async function scan() {
  if (scanning) return;
  scanning = true;
  const btn = $("#btn-scan");
  btn.disabled = true; btn.textContent = "Scanning…";
  $("#list").classList.add("busy");
  $("#sum").textContent = "Scanning…";
  if (!LAST) {
    $("#empty-title").textContent = "Scanning your network…";
    $("#empty-text").textContent = "Checking every address and listening for answers. About 10 seconds.";
    $("#empty-scan").classList.add("hidden");
  }
  try {
    LAST = await API.scan();
    render();
  } catch (e) {
    toast("The scan failed: " + e, "err");
    $("#sum").textContent = "The scan failed.";
  } finally {
    $("#list").classList.remove("busy");
    btn.disabled = false; btn.textContent = "Scan network";
    scanning = false;
    setTimeout(() => { $("#progress").style.width = "0"; }, 500);
  }
}

// ---------------------------------------------------------------- rendering
const LABEL = { self: "You", router: "Router", trusted: "Mine", unknown: "Unknown", blocked: "Blocked", mesh: "Mesh point" };
const statusOf = (d) => d.status;
const dbm = (n) => `${n < 0 ? "−" : ""}${Math.abs(n)} dBm`;

function displayName(d) {
  if (d.name) return d.name;
  if (d.status === "router") return d.vendor ? `${d.vendor} router` : "Your router";
  if (d.status === "self") return "This computer";
  if (d.hostname) return d.hostname;
  if (d.private) return "Private address";
  if (d.vendor) return /device$/i.test(d.vendor) ? d.vendor : `${d.vendor} device`;
  return "Unidentified device";
}
function subLine(d) {
  const bits = [];
  const name = displayName(d);
  if (d.status === "self" && d.hostname) bits.push(d.hostname);
  else if (d.private && !d.name) bits.push("likely a phone, tablet or laptop");
  else if (d.vendor && !name.startsWith(d.vendor)) bits.push(d.vendor);
  if (d.hostname && d.name) bits.push(d.hostname);
  if (d.kind && !name.includes(d.kind)) bits.push(d.kind);
  if (d.rssi != null) bits.push(d.via ? `${dbm(d.rssi)} to ${d.via}` : `${dbm(d.rssi)} · ${d.signal_label}`);
  if (d.status === "unknown" && d.first_seen) bits.push(`first seen ${d.first_seen.slice(5, 16).replace("T", " ")}`);
  return bits.join(" · ");
}
function actionsFor(d) {
  const st = statusOf(d);
  const kick = `<button class="btn sm danger" data-block="${esc(d.mac)}">Kick out</button>`;
  if (st === "unknown") return `<button class="link" data-trust="${esc(d.mac)}" data-name="${esc(d.hostname || "")}">That's mine</button>${kick}`;
  if (st === "trusted") return `<button class="link" data-untrust="${esc(d.mac)}">Not mine</button>${kick}`;
  if (st === "blocked") return `<button class="link" data-unblock="${esc(d.mac)}">Let back in</button>`;
  return "";
}
function rowFor(d, i) {
  const st = statusOf(d);
  const li = el("li", "row" + (st === "blocked" ? " blocked" : "") + (SELECTED === d.mac ? " sel-row" : ""));
  li.style.setProperty("--i", i);
  li.dataset.mac = d.mac;
  const more = d.ips.length > 1 ? ` <small title="${esc(d.ips.slice(1).join(", "))}">+${d.ips.length - 1}</small>` : "";
  li.innerHTML = `
    <div><div class="nm">${esc(displayName(d))}${d.is_new && st === "unknown" ? `<span class="nw">new</span>` : ""}</div>
         <div class="sb">${esc(subLine(d))}</div></div>
    <div class="ad"><div class="ip">${d.ip ? esc(d.ip) + more : "not connected"}</div><div class="mac">${esc(d.mac)}</div></div>
    <div class="st ${st}">${LABEL[st]}</div>
    <div class="ac">${actionsFor(d)}</div>`;
  return li;
}

function render() {
  const data = LAST;
  const c = data.counts;
  const sum = $("#sum");
  if (data.error) sum.textContent = data.error;
  else {
    const n = `${c.total} ${c.total === 1 ? "device" : "devices"} on your network.`;
    sum.innerHTML = c.unknown
      ? `${n} <b>${c.unknown} you haven't identified.</b>`
      : `${n} <b class="ok">All of them are yours.</b>`;
  }
  $("#n-all").textContent = c.total;
  $("#n-unknown").textContent = c.unknown;
  $("#n-trusted").textContent = c.trusted;

  const net = data.network || {};
  const base = net.ip ? net.ip.split(".").slice(0, 3).join(".") + ".0/24" : "";
  $("#ctx").innerHTML = base
    ? `${esc(data.wifi && data.wifi.ssid ? data.wifi.ssid : "Wired connection")} · <span class="mono">${base}</span>`
    : "No network";

  const shown = data.devices.filter(d =>
    FILTER === "all" ? true : FILTER === "unknown" ? statusOf(d) === "unknown" : statusOf(d) === "trusted");
  const rows = $("#rows");
  rows.innerHTML = "";
  shown.forEach((d, i) => rows.appendChild(rowFor(d, i)));

  const empty = $("#empty");
  empty.classList.toggle("hidden", shown.length > 0);
  if (!shown.length) {
    $("#empty-scan").classList.toggle("hidden", !data.error && data.devices.length > 0);
    if (data.error) { $("#empty-title").textContent = "No network"; $("#empty-text").textContent = data.error; }
    else if (!data.devices.length) { $("#empty-title").textContent = "Nobody answered"; $("#empty-text").textContent = "No devices replied this time. Try scanning again in a moment."; }
    else { $("#empty-title").textContent = FILTER === "unknown" ? "No unknown devices" : "Nothing marked as yours yet"; $("#empty-text").textContent = FILTER === "unknown" ? "Everything on your network is marked as yours." : "Use “That's mine” on the devices you recognize."; }
  }

  const a = $("#alerts");
  a.innerHTML = "";
  (data.alerts || []).forEach(msg => a.appendChild(el("div", "alert", `<b>Warning</b>${esc(msg)}`)));
  renderMap(data);
}

// ---------------------------------------------------------------- signal map
// Radius comes from real signal strength. Angle carries no meaning (Wi‑Fi can't
// measure direction), so it's just kept stable per device.
const rOf = (rssi) => 14 + Math.min(1, Math.max(0, (-35 - rssi) / 55)) * 96;
function hash(s) { let h = 0; for (const ch of s) h = (h * 31 + ch.charCodeAt(0)) | 0; return Math.abs(h); }

// Devices without a signal reading go in a strip UNDER the rings, never on them:
// anything inside the circles would read as a distance.
const STRIP_Y = 124, STRIP_STEP = 13, STRIP_COLS = 19;

function renderMap(data, animate = true) {
  const svg = $("#map");
  let out = "";
  [-50, -65, -80].forEach(v => {
    const r = rOf(v);
    out += `<circle class="ring" r="${r.toFixed(1)}"/><text class="rl" x="0" y="${(-r - 3).toFixed(1)}">${dbm(v)}</text>`;
  });
  const devs = ((data && data.devices) || []).filter(d => d.status !== "router" && d.ip);
  const nosig = devs.filter(d => d.rssi == null);
  const rows = Math.ceil(nosig.length / STRIP_COLS);
  if (nosig.length) {
    out += `<line class="strip" x1="-126" x2="126" y1="${STRIP_Y}" y2="${STRIP_Y}"/>` +
      `<text class="rl" x="0" y="${STRIP_Y + 10}">no signal reading · distance unknown</text>`;
  }
  svg.setAttribute("viewBox", `-132 -132 264 ${264 + (rows ? 24 + rows * STRIP_STEP : 0)}`);
  out += `<rect class="router" x="-4.5" y="-4.5" width="9" height="9"><title>Router</title></rect>`;
  let label = "";
  devs.forEach((d, i) => {
    const st = statusOf(d);
    const placed = d.rssi != null;
    let x, y;
    if (placed) {
      const a = st === "self" ? -0.62 : (hash(d.mac) % 628) / 100;
      x = Math.cos(a) * rOf(d.rssi); y = Math.sin(a) * rOf(d.rssi);
    } else {
      const k = nosig.indexOf(d), row = Math.floor(k / STRIP_COLS);
      const inRow = Math.min(STRIP_COLS, nosig.length - row * STRIP_COLS);
      x = (k % STRIP_COLS - (inRow - 1) / 2) * STRIP_STEP;
      y = STRIP_Y + 24 + row * STRIP_STEP;
    }
    const sel = SELECTED === d.mac;
    const cls = `dot ${animate ? "pop " : ""}${st}${placed ? "" : " nosig"}${placed && d.via ? " via" : ""}${sel ? " sel" : ""}`;
    const tip = `${displayName(d)} · ${placed ? dbm(d.rssi) + (d.via ? ` to ${d.via}` : "") : "no signal reading"}`;
    out += `<circle class="${cls}" data-mac="${esc(d.mac)}" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${placed ? 4.5 : 3.5}"${animate ? ` style="animation-delay:${i * 30}ms"` : ""}><title>${esc(tip)}</title></circle>`;
    if (sel) {
      // label above the dot (below if it's at the top edge), kept inside the map horizontally
      const anchor = x > 55 ? "end" : x < -55 ? "start" : "middle";
      const lx = x + (anchor === "end" ? 6 : anchor === "start" ? -6 : 0);
      const ly = y < -95 || !placed ? y + 19 : y - 13;
      label = `<circle class="halo" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="10"/>` +
        `<text class="sel-label" x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" text-anchor="${anchor}">${esc(displayName(d))}</text>`;
    } else if (st === "self" && placed && !SELECTED) {
      out += `<text class="tag" x="${(x + 8).toFixed(1)}" y="${(y + 3).toFixed(1)}">you · ${dbm(d.rssi)}</text>`;
    }
  });
  svg.innerHTML = out + label; // selection drawn last so it sits on top
  $("#tray").innerHTML = trayText(data);
  renderSel();
}

// ---------------------------------------------------------------- selected device
function noSignalReason(d) {
  if (d.status === "self") return "This computer is on a cable, so it has no Wi‑Fi signal.";
  if (d.via) return `It's connected through ${d.via} but that mesh point didn't report a Wi‑Fi signal, so it's probably plugged into it by cable.`;
  if (d.link && d.link.startsWith("cable")) return "It's on a cable, so there's no Wi‑Fi signal to read.";
  switch (ROUTER.state) {
    case "linked":
      return ROUTER.reads_signals ? "Your router didn't report its signal: it may be on a cable, asleep, connected through a repeater, or already gone."
        : "Your router model doesn't share each device's signal with ByeIntruder yet.";
    case "manual": return "ByeIntruder can't read your router model's device signals yet.";
    default: return "Link your router so ByeIntruder can read its signal.";
  }
}
function renderSel() {
  const box = $("#sel");
  const d = SELECTED && LAST ? LAST.devices.find(x => x.mac === SELECTED) : null;
  if (!d) { box.classList.add("hidden"); box.innerHTML = ""; return; }
  const st = statusOf(d);
  const maker = d.private ? "Private address — likely a phone, tablet or laptop" : (d.vendor || "Unknown");
  const signal = d.rssi == null ? noSignalReason(d)
    : d.via ? `${dbm(d.rssi)} to the ${d.via} mesh point (its distance to that point, not to the router)`
    : `${dbm(d.rssi)} · ${d.signal_label}`;
  const seen = d.first_seen ? d.first_seen.slice(0, 16).replace("T", " ") : "—";
  box.innerHTML = `
    <div class="sel-h"><span class="nm">${esc(displayName(d))}</span><span class="st ${st}">${LABEL[st]}</span></div>
    <div class="rename"><button class="link" data-rename="${esc(d.mac)}">Rename</button></div>
    <dl>
      <dt>IP</dt><dd class="mono">${esc(d.ips.join(", "))}</dd>
      <dt>MAC</dt><dd class="mono">${esc(d.mac)}</dd>
      <dt>Maker</dt><dd>${esc(maker)}</dd>
      ${d.hostname ? `<dt>Name</dt><dd>${esc(d.hostname)}</dd>` : ""}
      ${d.kind ? `<dt>Type</dt><dd>${esc(d.kind)}</dd>` : ""}
      ${d.link ? `<dt>Connected</dt><dd>${esc(d.link)}</dd>` : ""}
      <dt>Signal</dt><dd>${esc(signal)}</dd>
      <dt>First seen</dt><dd>${esc(seen)}</dd>
    </dl>
    ${actionsFor(d) ? `<div class="ac">${actionsFor(d)}</div>` : ""}`;
  box.classList.remove("hidden");
}
// Inline rename in the selected-device card. Enter saves, Esc cancels, empty = automatic name.
function startRename(mac) {
  const d = LAST && LAST.devices.find(x => x.mac === mac);
  if (!d) return;
  const box = $("#sel .rename");
  box.innerHTML = `
    <form class="rename-form">
      <input id="rename-input" maxlength="60" value="${esc(d.name)}" placeholder="${esc(displayName({ ...d, name: "" }))}" spellcheck="false" aria-label="Device name">
      <button class="btn sm" type="submit">Save</button>
      <button class="link" type="button" id="rename-cancel">Cancel</button>
    </form>`;
  const input = $("#rename-input");
  input.focus();
  input.select();
  const cancel = () => renderSel();
  $("#rename-cancel").onclick = cancel;
  input.onkeydown = (e) => { if (e.key === "Escape") { e.stopPropagation(); cancel(); } };
  box.querySelector("form").onsubmit = async (e) => {
    e.preventDefault();
    const r = await API.rename(mac, input.value);
    if (!r.ok) { toast(r.message || "Couldn't rename it.", "err"); return; }
    d.name = r.name;
    render();
    toast(r.name ? `Renamed to “${r.name}”.` : "Back to the automatic name.");
  };
}

function select(mac) {
  SELECTED = SELECTED === mac ? null : mac;
  document.querySelectorAll(".row").forEach(r => r.classList.toggle("sel-row", r.dataset.mac === SELECTED));
  showPane("map");
  if (LAST) renderMap(LAST, false);
}

function trayText(data) {
  if (!data) return "Scan your network to see who's connected.";
  if (data.error) return "No network, so there's nothing to place.";
  const unplaced = data.devices.filter(d => d.rssi == null && d.status !== "router" && d.ip).length;
  const wired = !(data.wifi && data.wifi.ssid);
  const own = wired ? "This computer is on a cable, so it has no Wi‑Fi signal to show. " : "";
  if (!unplaced) return own + "Click a device in the list to find it here and see its details.";
  const n = `<b>${unplaced} ${unplaced === 1 ? "device sits" : "devices sit"} under the map</b> — no signal reading, so their distance is unknown. Click any device to see its details. `;
  switch (ROUTER.state) {
    case "linked":
      return own + n + (ROUTER.reads_signals
        ? "Your router didn't report them: they may be on a cable, asleep, connected through a repeater, or already gone."
        : "Your router model doesn't share each device's signal with ByeIntruder yet, so only this computer is on the map.");
    case "manual":
      return own + n + "ByeIntruder can't read your router model's device signals yet, so only this computer is on the map.";
    case "checking":
      return own + n + "Checking your router…";
    default:
      return own + n + "Link your router so ByeIntruder can read their signal and place them.";
  }
}

// hover a row <-> its dot on the map
function highlight(mac, on) {
  document.querySelectorAll(`[data-mac="${CSS.escape(mac)}"]`).forEach(n => n.classList.toggle("hl", on));
}
document.addEventListener("mouseover", (e) => { const t = e.target.closest(".row,.dot"); if (t) highlight(t.dataset.mac, true); });
document.addEventListener("mouseout", (e) => { const t = e.target.closest(".row,.dot"); if (t) highlight(t.dataset.mac, false); });

// ---------------------------------------------------------------- steps pane
function showSteps(title, who, r) {
  $("#steps-title").textContent = title;
  $("#steps-who").textContent = who;
  const why = $("#steps-why");
  const note = r.ok ? null : routerNote();
  why.className = "state " + (note ? note[0] : "");
  why.textContent = note ? note[1] : r.message;
  const ol = $("#steps");
  ol.innerHTML = "";
  // the router address becomes a link that opens the panel in the browser
  (r.manual_steps || []).forEach(s => ol.appendChild(el("li", "",
    esc(s).replace(/https?:\/\/[^\s<]+/g, u => `<a href="#" data-open-router title="Open in your browser">${u}</a>`))));
  const acts = $("#steps-actions");
  acts.innerHTML = "";
  if (!r.ok && ["not_linked", "login_failed", "unreachable"].includes(ROUTER.state)) {
    const b = el("button", "btn", ROUTER.state === "not_linked" ? "Link router" : "Router settings");
    b.onclick = () => openRouter(false);
    acts.appendChild(b);
  }
  showPane("steps");
}

// ---------------------------------------------------------------- clicks
document.addEventListener("click", async (ev) => {
  const rn = ev.target.closest("[data-rename]");
  if (rn) { startRename(rn.dataset.rename); return; }
  if (ev.target.closest("[data-open-router]")) {
    ev.preventDefault();
    const r = await API.open_router();
    if (!r.ok) toast(r.message, "err");
    return;
  }
  const t = ev.target.closest("[data-trust],[data-untrust],[data-block],[data-unblock],[data-pane],.tab,.dot");
  if (!t) {
    const row = ev.target.closest(".row");   // click anywhere else on a row selects it
    if (row) select(row.dataset.mac);
    return;
  }
  if (t.dataset.pane) { showPane(t.dataset.pane); return; }
  if (t.classList.contains("tab")) {
    FILTER = t.dataset.filter;
    document.querySelectorAll(".tab").forEach(b => b.classList.toggle("on", b === t));
    if (LAST) render();
    return;
  }
  if (t.classList.contains("dot")) {
    select(t.dataset.mac);
    const row = document.querySelector(`.row[data-mac="${CSS.escape(t.dataset.mac)}"]`);
    if (row) row.scrollIntoView({ block: "nearest", behavior: "smooth" });
    return;
  }
  if (t.dataset.trust) {
    await API.trust(t.dataset.trust, t.dataset.name || "");
    toast("Marked as yours.");
    refreshTrust();
  } else if (t.dataset.untrust) {
    await API.untrust(t.dataset.untrust);
    toast("No longer marked as yours.");
    refreshTrust();
  } else if (t.dataset.unblock) {
    unblock(t);
  } else if (t.dataset.block) {
    const mac = t.dataset.block;
    const d = LAST.devices.find(x => x.mac === mac);
    t.disabled = true;
    const r = await API.block(mac);
    t.disabled = false;
    if (r.ok) { d.status = "blocked"; render(); toast("Kicked out and blocked on your router."); }
    else showSteps(`Kick out ${d ? displayName(d) : "device"}`, `${d ? d.ip + " · " : ""}${mac}`, r);
  }
});

// let a blocked device back in
async function unblock(btn) {
  const mac = btn.dataset.unblock;
  btn.disabled = true;
  const r = await API.unblock(mac);
  btn.disabled = false;
  const d = LAST.devices.find(x => x.mac === mac);
  if (!r.ok) { showSteps(`Let ${d ? displayName(d) : "device"} back in`, mac, r); return; }
  if (d && !d.ip) LAST.devices = LAST.devices.filter(x => x !== d);
  else if (d) d.status = "unknown";
  toast(r.message);
  refreshTrust();
}

// update statuses after trust/untrust without a new network scan
async function refreshTrust() {
  const cfg = await API.get_config();
  const trusted = cfg.trusted || {}, names = cfg.names || {};
  LAST.devices.forEach(d => {
    d.name = names[d.mac] || trusted[d.mac] || "";
    if (["self", "router", "blocked", "mesh"].includes(d.status)) return;
    d.status = d.mac in trusted ? "trusted" : "unknown";
  });
  LAST.counts.trusted = LAST.devices.filter(d => d.status === "trusted").length;
  LAST.counts.unknown = LAST.devices.filter(d => d.status === "unknown").length;
  render();
}

// ---------------------------------------------------------------- change wifi password
async function changePw() {
  const pw = $("#f-newpw").value;
  if (pw.length < 8) { setMsg("#pw-msg", false, "It needs at least 8 characters."); return; }
  setMsg("#pw-msg", null, "Talking to the router…");
  const r = await API.change_wifi_password(pw);
  if (r.ok) { toast("Wi‑Fi password changed. Reconnect your devices with the new one."); showPane("map"); }
  else showSteps("Change Wi‑Fi password", "", r);
}

// ---------------------------------------------------------------- watch + export
async function toggleWatch(on) {
  const mins = CFG.watch_minutes || 5;
  if (on) { await API.start_watch(mins); toast(`Watching. You'll get a Windows notification when a new device joins (checks every ${mins} min).`); }
  else { await API.stop_watch(); toast("Stopped watching."); }
}
window.onWatchUpdate = (payload) => { if (payload && payload.new && payload.new.length) scan(); };
async function exportXlsx() { const r = await API.export_xlsx(); toast(r.message, r.ok ? "" : "err"); }

// ---------------------------------------------------------------- boot
function wire() {
  $("#btn-scan").onclick = scan;
  $("#empty-scan").onclick = scan;
  $("#rstat-act").onclick = () => openRouter(false);
  $("#banner-act").onclick = () => openRouter(false);
  $("#btn-export").onclick = exportXlsx;
  $("#btn-changepw").onclick = () => { $("#f-newpw").value = ""; setMsg("#pw-msg", null, ""); showPane("pw"); };
  $("#watch-toggle").onchange = (e) => toggleWatch(e.target.checked);
  $("#router-test").onclick = testLogin;
  $("#router-save").onclick = saveRouter;
  $("#router-skip").onclick = skipRouter;
  $("#pw-go").onclick = changePw;
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || firstRun) return;
    if (SELECTED && !$("#pane-map").classList.contains("hidden")) select(SELECTED); // deselect
    else showPane("map");
  });
  renderMap(null);
}

// If the Python side isn't connected yet, say so instead of silently doing nothing.
document.addEventListener("click", (ev) => {
  if (API || !ev.target.closest("button, label, .dot")) return;
  ev.stopImmediatePropagation();
  ev.preventDefault();
  toast("Still starting up — one second.");
}, true);

let booted = false;
async function boot() {
  if (booted) return;
  booted = true;
  try {
    API = window.pywebview.api;
    CFG = await API.get_config();
  } catch (e) {
    API = null;
    $("#sum").textContent = "ByeIntruder's engine failed to start. Close it and open it again.";
    return;
  }
  if (CFG.configured) { checkRouter(); scan(); }
  else { checkRouter(); openRouter(true); }
}

wire();
if (window.pywebview && window.pywebview.api && window.pywebview.api.get_config) boot();
else window.addEventListener("pywebviewready", boot);
setTimeout(() => {
  if (!API) $("#sum").textContent = "ByeIntruder's engine didn't start. Close it and open it again.";
}, 12000);
