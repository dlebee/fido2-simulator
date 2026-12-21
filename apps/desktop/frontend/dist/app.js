// The control window: one slim row per key, stacked in one column. Details
// (how the key confirms, token lifetime, PIN, reset, log) sit behind a chevron;
// a pending request shows inline on the row with Approve and Deny. Every
// change goes through the Go side (window.go.main.App), which talks to the
// bench over its control socket.
"use strict";

const api = window.go.main.App;
const $ = (sel, el = document) => el.querySelector(sel);
const keysEl = $("#keys");
const rows = new Map(); // id -> row

const lifetimes = [["30s", "30 s"], ["1m", "1 min"], ["5m", "5 min"], ["10m", "10 min"], ["unplugged", "Until unplugged"]];
const dotColor = { unplugged: "var(--line)", idle: "var(--ok)", "in use": "var(--accent)" };

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "on") for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    else if (k === "class") el.className = v;
    else if (k in el && typeof v !== "string") el[k] = v;
    else el.setAttribute(k, v);
  }
  for (const c of kids) el.append(c);
  return el;
}

function sentence(s) {
  s = String(s || "").trim();
  if (!s) return s;
  s = s[0].toUpperCase() + s.slice(1);
  return /[.!?…]$/.test(s) ? s : s + ".";
}

let noticeTimer;
function notice(msg) {
  const el = $("#notice");
  el.textContent = sentence(msg);
  el.hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { el.hidden = true; fit(); }, 4000);
  fit();
}

// call runs one command; a refusal shows for a few seconds.
async function call(fn, ...args) {
  try { draw(await fn(...args)); } catch (e) { notice(e && e.message ? e.message : e); }
}

// A button that asks once more before it acts.
function twoStep(label, ask, act) {
  let armed = null;
  const b = h("button", { class: "btn danger", type: "button" }, label);
  b.addEventListener("click", () => {
    if (armed) { clearTimeout(armed); armed = null; b.textContent = label; b.classList.remove("confirming"); act(); return; }
    b.textContent = ask; b.classList.add("confirming");
    armed = setTimeout(() => { armed = null; b.textContent = label; b.classList.remove("confirming"); }, 3000);
  });
  return b;
}

function makeRow(id) {
  const r = { id, key: null, open: false, reveal: false, editing: false, asking: false };
  const k = () => r.key;

  r.dot = h("span", { class: "dot" });
  r.name = h("span", { class: "name", title: "Double-click to rename" });
  r.name.addEventListener("dblclick", () => {
    r.editing = true;
    r.rename.value = k().name;
    update(r);
    r.rename.focus(); r.rename.select();
  });
  r.rename = h("input", { class: "rename", type: "text", spellcheck: false, hidden: true });
  const endRename = (save) => {
    if (!r.editing) return;
    r.editing = false;
    const v = r.rename.value.trim();
    update(r);
    if (save && v && v !== k().name) call(api.Rename, id, v);
  };
  r.rename.addEventListener("keydown", (e) => { if (e.key === "Enter") endRename(true); if (e.key === "Escape") endRename(false); });
  r.rename.addEventListener("blur", () => endRename(true));

  r.pin = h("span", { class: "pin mono" });
  r.eyeIc = h("span", { class: "ic eye" });
  r.eye = h("button", { class: "plain icon", type: "button" }, r.eyeIc);
  r.eye.addEventListener("click", () => { r.reveal = !r.reveal; update(r); });
  r.retries = h("span", { class: "retries", title: "PIN tries left" });
  r.plug = h("input", { type: "checkbox" });
  r.plug.addEventListener("change", () => call(api.Plug, id, r.plug.checked));
  r.plugLabel = h("label", { class: "switch" }, r.plug, h("span"));
  r.chev = h("button", { class: "plain icon", type: "button", title: "Details" }, h("span", { class: "ic chev" }));
  r.chev.addEventListener("click", () => { r.open = !r.open; update(r); fit(); });

  const line = h("div", { class: "line" }, r.dot, r.name, r.rename, h("span", { class: "spacer" }), r.pin, r.eye, r.retries, r.plugLabel, r.chev);

  r.askText = h("p");
  r.ask = h("div", { class: "ask", hidden: true }, r.askText,
    h("button", { class: "btn", type: "button", on: { click: () => call(api.Approve, id, false) } }, "Deny"),
    h("button", { class: "btn primary", type: "button", on: { click: () => call(api.Approve, id, true) } }, "Approve"));
  r.what = h("p", { class: "what", hidden: true });

  // details
  r.seg = {};
  const seg = h("div", { class: "seg" });
  for (const [v, label] of [["screen", "On screen"], ["touchid", "Touch ID"], ["auto", "Auto"]]) {
    const b = h("button", { type: "button" }, label);
    b.addEventListener("click", () => call(api.Confirm, id, v));
    r.seg[v] = b;
    seg.append(b);
  }
  r.token = h("select", {}, ...lifetimes.map(([v, l]) => h("option", { value: v }, l)));
  r.token.addEventListener("change", () => call(api.TokenLifetime, id, r.token.value));
  r.tok = h("span", { class: "tok" });
  r.pin2 = h("span", { class: "pin2 mono" });
  r.newPin = h("input", { type: "text", placeholder: "New PIN (4 to 63 characters)", spellcheck: false, autocomplete: "off" });
  const pinDone = (save) => {
    const v = r.newPin.value;
    r.pinEdit.hidden = true; r.newPin.value = "";
    fit();
    if (save) call(api.SetPIN, id, v);
  };
  r.newPin.addEventListener("keydown", (e) => { if (e.key === "Enter") pinDone(true); if (e.key === "Escape") pinDone(false); });
  r.pinEdit = h("div", { class: "pinedit", hidden: true }, r.newPin,
    h("button", { class: "btn primary", type: "button", on: { click: () => pinDone(true) } }, "Change"),
    h("button", { class: "btn", type: "button", on: { click: () => pinDone(false) } }, "Cancel"));
  const change = h("button", { class: "link", type: "button" }, "Change");
  change.addEventListener("click", () => { r.pinEdit.hidden = false; fit(); r.newPin.focus(); });
  r.log = h("div", { class: "log" });
  r.details = h("div", { class: "details", hidden: true },
    h("hr"),
    h("div", { class: "field" }, h("label", {}, "Confirm"), seg),
    h("div", { class: "field" }, h("label", {}, "Token"), r.token, r.tok),
    h("div", { class: "field" }, h("label", {}, "PIN"), r.pin2, change, h("span", { class: "spacer" }),
      twoStep("Reset", "Really reset?", () => call(api.Reset, id)),
      twoStep("Remove", "Really remove?", () => call(api.Remove, id))),
    r.pinEdit,
    r.log);

  r.el = h("div", { class: "row" }, line, r.ask, r.what, r.details);
  return r;
}

function timeOf(t) {
  const d = new Date(t);
  return isNaN(d) ? "" : d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
}

function update(r) {
  const key = r.key;
  const live = key.state === "in use" || key.state === "waiting for confirm";
  const waiting = key.state === "waiting for confirm";
  // A request that needs an answer opens the row.
  if (key.asking && !r.asking) r.open = true;
  r.asking = key.asking;

  r.el.classList.toggle("unplugged", !key.plugged);
  r.el.classList.toggle("active", live && !waiting);
  r.el.classList.toggle("waiting", waiting);
  r.el.classList.toggle("open", r.open);

  r.dot.style.setProperty("--c", dotColor[key.state] || "var(--warn)");
  r.dot.classList.toggle("live", live);
  r.dot.title = key.state;

  r.name.hidden = r.editing; r.rename.hidden = !r.editing;
  if (!r.editing) r.name.textContent = key.name;

  const pin = r.reveal ? key.pin : "••••";
  r.pin.textContent = pin; r.pin2.textContent = pin;
  r.eyeIc.className = "ic " + (r.reveal ? "eye-off" : "eye");
  r.eye.title = r.reveal ? "Hide PIN" : "Show PIN";
  r.retries.textContent = String(key.retries);
  r.retries.classList.toggle("low", key.retries <= 3);
  r.plug.checked = key.plugged;
  r.plugLabel.title = key.plugged ? "Plugged in" : "Unplugged";

  r.ask.hidden = !key.asking;
  r.askText.textContent = "Credential request — approve to use this key" + (key.what ? ": " + key.what : "");
  r.what.hidden = key.asking || !live || !key.what;
  r.what.textContent = key.what;

  r.details.hidden = !r.open;
  const how = key.auto ? "auto" : key.mode;
  for (const [v, b] of Object.entries(r.seg)) b.classList.toggle("on", v === how);
  // Touch ID is offered where the simulator has it (macOS only).
  r.seg.touchid.hidden = !(key.touchid || key.mode === "touchid");
  if (document.activeElement !== r.token) r.token.value = key.tokenLifetime;
  r.tok.classList.toggle("on", key.tokenActive);
  r.tok.title = key.tokenActive ? "A PIN token is active" : "No PIN token";

  const log = (key.log || []).slice(-5).reverse();
  r.log.replaceChildren(...(log.length
    ? log.map((l) => h("div", {}, h("b", {}, timeOf(l.time)), l.text))
    : [h("div", { class: "empty" }, "Nothing yet.")]));
}

let last = null;
function draw(v) {
  if (!v) return;
  last = v;
  const keys = v.keys || [];
  const stale = !!v.problem;
  const setup = stale && keys.length === 0;

  $("#setup").hidden = !setup;
  if (setup) {
    $("#setup-problem").textContent = sentence(v.problem);
    $("#setup-cmd").textContent = "fido2-simulator -dir " + v.dir;
    const dirIn = $("#setup-dir");
    if (document.activeElement !== dirIn) dirIn.value = v.dir;
  }
  $("#disconnected").hidden = !stale || setup;
  $("#add").hidden = stale;
  keysEl.classList.toggle("stale", stale);

  const seen = new Set();
  keys.forEach((key, i) => {
    seen.add(key.id);
    let r = rows.get(key.id);
    if (!r) { r = makeRow(key.id); rows.set(key.id, r); }
    r.key = key;
    update(r);
    if (keysEl.children[i] !== r.el) keysEl.insertBefore(r.el, keysEl.children[i] || null);
  });
  for (const [id, r] of rows) if (!seen.has(id)) { r.el.remove(); rows.delete(id); }
  fit();
}

// fit asks for a window as tall as the page.
let fitQueued = false;
function fit() {
  if (fitQueued) return;
  fitQueued = true;
  requestAnimationFrame(() => {
    fitQueued = false;
    const root = $("#root");
    api.Fit(Math.ceil(root.getBoundingClientRect().height), window.innerHeight);
  });
}

$("#add").addEventListener("click", () => call(api.AddKey));
$("#setup-form").addEventListener("submit", (e) => {
  e.preventDefault();
  api.UseDir($("#setup-dir").value).then(draw);
});

window.runtime.EventsOn("state", draw);
api.State().then(draw);
