"use strict";

// ------------------------------------------------------------- helpers ----
// Every string from the network goes into the page as text, never as markup.

const $ = id => document.getElementById(id);
const SVG = "http://www.w3.org/2000/svg";

function fill(el, attrs, kids) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "on") for (const [type, f] of Object.entries(v)) el.addEventListener(type, f);
    else if (v !== null && v !== undefined && v !== false) el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.filter(k => k !== null && k !== undefined && k !== false));
  return el;
}
const h = (tag, attrs, ...kids) => fill(document.createElement(tag), attrs, kids);
const s = (tag, attrs, ...kids) => fill(document.createElementNS(SVG, tag), attrs, kids);

// Untouched text keeps the reader's selection and does not wake screen readers.
function text(el, value) {
  value = String(value);
  if (el.textContent !== value) el.textContent = value;
}
function className(el, value) { if (el.getAttribute("class") !== value) el.setAttribute("class", value); }

function store(key, value) {
  try {
    if (value === undefined) return JSON.parse(localStorage.getItem("netpulse." + key));
    localStorage.setItem("netpulse." + key, JSON.stringify(value));
  } catch { /* storage can be switched off; the choice then lasts for the visit */ }
  return null;
}

/// Updates a table in place: rows are kept by key, cells change only if their
/// content did, so clicks, focus and text selection survive every refresh.
class Table {
  constructor(table, columns, { key, rowClass, onPick, canPick = () => true }) {
    Object.assign(this, { columns, key, rowClass, onPick, canPick, rows: new Map() });
    if (typeof table === "string") table = $(table);
    this.body = table.tBodies[0];
    this.head = table.tHead.rows[0];
    for (const c of columns) {
      const th = h("th", { class: [c.num && "num", c.width].filter(Boolean).join(" ") || null, scope: "col", title: c.hint });
      if (c.sort) th.append(h("button", { type: "button", on: { click: () => c.onSort(c) } }, c.title));
      else th.textContent = c.title;
      this.head.append(th);
      c.th = th;
    }
  }
  update(items) {
    const held = this.body.contains(document.activeElement) ? document.activeElement : null, heldRow = held && held.closest("tr");
    const seen = new Set();
    let at = this.body.firstElementChild;
    for (const item of items) {
      const key = this.key(item);
      seen.add(key);
      let row = this.rows.get(key);
      if (!row) {
        const tr = h("tr", this.onPick && { on: { click: e => this.click(e, key) } });
        row = { tr, cells: this.columns.map(c => h(c.row ? "th" : "td", { scope: c.row && "row", class: [c.num && "num", c.class].filter(Boolean).join(" ") || null })), was: [] };
        tr.append(...row.cells);
        this.rows.set(key, row);
      }
      row.item = item;
      className(row.tr, [this.onPick && this.canPick(item) && "clickable", this.rowClass && this.rowClass(item)].filter(Boolean).join(" "));
      this.columns.forEach((c, i) => {
        const v = c.value(item);
        const id = c.node ? JSON.stringify(v) : String(v);
        if (row.was[i] === id) return;
        row.was[i] = id;
        if (c.node) row.cells[i].replaceChildren(...[c.node(v, item)].flat().filter(Boolean));
        else row.cells[i].textContent = id;
      });
      if (row.tr === at) at = at.nextElementSibling;
      else this.body.insertBefore(row.tr, at);
    }
    for (const [key, row] of this.rows) if (!seen.has(key)) { row.tr.remove(); this.rows.delete(key); }
    // A row that moved, or whose button was drawn anew, has let go of the focus.
    if (held && document.activeElement !== held) (held.isConnected ? held : heldRow.querySelector("button"))?.focus({ preventScroll: true });
  }
  click(e, key) {
    // Selecting text in a row is not a click on it, but a button is a button.
    if (!e.target.closest("button") && String(getSelection())) return;
    if (!this.canPick(this.rows.get(key).item)) return;
    this.onPick(key, e);
  }
  mark(by, down) {
    for (const c of this.columns) {
      if (c.sort && c.sort === by) c.th.setAttribute("aria-sort", down ? "descending" : "ascending");
      else c.th.removeAttribute("aria-sort");
    }
  }
}

/// A box around what counts as trouble.
const flagged = ([v, bad]) => bad ? h("span", { class: "flag" }, v) : v;

/// Null is "none" and goes last whichever way the list is sorted.
function sorted(list, by, down, tie) {
  return list.sort((a, b) => {
    const x = by(a) ?? null, y = by(b) ?? null;
    if ((x === null) !== (y === null)) return x === null ? 1 : -1;
    if (x < y || x > y) return (x < y) !== down ? -1 : 1;
    return tie(a, b);
  });
}
const wordsOf = input => input.value.toLowerCase().split(/\s+/).filter(Boolean);

// Which button of a group is on.
function segmented(id, current, pick) {
  const sync = v => { for (const b of $(id).children) b.setAttribute("aria-pressed", String(b.dataset.v === String(v))); };
  $(id).addEventListener("click", e => {
    const b = e.target.closest("button");
    if (b) { sync(b.dataset.v); pick(b.dataset.v); }
  });
  sync(current);
}

// ------------------------------------------------------------- formats ----

let unit = store("unit") === "bytes" ? "bytes" : "bits";

const digits = v => v >= 99.95 ? v.toFixed(0) : v >= 9.995 ? v.toFixed(1) : v >= 0.005 ? v.toFixed(2) : "0";

function scaled(v, names) {
  let i = 0;
  // 999.7 would print as "1000", so it already belongs to the next unit.
  while (v >= 999.5 && i < names.length - 1) { v /= 1000; i++; }
  return { v, name: names[i], div: 1000 ** i };
}
const RATE = { bits: ["bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"], bytes: ["B/s", "kB/s", "MB/s", "GB/s", "TB/s"] };
/// Both in the unit of the peak, which is the larger one.
function meanAndPeak(mean, peak) {
  const x = scaled(peak * perByte(), RATE[unit]), m = mean * perByte() / x.div;
  return `mean ${m > 0 && m < 0.005 ? "<0.01" : digits(m)}, peak ${digits(x.v)} ${x.name}`;
}
const SIZE = ["B", "kB", "MB", "GB", "TB", "PB"];
const perByte = () => unit === "bits" ? 8 : 1;
const rateParts = b => { const x = scaled(b * perByte(), RATE[unit]); return [digits(x.v), x.name]; };
const rate = b => rateParts(b).join(" ");
const sizeParts = b => { const x = scaled(b, SIZE); return [x.div === 1 ? String(b) : digits(x.v), x.name]; };
const size = b => sizeParts(b).join(" ");
const count = n => Number(n).toLocaleString("en-US");

function span(sec) {
  sec = Math.max(0, Math.round(sec));
  const d = Math.floor(sec / 86400), hr = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
  return d ? `${d}d ${hr}h` : hr ? `${hr}h ${m}m` : m ? `${m}m ${sec % 60}s` : `${sec}s`;
}
/// Coarse, so that the table is not repainted every second.
function ago(sec) {
  if (sec < 60) return "just now";
  if (sec < 3600) return `${Math.floor(sec / 60)} min ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)} h ago`;
  return `${Math.floor(sec / 86400)} d ago`;
}
const two = n => String(n).padStart(2, "0");
const clock = d => `${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
const day = d => `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
function stamp(unix) {
  const d = new Date(unix * 1000);
  return day(d) === day(new Date()) ? clock(d) : `${day(d).slice(5)} ${clock(d).slice(0, 5)}`;
}
const ms = v => v >= 9.95 ? `${v.toFixed(0)} ms` : v >= 0.995 ? `${v.toFixed(1)} ms` : `${v.toFixed(2)} ms`;
const plural = (n, one) => `${n} ${one}${n === 1 ? "" : "s"}`;

// ------------------------------------------------------------- polling ----

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

// Without the user name and password that may be in the address bar: fetch
// refuses addresses that carry them.
const BASE = location.origin + location.pathname;

async function call(path, options = {}) {
  const res = await fetch(new URL(path, BASE), { cache: "no-store", signal: AbortSignal.timeout(6000), ...options });
  if (!res.ok) throw new HttpError(res.status, (await res.text()).slice(0, 300) || `HTTP ${res.status}`);
  return res;
}
const post = (path, body) => call(path, {
  method: "POST",
  headers: { "X-Netpulse": "1", "Content-Type": "application/json" },
  body: body ? JSON.stringify(body) : "",
});

/// Asks again only once the last answer is in, and rests while the tab is
/// hidden, unless `restless`, and while the answer is not `wanted`. Asking early
/// cancels what is under way. A display error is reported as one, not as a lost
/// connection.
class Poller {
  constructor(url, every, show, { restless = false, wanted = () => true } = {}) {
    Object.assign(this, { url, every, show, restless, wanted, run: 0, okAt: null });
    this.now();
  }
  now() {
    clearTimeout(this.timer);
    if (this.abort) this.abort.abort();
    this.abort = new AbortController();
    this.loop(++this.run, this.abort.signal);
  }
  async loop(run, stop) {
    if (document.hidden && !this.restless || !this.wanted()) return;
    let data, got = false;
    try {
      const signal = AbortSignal.any([stop, AbortSignal.timeout(6000)]);
      data = await (await call(this.url(), { signal })).json();
      if (run !== this.run) return;
      got = true;
      this.error = null;
      this.okAt = performance.now();
    } catch (e) {
      if (run !== this.run) return;
      this.error = e;
    }
    if (got) {
      try { this.show(data); } catch (e) { console.error("netpulse: cannot show", this.url(), e); }
    }
    connection.check();
    this.timer = setTimeout(() => this.loop(run, stop), this.every());
  }
}

/// Watches whether the numbers on the page are still moving.
const connection = {
  sampled: 0,
  movedAt: null,
  moved(sampledAt) {
    if (sampledAt === this.sampled) return;
    this.sampled = sampledAt;
    this.movedAt = performance.now();
  },
  check() {
    const quiet = this.movedAt === null ? Infinity : (performance.now() - this.movedAt) / 1000;
    const e = trafficPoll && trafficPoll.error;
    const live = quiet < 4 && !(e && e.status);
    const old = p => Boolean(p && p.okAt !== null && performance.now() - p.okAt > 12000);
    const mapOld = old(networkPoll), upOld = old(uptimePoll);
    // It is asked for in one view only; elsewhere its age means nothing.
    const usageOld = Boolean(programsPoll && programsPoll.error && programsPoll.wanted()) && old(programsPoll);
    let msg = mapOld ? "map is not updating" : upOld ? "uptime is not updating" : usageOld ? "usage is not updating" : "live";
    if (!live) {
      if (e && e.status === 401) msg = "signed out, reload the page";
      else if (e && e.status) msg = `server error ${e.status}`;
      else if (this.movedAt === null) msg = e ? "cannot reach netpulse, retrying" : "connecting";
      else msg = `no new data since ${clock(new Date(this.sampled))}`;
    }
    text($("link-text"), msg);
    className($("link"), "link " + (live && !mapOld && !upOld && !usageOld ? "ok" : this.movedAt === null && !e ? "" : "bad"));
    document.body.classList.toggle("stale", !live && this.movedAt !== null);
    $("view-network").classList.toggle("old", live && mapOld);
    $("view-uptime").classList.toggle("old", live && upOld);
    $("usage").classList.toggle("old", live && usageOld);
  },
};

// --------------------------------------------------------------- views ----

const VIEWS = { network: () => drawNetwork(), traffic: () => drawTraffic(), uptime: () => { drawUptime(); drawSpeed(); } };
const view = () => VIEWS[location.hash.slice(1)] ? location.hash.slice(1) : "network";
let viewed = view();
function route() {
  for (const v of Object.keys(VIEWS)) {
    $("view-" + v).hidden = v !== view();
    if (v === view()) $("nav-" + v).setAttribute("aria-current", "page");
    else $("nav-" + v).removeAttribute("aria-current");
  }
  VIEWS[view()]();
  if (viewed !== view()) scrollTo(0, 0);
  viewed = view();
  // What was fetched at leisure for the other views is wanted now.
  if (view() === "uptime" && uptimePoll) { uptimePoll.now(); speedPoll.now(); }
  if (view() === "traffic" && programsPoll) programsPoll.now();
}

// ------------------------------------------------------------- network ----

let net = null;                 // last answer of api/network
let chosenNet = store("net");
let chosen = null;              // id of the selected device
let show = "all";
let sort = store("sort") || { by: "ip", down: false };

const ipNumber = ip => ip ? ip.split(".").reduce((a, b) => a * 256 + Number(b), 0) : Infinity;
const shortHost = d => d.hostname && d.hostname.split(".")[0];
const label = d => d.name || shortHost(d) || (d.is_self && traffic ? traffic.hostname : "");
const vendor = d => d.vendor || (d.private_mac ? "private address" : "unknown");
const isOffline = d => !d.online;
const inspecting = d => Boolean(d.inspect && d.inspect.running);

/// What a device turned out to be, drawn as 16 by 16 line icons.
const KINDS = {
  computer: ["computer", "M2 3h12v8H2zM6 14h4M8 11v3"],
  phone: ["phone", "M5 1.5h6v13H5zM7.3 12.3h1.4"],
  tablet: ["tablet", "M3 1.5h10v13H3zM7.3 12.3h1.4"],
  printer: ["printer", "M4.5 6V2h7v4M4.5 12H2V6h12v6h-2.5M4.5 9.5h7V14h-7z"],
  tv: ["TV", "M1.5 4.5h13v9h-13zM5 1.5l3 3 3-3"],
  speaker: ["speaker", "M4 1.5h8v13H4zM10.2 10a2.2 2.2 0 1 1-4.4 0a2.2 2.2 0 1 1 4.4 0zM7.6 4.7h.8"],
  camera: ["camera", "M1.5 5H4l1.3-2h5.4L12 5h2.5v8h-13zM10.4 8.8a2.4 2.4 0 1 1-4.8 0a2.4 2.4 0 1 1 4.8 0z"],
  nas: ["NAS", "M3 1.5h10v13H3zM3 5.8h10M3 10.2h10M5.2 3.7h1.4M5.2 8h1.4M5.2 12.3h1.4"],
  router: ["router", "M1.5 8.5h13v5h-13zM4 8.5v-6M12 8.5v-6M4 11h1.4M7.3 11h1.4"],
  switch: ["switch", "M1 5h14v6H1zM3.6 8H5M7.3 8h1.4M11 8h1.4"],
  server: ["server", "M1.5 2.5h13V7h-13zM1.5 9h13v4.5h-13zM4 4.7h1.4M4 11.2h1.4"],
  console: ["game console", "M4.6 4.5h6.8c2 0 3.1 2.2 3.1 5.4c0 2.2-2 2.6-3 1l-.8-1.3H5.3l-.8 1.3c-1 1.6-3 1.2-3-1c0-3.2 1.1-5.4 3.1-5.4zM5.4 6v2.4M4.2 7.2h2.4M10.4 7.2h1"],
  iot: ["smart device", "M4 4h8v8H4zM6.5 4V1.5M9.5 4V1.5M6.5 14.5V12M9.5 14.5V12M4 6.5H1.5M4 9.5H1.5M14.5 6.5H12M14.5 9.5H12"],
};
const identity = d => d.inspect && d.inspect.identity || null;
const kindOf = d => { const i = identity(d); return i && Object.hasOwn(KINDS, i.kind) ? KINDS[i.kind] : null; };
const model = d => { const i = identity(d); return i && i.title ? i.title.slice(0, 80) : ""; };
/// Holds its place when empty, so that the names after it stay in line.
const icon = kind => h("span", { class: "kind" }, kind && s("svg", { viewBox: "0 0 16 16", role: "img", "aria-label": kind[0] }, s("title", {}, kind[0]), s("path", { d: kind[1] })));

function presence(bits) {
  const runs = { 1: "", 0: "" };
  for (let i = 0; i < bits.length;) {
    let j = i;
    while (j < bits.length && bits[j] === bits[i]) j++;
    const [y, tall] = bits[i] === "1" ? [0, 12] : [8, 4];
    if (bits[i] !== "-") runs[bits[i]] += `M${i * 1.25} ${y}h${(j - i) * 1.25}v${tall}h${(i - j) * 1.25}z`;
    i = j;
  }
  const watched = [...bits].filter(b => b !== "-").length, seen = [...bits].filter(b => b === "1").length;
  const says = `Seen in ${seen} of ${watched} watched quarter hours of the last 24 hours`;
  return s("svg", { class: "strip", width: 120, height: 12, viewBox: "0 0 120 12", role: "img", "aria-label": says },
    s("title", {}, says), s("path", { class: "track", d: "M0 11.5H120" }), s("path", { class: "unseen", d: runs[0] }), s("path", { class: "seen", d: runs[1] }));
}

function tags(d) {
  return [
    d.is_self && h("span", { class: "tag self" }, "this machine"),
    d.is_gateway && h("span", { class: "tag gateway" }, "gateway"),
    d.is_new && h("span", { class: "tag new" }, "new"),
  ].filter(Boolean);
}

const onSort = c => {
  sort = { by: c.sort, down: sort.by === c.sort && !sort.down };
  store("sort", sort);
  drawNetwork();
};
const SORTS = {
  // Null is "none" and goes last whichever way the list is sorted.
  ip: d => d.ip ? ipNumber(d.ip) : null,
  name: d => (label(d) || model(d)).toLowerCase() || null,
  vendor: d => d.vendor ? d.vendor.toLowerCase() : null,
  mac: d => d.mac,
  rtt: d => d.rtt_ms,
  seen: d => Math.floor((net.now - d.last_seen) / 60),
};
const devicesTable = new Table("devices", [
  { title: "ip", sort: "ip", onSort, value: d => [d.ip, d.online, d.more_ips.length],
    node: ([ip, on, more], d) => [
      h("i", { class: on ? "dot on" : "dot", role: "img", "aria-label": on ? "online" : "offline" }),
      h("button", { class: "pick", type: "button", "aria-label": `Show details of ${ip || d.mac}` }, ip || "–"),
      more ? h("span", { class: "tag" }, `+${more}`) : null,
    ] },
  { title: "name", sort: "name", onSort, class: "name-cell", value: d => [label(d), model(d), (kindOf(d) || [])[0], d.is_self, d.is_gateway, d.is_new],
    node: ([name, what], d) => [icon(kindOf(d)),
      name || what ? h("span", {}, name || what) : (d.is_self || d.is_gateway || d.is_new ? null : h("span", { class: "dim" }, "–")), ...tags(d),
      name && what ? h("span", { class: "dim model", title: what }, what) : null] },
  { title: "vendor", sort: "vendor", onSort, class: "vendor-cell", value: vendor },
  { title: "mac", sort: "mac", onSort, value: d => d.mac },
  { title: "reply", sort: "rtt", onSort, num: true, value: d => d.rtt_ms === null ? "–" : ms(d.rtt_ms) },
  { title: "last 24 h", value: d => d.presence, node: presence },
  { title: "last seen", sort: "seen", onSort, value: d => ago(net.now - d.last_seen) },
], {
  key: d => d.id,
  rowClass: d => [d.online ? "" : "off", d.id === chosen ? "chosen" : ""].join(" ").trim(),
  onPick: (id, e) => {
    if (id === chosen) return closeDevice();
    choose(id, scrollY);
    $("device").scrollIntoView({ block: "nearest" });
    // From the keyboard, the next Tab goes into the details.
    if (e.detail === 0) $("device").focus({ preventScroll: true });
  },
});

/// `from` is where the page was scrolled to, if a table row was used.
let openedFrom = null;
function choose(id, from = null) {
  chosen = id;
  openedFrom = from;
  drawNetwork();
}
/// Closing the details leads back to the row they were opened from.
function closeDevice() {
  const row = devicesTable.rows.get(chosen), from = openedFrom;
  choose(null);
  if (from === null) return;
  if (row) row.tr.querySelector("button").focus({ preventScroll: true });
  scrollTo({ top: from });
}

/// Networks being scanned first, then ones only remembered from earlier.
function networks() {
  const active = [...new Set(net.networks.map(n => n.net))];
  const known = [...new Set(net.devices.map(d => d.net))].filter(n => !active.includes(n)).sort();
  return { active, known, all: [...active, ...known] };
}

function drawNetwork() {
  if (!net) return;
  drawBanners();
  if (view() !== "network") return;

  const { active, known, all } = networks();
  const best = net.networks.find(n => n.gateway) || net.networks[0];
  const current = all.includes(chosenNet) ? chosenNet : best ? best.net : all[0];

  const options = JSON.stringify([active, known]);
  if ($("net").dataset.options !== options) {
    $("net").dataset.options = options;
    $("net").replaceChildren(
      ...active.map(n => h("option", { value: n }, `${n} on ${net.networks.filter(x => x.net === n).map(x => x.iface).join(", ")}`)),
      ...known.map(n => h("option", { value: n }, `${n}, not connected`)));
  }
  $("net").value = current;
  $("net-pick").hidden = all.length < 2;

  const here = net.networks.filter(n => n.net === current);
  drawScanState(here, current);

  const devices = net.devices.filter(d => d.net === current);
  text($("n-online"), devices.filter(d => d.online).length);
  text($("n-offline"), devices.filter(isOffline).length);
  text($("n-new"), devices.filter(d => d.is_new).length);

  $("deck").hidden = all.length === 0;
  drawDevice(net.devices.find(d => d.id === chosen));
  drawScope(devices, here[0]);
  drawLog();
  drawDevices(devices);
  const v6 = (net.ipv6_only || []).filter(x => x.net === current);
  $("v6").hidden = !v6.length;
  v6Table.update(v6.slice(0, TABLE_LIMIT));
}
const v6Table = new Table("v6-only", [
  { title: "address", class: "lines", value: x => (x.addresses || []).join("\n") || "–" },
  { title: "vendor", class: "vendor-cell", value: x => x.vendor || "unknown" },
  { title: "mac", value: x => x.mac },
  { title: "last seen", value: x => ago(net.now - x.last_seen) },
], { key: x => x.mac });

function drawScanState(here, current) {
  const scanning = here.find(n => n.scanning);
  $("scan").hidden = !net.enabled || !net.networks.length;
  $("scan").disabled = Boolean(scanning);
  className($("progress"), scanning ? "progress on" : "progress");
  $("progress").firstElementChild.style.width = scanning && scanning.total ? `${100 * scanning.sent / scanning.total}%` : "0";

  const n = here[0];
  let state = "";
  if (scanning) state = `sweeping ${scanning.range}`;
  else if (n && n.last_sweep) {
    state = `${n.range} swept at ${stamp(n.last_sweep)}`;
    state += n.next_sweep ? `, next at ${stamp(n.next_sweep)}` : "";
  }
  text($("scan-state"), state);

  // One notice at a time, the most important first.
  const skipped = net.skipped.map(x => `${x.net} on ${x.iface}`).join(", ");
  const failed = here.find(x => x.error);
  let notice = "";
  if (!net.enabled) notice = "Scanning is off (--no-scan).";
  else if (net.missing.length) notice = `There is no interface ${net.missing.join(" or ")} (--iface). Scanning starts when it appears.`;
  else if (!net.networks.length) {
    notice = skipped
      ? `No network card has an IPv4 network. Left alone, as no hardware is behind them: ${skipped}. To scan one, start netpulse with --iface NAME.`
      : "Not connected to an IPv4 network. Scanning starts when it is.";
  } else if (failed) notice = `Scanning ${current} on ${failed.iface} failed: ${failed.error}. Trying again shortly.`;
  else if (!n) notice = `Not connected to ${current}. What you see is from last time.`;
  else if (n.mode === "kernel") {
    notice = "Slow sweeps and no reply times: netpulse lacks CAP_NET_RAW. To fix that: sudo setcap cap_net_raw+ep $(command -v netpulse), then restart it.";
  } else if (n.range !== n.net) notice = `${n.net} is too large to sweep. Covering ${n.range}, the gateway, known devices and whoever sends ARP.`;
  $("net-notice").hidden = !notice;
  text($("net-notice"), notice);
}

function drawDevices(devices) {
  const words = wordsOf($("filter"));
  const keep = { all: () => true, online: d => d.online, offline: isOffline, new: d => d.is_new }[show];
  const list = devices.filter(keep).filter(d => {
    const hay = [d.name, d.hostname, d.ip, ...d.more_ips, ...(d.ipv6 || []), d.mac, vendor(d), model(d), (kindOf(d) || [])[0]].join(" ").toLowerCase();
    return words.every(w => hay.includes(w));
  });
  sorted(list, SORTS[sort.by] || SORTS.ip, sort.down, (a, b) => ipNumber(a.ip) - ipNumber(b.ip) || (a.mac < b.mac ? -1 : 1));
  devicesTable.mark(sort.by, sort.down);
  $("devices").classList.toggle("kinds", devices.some(kindOf));
  devicesTable.update(list.slice(0, TABLE_LIMIT));
  const more = list.length - TABLE_LIMIT;
  $("devices-empty").hidden = list.length > 0 && more <= 0;
  text($("devices-empty"), more > 0 ? `${count(more)} more: use the filter.` : devices.length ? "No device matches." : "No devices yet.");
}

// ---- the map ----
// Distance from the centre is the reply time, on a log scale. Devices are
// spread evenly around the dial in order of address.

const MAP_LIMIT = 300, TABLE_LIMIT = 500;
const C = 320, RIM = 276, INNER = 62, OUTER = 236;
const RTT_MIN = 0.05, RTT_MAX = 200;
const radius = v => {
  const t = Math.log(Math.min(RTT_MAX, Math.max(RTT_MIN, v)) / RTT_MIN) / Math.log(RTT_MAX / RTT_MIN);
  return INNER + t * (OUTER - INNER);
};
const calm = matchMedia("(prefers-reduced-motion: reduce)");
const TURN = 7000;
const sweepAnim = $("sweep").animate([{ transform: "rotate(0deg)" }, { transform: "rotate(360deg)" }], { duration: TURN, iterations: Infinity, easing: "steps(140)" });
if (calm.matches) sweepAnim.cancel();
const blips = new Map();
let dialFor = null;
let scaleMarks = [];            // where the ring labels are: [x, y]

/// Rings, and their labels in the gap between two devices.
function drawDial(timed, devices) {
  const gap = devices ? (Math.floor(devices / 2) + 0.5) / devices : 0.5;
  const key = `${timed} ${gap}`;
  if (dialFor === key) return;
  dialFor = key;
  for (const b of blips.values()) b.anim?.cancel();      // a running animation keeps its element alive
  blips.clear();
  const polar = (a, r) => [C + r * Math.sin(a), C - r * Math.cos(a)];
  const rings = timed ? [0.1, 1, 10, 100] : [];
  scaleMarks = rings.map(v => polar(gap * 2 * Math.PI, radius(v)));
  $("scope").replaceChildren(
    ...Array.from({ length: 12 }, (_, i) => {
      const [x, y] = polar(i * Math.PI / 6, RIM);
      return s("line", { class: "spoke", x1: C, y1: C, x2: x, y2: y });
    }),
    ...rings.map(v => s("circle", { class: "ring", cx: C, cy: C, r: radius(v) })),
    s("circle", { class: "ring rim", cx: C, cy: C, r: RIM }),
    s("g", { id: "blips" }), s("g", { id: "labels" }),
    ...rings.map((v, i) => s("text", { class: "scale", x: scaleMarks[i][0], y: scaleMarks[i][1] + 4, "text-anchor": "middle" }, `${v} ms`)),
    s("circle", { class: "me", cx: C, cy: C, r: 5 }),
    s("text", { class: "scale", x: C, y: C + 21, "text-anchor": "middle" }, "you"));
}

function drawScope(devices, here) {
  const others = devices.filter(d => !d.is_self);
  const on = others.filter(d => d.online).sort((a, b) => ipNumber(a.ip) - ipNumber(b.ip));
  const recent = net.now - 7 * 86400;
  const left = others.filter(d => !d.online && d.last_seen <= recent && d.id !== chosen).length;
  const off = others.filter(d => !d.online && (d.last_seen > recent || d.id === chosen)).sort((a, b) => ipNumber(a.ip) - ipNumber(b.ip));
  // Hundreds of dots say nothing, and thousands (somebody making up devices)
  // would bring the page to a halt: keep those that matter most.
  const rank = d => (d.id === chosen || d.is_gateway ? 8 : 0) + (d.name ? 4 : 0) + (d.is_new ? 0 : 2) + (d.online ? 1 : 0);
  const picked = [...on, ...off].sort((a, b) => rank(b) - rank(a) || a.first_seen - b.first_seen).slice(0, MAP_LIMIT);
  const crowd = on.length + off.length - picked.length;
  const all = picked.sort((a, b) => ipNumber(a.ip) - ipNumber(b.ip) || (a.mac < b.mac ? -1 : 1));
  const timed = !here || here.mode === "arp";
  drawDial(timed, all.length);
  $("sweep").hidden = !here || calm.matches;

  text($("scope-caption"), (timed ? "Closer is faster. " : "") + "On the rim: offline."
    + (crowd ? ` ${count(crowd)} more in the table.` : "") + (left ? ` Not seen for a week, only in the table: ${count(left)}.` : ""));
  $("scope").setAttribute("aria-label",
    `Map of ${plural(on.length, "online device")} and ${off.length} offline. The device table below has the same information.`);

  const speed = here && here.scanning ? 3.5 : 1;
  const seen = new Set();
  const spots = all.map((d, i) => {
    const turn = i / all.length;
    const a = turn * 2 * Math.PI;
    const r = !d.online ? RIM : d.rtt_ms !== null ? radius(d.rtt_ms) : timed ? RIM - 14 : (INNER + OUTER) / 2;
    return { d, turn, x: C + r * Math.sin(a), y: C - r * Math.cos(a) };
  });
  const labelled = placeLabels(spots);

  for (const p of spots) {
    const { d } = p;
    seen.add(d.id);
    let b = blips.get(d.id);
    if (!b) {
      b = { trace: s("line", { class: "trace", x1: C, y1: C }), halo: s("circle", { class: "halo", r: 11 }), mark: s("path", { class: "mark" }),
        label: s("text", { class: "label" }), title: s("title") };
      b.spot = s("g", {}, b.halo, b.mark);
      b.g = s("g", {}, b.title, b.trace, b.spot);
      blips.set(d.id, b);
      $("blips").append(b.g);
      $("labels").append(b.label);
    }
    className(b.g, ["blip", !d.online && "off", d.is_new && "new", d.is_gateway && "gateway", d.id === chosen && "chosen", d.id === near && "near"].filter(Boolean).join(" "));
    className(b.label, d.online ? "label" : "label off");
    b.trace.setAttribute("x2", p.x);
    b.trace.setAttribute("y2", p.y);
    b.trace.setAttribute("visibility", d.online ? "visible" : "hidden");
    b.spot.setAttribute("transform", `translate(${p.x} ${p.y})`);
    Object.assign(b, { x: p.x, y: p.y });
    b.mark.setAttribute("d", d.is_gateway ? "M0-8L8 0L0 8L-8 0Z" : "M0-5.5A5.5 5.5 0 1 1 0 5.5A5.5 5.5 0 1 1 0-5.5Z");
    text(b.title, [d.ip, label(d), model(d), vendor(d), d.online ? d.rtt_ms !== null && ms(d.rtt_ms) : "offline"].filter(Boolean).join("  "));
    const l = labelled.get(d.id);
    b.label.setAttribute("visibility", l ? "visible" : "hidden");
    if (l) {
      b.label.setAttribute("x", l.x);
      b.label.setAttribute("y", l.y);
      b.label.setAttribute("text-anchor", l.anchor);
      text(b.label, l.text);
    }
    // Lighting up as the beam passes is worth it only while single blips can
    // be told apart, and costs a repaint each time.
    if (!calm.matches && spots.length <= 80) {
      b.anim ??= b.mark.animate([{ opacity: 1 }, { opacity: .55, offset: .5 }, { opacity: .55 }], { duration: TURN, iterations: Infinity, easing: "steps(12)" });
      const t = Number(sweepAnim.currentTime) % TURN;
      b.anim.currentTime = ((t - p.turn * TURN) % TURN + TURN) % TURN + TURN;
      b.anim.playbackRate = speed;
    } else if (b.anim) {
      b.anim.cancel();
      b.anim = null;
    }
  }
  sweepAnim.playbackRate = speed;
  for (const [id, b] of blips) if (!seen.has(id)) { b.anim?.cancel(); b.g.remove(); b.label.remove(); blips.delete(id); }
}

/// The blip closest to the pointer: with many of them, each is too small a
/// target of its own.
function nearestBlip(e) {
  const box = $("scope").getBoundingClientRect(), k = 640 / box.width;
  const x = (e.clientX - box.left) * k, y = (e.clientY - box.top) * k;
  let best = null, dist = 22 * Math.max(1, k);
  for (const [id, b] of blips) {
    const d = Math.hypot(b.x - x, b.y - y);
    if (d < dist) [best, dist] = [id, d];
  }
  return best;
}
$("scope").addEventListener("click", e => {
  const id = nearestBlip(e);
  if (id) choose(id === chosen ? null : id);
});
let near = null;
function pointAt(id) {
  if (near === id) return;
  if (blips.has(near)) blips.get(near).g.classList.remove("near");
  near = id;
  if (blips.has(id)) blips.get(id).g.classList.add("near");
}
$("scope").addEventListener("pointermove", e => pointAt(nearestBlip(e)));
$("scope").addEventListener("pointerleave", () => pointAt(null));

const segments = new Intl.Segmenter();
const ruler = document.createElement("canvas").getContext("2d");
const widths = new Map();
function textWidth(t) {
  if (!widths.has(t)) {
    if (widths.size > 5000) widths.clear();
    ruler.font = '12px ui-monospace, "JetBrains Mono", "DejaVu Sans Mono", Menlo, monospace';
    widths.set(t, ruler.measureText(t).width + 1);
  }
  return widths.get(t);
}

/// Labels that do not run into each other, most important devices first.
function placeLabels(spots) {
  // The drawing shrinks with the page; its text should not.
  const k = Math.min(2, Math.max(1, 640 / ($("scope").clientWidth || 640)));
  $("scope").style.setProperty("--k", k);
  const taken = spots.map(p => [p.x - 8, p.y - 8, p.x + 8, p.y + 8]);
  taken.push([C - 14 * k, C - 8, C + 14 * k, C + 26]);
  for (const [x, y] of scaleMarks) taken.push([x - 24 * k, y - 7 * k, x + 24 * k, y + 7 * k]);
  const weight = d => (d.id === chosen ? 16 : 0) + (d.is_gateway ? 8 : 0) + (d.is_new ? 4 : 0) + (d.online ? 2 : 0) + (label(d) ? 1 : 0);
  const out = new Map(), labels = [];
  for (const p of [...spots].sort((a, b) => weight(b.d) - weight(a.d))) {
    let t = label(p.d) || model(p.d) || "." + (p.d.ip || "").split(".").pop();
    const chars = [...segments.segment(t)].map(x => x.segment);
    if (chars.length > 18) t = chars.slice(0, 17).join("") + "…";
    const w = textWidth(t) * k, hh = 7 * k;
    const right = [p.x + 15, p.y + 4 * k, "start", [p.x + 12, p.y - hh, p.x + 15 + w, p.y + hh]];
    const left = [p.x - 15, p.y + 4 * k, "end", [p.x - 15 - w, p.y - hh, p.x - 12, p.y + hh]];
    const below = [p.x, p.y + 11 + 11 * k, "middle", [p.x - w / 2, p.y + 10, p.x + w / 2, p.y + 12 + 13 * k]];
    const above = [p.x, p.y - 13, "middle", [p.x - w / 2, p.y - 12 - 13 * k, p.x + w / 2, p.y - 11]];
    const order = p.x >= C ? [right, left, below, above] : [left, right, below, above];
    const inside = b => b[0] >= -4 && b[2] <= 644 && b[1] >= 0 && b[3] <= 640;
    const free = (b, list) => inside(b) && !list.some(t => b[0] < t[2] && b[2] > t[0] && b[1] < t[3] && b[3] > t[1]);
    // In a crowd the ones that matter may cover blips, but not other labels.
    const matters = p.d.is_gateway || p.d.is_new || p.d.id === chosen;
    const spot = order.find(o => free(o[3], [...taken, ...labels])) || (matters && order.find(o => free(o[3], labels)))
      || (p.d.id === chosen ? order[0] : null);
    if (!spot) continue;
    labels.push(spot[3]);
    out.set(p.d.id, { x: spot[0], y: spot[1], anchor: spot[2], text: t });
  }
  return out;
}

// ---- one device ----
const LOOKS = { identify: "identifying", ports: "checking ports", "all-ports": "checking all ports" };
const PORT_ROWS = 500;          // something that answers on every port gives a long list
let deviceCard = null;
function drawDevice(d) {
  $("device").hidden = !d;
  $("deck").classList.toggle("open", Boolean(d));
  if (!d) { deviceCard = null; $("device").replaceChildren(); return; }
  if (!deviceCard || deviceCard.id !== d.id) deviceCard = buildDevice(d);
  const c = deviceCard, kind = kindOf(d), known = identity(d);
  c.d = d;
  text(c.title, label(d) || model(d) || d.ip || d.mac);
  if (c.kind !== kind) { c.kind = kind; c.icon.replaceChildren(icon(kind)); }
  const facts = {
    status: d.online ? "online" : `offline, last seen ${stamp(d.last_seen)} (${ago(net.now - d.last_seen)})`,
    kind: known && ([kind && kind[0], model(d)].filter(Boolean).join(", ") || "not recognised"),
    ip: [d.ip, ...d.more_ips].filter(Boolean).join(", "),
    ipv6: (d.ipv6 || []).join("\n"),
    mac: d.mac,
    vendor: vendor(d),
    hostname: d.hostname,
    reply: d.is_self || d.rtt_ms === null ? "" : ms(d.rtt_ms),
    "first seen": stamp(d.first_seen),
  };
  for (const [k, v] of Object.entries(facts)) {
    c.facts[k].forEach(el => { el.hidden = !v; });
    text(c.facts[k][1], v || "");
  }
  c.facts.vendor[1].title = d.vendor || !d.private_mac ? "" : "The device made its MAC address up, as phones and virtual machines do";
  if (c.bits !== d.presence) { c.bits = d.presence; c.strip.replaceChildren(presence(d.presence)); }
  c.forget.hidden = d.online || d.is_self;
  drawLook(c, d);
}

/// What identifying it and checking its ports has shown.
function drawLook(c, d) {
  c.look.hidden = d.inspect === undefined;         // an older netpulse cannot do it
  const i = d.inspect || {}, running = i.running, known = i.identity, ports = i.ports;
  const never = !d.online ? "The device is offline" : !d.ip ? "The device has no address" : "";
  for (const [b, title] of c.looks) {
    b.setAttribute("aria-disabled", String(Boolean(running || c.asking || never)));
    b.title = never || title;
  }
  const done = Math.round(100 * Math.min(1, Math.max(0, i.done || 0)));
  className(c.bar, running ? "progress on" : "progress");
  c.bar.firstElementChild.style.width = `${running ? done : 0}%`;
  c.bar.setAttribute("aria-valuenow", done);
  const failed = c.refused ? `could not start: ${c.refused}` : i.error ? `failed: ${i.error}` : "";
  className(c.says, running || !failed ? "dim" : "failed");
  text(c.says, running ? LOOKS[running] || "running" : failed);
  text(c.done, running ? `${done} %` : "");

  c.clues.hidden = !known;
  if (known && c.cluesOf !== known.t) {
    c.cluesOf = known.t;
    const clues = known.clues || [];
    c.clues.replaceChildren(h("h3", {}, "clues ", h("small", {}, stamp(known.t))),
      clues.length ? h("dl", { class: "facts" }, ...clues.slice(0, 50).flatMap(x => [h("dt", {}, x.from), h("dd", { title: x.text }, x.text)]))
        : h("p", { class: "dim" }, "none found"));
  }
  c.ports.hidden = !ports;
  if (ports && c.portsOf !== ports.t) {
    c.portsOf = ports.t;
    // The server lists the first few hundred; the counts tell how many there are.
    const open = ports.open || [], listed = Math.min(open.length, PORT_ROWS);
    const all = Math.max(open.length, (ports.tried || 0) - (ports.closed || 0) - (ports.silent || 0));
    c.portsTable.update(open.slice(0, PORT_ROWS));
    c.portsBox.hidden = !open.length;
    text(c.portsSum, !all && !ports.closed ? `${stamp(ports.t)}, no answer: off, or behind a firewall`
      : `${stamp(ports.t)}, ${ports.all ? "all" : count(ports.tried || 0)} tried: ${count(all)} open`
      + (all > listed ? ` (first ${count(listed)} listed)` : "") + `, ${count(ports.closed || 0)} closed, ${count(ports.silent || 0)} silent`);
  }
}

function buildDevice(d) {
  const c = { id: d.id, facts: {}, icon: h("span"), title: h("strong"), strip: h("dd"), refused: "" };
  const list = h("dl", { class: "facts" });
  for (const k of ["status", "kind", "ip", "ipv6", "mac", "vendor", "hostname", "reply", "first seen"]) {
    c.facts[k] = [h("dt", {}, k), h("dd")];
    list.append(...c.facts[k]);
  }
  list.append(h("dt", {}, "last 24 h"), c.strip);
  const input = h("input", { value: d.name || "", maxlength: 48, placeholder: "give it a name", "aria-label": "Device name", autocomplete: "off", spellcheck: "false" });
  const done = h("span", { class: "dim", role: "status" });
  const act = async (what, path, body) => {
    try { await post(path, body); text(done, what); networkPoll.now(); }
    catch (e) { text(done, `failed: ${e.message}`); }
  };
  c.forget = h("button", { type: "button", title: "Remove it from the list; it counts as new if it comes back" }, "forget");
  c.forget.addEventListener("click", () => act("forgotten", "api/device/forget", { id: d.id }));

  const inspect = async what => {
    if (inspecting(c.d) || c.asking || !c.d.ip || !c.d.online) return;
    c.asking = true;
    c.refused = "";
    drawLook(c, c.d);
    try {
      await post("api/device/inspect", { id: d.id, what });
      c.d.inspect = { identity: null, ports: null, ...c.d.inspect, running: what, done: 0, error: null };
    } catch (e) {
      c.refused = e.message;
      // Others being looked at are done sooner or later.
      setTimeout(() => { c.refused = ""; if (deviceCard === c) drawLook(c, c.d); }, 10000);
    }
    c.asking = false;
    drawLook(c, c.d);
    networkPoll.now();
  };
  const look = (what, name, title, quiet) => [h("button", { type: "button", class: quiet ? "quiet" : null, on: { click: () => inspect(what) } }, name), title];
  c.looks = [
    look("identify", "identify", "Ask the device what it is"),
    look("ports", "check ports", "Try about 200 common TCP ports"),
    look("all-ports", "all ports", "Try all 65,535 TCP ports; takes a while", true)];
  c.says = h("span", { role: "status" });
  c.done = h("span", { class: "dim" });
  c.bar = h("div", { class: "progress", role: "progressbar", "aria-label": "Progress", "aria-valuemin": 0, "aria-valuemax": 100 }, h("i"));
  c.clues = h("div", { class: "clues" });
  const table = h("table", {}, h("thead", {}, h("tr")), h("tbody"));
  c.portsTable = new Table(table, [
    { title: "port", num: true, value: p => p.port },
    { title: "service", value: p => p.service || SERVICES[p.port] || "" },
    { title: "about", class: "wrap", value: p => p.about || "" },
  ], { key: p => p.port });
  c.portsSum = h("small", { title: "Silent: no answer at all, mostly a firewall" });
  c.portsBox = h("div", { class: "scroll" }, table);
  c.ports = h("div", {}, h("h3", {}, "ports ", c.portsSum), c.portsBox);
  c.look = h("div", { class: "look" }, h("div", { class: "look-bar" }, ...c.looks.map(([b]) => b), c.says, c.done), c.bar, c.clues, c.ports);

  $("device").replaceChildren(
    h("div", { class: "device-head" }, h("div", {}, c.icon, c.title), h("button", { type: "button", "aria-label": "Close", on: { click: closeDevice } }, "×")),
    list,
    h("form", { class: "name-form", on: { submit: e => { e.preventDefault(); act("saved", "api/device/name", { id: d.id, name: input.value }); } } },
      input, h("button", {}, "save"), c.forget),
    done,
    c.look);
  return c;
}

// ---- log and alerts ----
let logTop = null;
function drawLog() {
  const top = net.events.length ? net.events[0].id : 0;
  if (logTop === top) return;
  logTop = top;
  const words = { info: null, warn: "Warning: ", alert: "Alert: " };
  $("log").replaceChildren(...(net.events.length ? net.events : [{ t: net.now, level: "info", text: "Nothing yet." }])
    .map(e => h("li", { class: e.level }, h("time", {}, stamp(e.t)), h("span", { class: "text" }, words[e.level] ? h("b", {}, words[e.level]) : null, e.text))));
}

const dismissedUpTo = () => {
  const d = store("dismissed");
  return d && d.list === net.list_id ? d.id : 0;
};
function drawBanners() {
  const open = net.events.filter(e => e.level === "alert" && e.id > dismissedUpTo() && net.now - e.t < 86400);
  const key = net.list_id + open.map(e => e.id).join();
  if ($("banners").dataset.key === key) return;
  $("banners").dataset.key = key;
  const shown = open.slice(0, 1).map(e => h("div", { class: "banner", role: "alert" },
    h("span", {}, `${stamp(e.t)}  ${e.text}${open.length > 1 ? ` (and ${open.length - 1} more in the log)` : ""}`),
    h("button", { type: "button", on: { click: () => { store("dismissed", { list: net.list_id, id: open[0].id }); drawBanners(); } } }, "dismiss")));
  $("banners").replaceChildren(...shown);
}

// ------------------------------------------------------------- traffic ----

let traffic = null;             // last answer of api/traffic
let iface = store("iface") || "";
let windowSecs = [60, 300, 900, 3600].includes(store("window")) ? store("window") : 300;
let cursor = null;              // chart point under the pointer or keyboard, counted from the newest

const SERVICES = { 21: "ftp", 22: "ssh", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 139: "netbios", 143: "imap", 443: "https",
  445: "smb", 465: "smtps", 587: "submission", 631: "ipp", 993: "imaps", 995: "pop3s", 2049: "nfs", 3306: "mysql", 5355: "llmnr",
  5432: "postgresql", 6379: "redis", 8006: "proxmox", 8080: "http-alt", 8443: "https-alt", 9090: "prometheus",
  9100: "node-exporter", 25565: "minecraft", 27015: "source rcon", 27017: "mongodb", 32400: "plex" };

const pickIface = name => {
  iface = name;
  store("iface", iface);
  trafficPoll.now();
};
const ifacesTable = new Table("ifaces", [
  { title: "name", value: i => [i.name, i.state, i.name === iface], node: ([name, state, on]) => [
    h("i", { class: "dot " + (state === "up" ? "on" : state === "down" || state === "gone" ? "" : "on") }),
    h("button", { class: "pick", type: "button", "aria-pressed": String(on), "aria-label": `Chart ${name}` }, name)] },
  { title: "state", value: i => i.state },
  { title: "in", num: true, value: i => i.state === "gone" ? "–" : rate(i.rx_rate) },
  { title: "out", num: true, value: i => i.state === "gone" ? "–" : rate(i.tx_rate) },
  { title: "peak in", num: true, value: i => rate(i.peak_rx) },
  { title: "peak out", num: true, value: i => rate(i.peak_tx) },
  { title: "received", num: true, value: i => size(i.rx_bytes) },
  { title: "sent", num: true, value: i => size(i.tx_bytes) },
  { title: "errors", num: true, value: i => count(i.rx_errs + i.tx_errs) },
  { title: "drops", num: true, value: i => count(i.rx_drop + i.tx_drop) },
], {
  key: i => i.name,
  rowClass: i => [i.name === iface && "chosen", ["down", "gone"].includes(i.state) && "off"].filter(Boolean).join(" "),
  onPick: name => pickIface(name === iface ? "" : name),
});
const portsTable = new Table("ports", [
  { title: "port", value: p => p.port },
  { title: "usual service", value: p => SERVICES[p.port] || "" },
  { title: "reachable from", value: p => p.local_only ? "this machine" : "the network" },
  { title: "connections", num: true, value: p => count(p.conns) },
], { key: p => p.port });

function big(el, [value, unitName]) {
  const now = value + " " + unitName;
  if (el.dataset.now === now) return;
  el.dataset.now = now;
  el.replaceChildren(value, h("small", {}, unitName));
}

const NOTHING = { iface: null, of: [], rx_rate: 0, tx_rate: 0, session_rx: 0, session_tx: 0, boot_rx: 0, boot_tx: 0,
  peak_rx: 0, peak_tx: 0, mean_rx: 0, mean_tx: 0, rx: [], tx: [] };
let shown = NOTHING;            // what the tiles and the chart show

/// The name of the browser tab tells of an outage, also while it is in the back.
function title() {
  const name = traffic ? `${traffic.hostname} · netpulse` : "netpulse";
  document.title = uptime && uptime.state === "down" ? `✕ internet down · ${name}` : name;
}

function drawTraffic() {
  const d = traffic;
  if (!d) return;
  text($("host"), d.hostname);

  title();
  text($("foot-host"), `netpulse ${d.version} · ${d.hostname} up ${span(d.uptime_secs)}`);
  if (!d.selection.iface) {
    text($("top-in"), rate(d.selection.rx_rate));
    text($("top-out"), rate(d.selection.tx_rate));
  } else {
    const cards = d.interfaces.filter(i => i.hardware);
    const sum = k => (cards.length ? cards : d.interfaces.filter(i => i.name !== "lo")).reduce((a, i) => a + i[k], 0);
    text($("top-in"), rate(sum("rx_rate")));
    text($("top-out"), rate(sum("tx_rate")));
  }
  if (view() !== "traffic") return;

  const names = d.interfaces.map(i => i.name);
  const missing = iface && !names.includes(iface);
  const options = JSON.stringify([names, missing && iface]);
  if ($("iface").dataset.options !== options) {
    $("iface").dataset.options = options;
    $("iface").replaceChildren(h("option", { value: "" }, "all network cards"),
      ...names.map(n => h("option", { value: n }, n)),
      ...(missing ? [h("option", { value: iface }, `${iface}, not present`)] : []));
  }
  $("iface").value = iface;

  // The server answers with the total when it does not know the interface.
  const sel = missing ? NOTHING : d.selection;
  const gone = missing || d.interfaces.some(i => i.name === iface && i.state === "gone");
  const covered = Math.min(d.window, d.monitor_secs);
  const over = covered >= d.window ? { 60: "1 min", 300: "5 min", 900: "15 min", 3600: "hour" }[d.window] : span(covered);
  big($("t-in"), gone ? ["–", ""] : rateParts(sel.rx_rate));
  big($("t-out"), gone ? ["–", ""] : rateParts(sel.tx_rate));
  for (const [id, mean, peak] of [["t-in-sub", sel.mean_rx, sel.peak_rx], ["t-out-sub", sel.mean_tx, sel.peak_tx]]) {
    text($(id), meanAndPeak(mean, peak));
    $(id).title = `Over the last ${over}`;
  }
  big($("t-rx"), sizeParts(sel.session_rx));
  big($("t-tx"), sizeParts(sel.session_tx));
  text($("t-rx-sub"), `in ${span(d.monitor_secs)}, ${size(sel.boot_rx)} since boot`);
  text($("t-tx-sub"), `in ${span(d.monitor_secs)}, ${size(sel.boot_tx)} since boot`);
  const of = sel.of.length > 3 ? `${sel.of.length} network cards` : sel.of.join(" + ");
  text($("chart-title"), missing ? `${iface} is not present` : sel.iface ? `rate, ${sel.iface}` : `rate, all network cards${of ? ` (${of})` : ""}`);
  shown = sel;
  drawChart();

  ifacesTable.update(d.interfaces);
  const t = d.tcp;
  text($("c-est"), count(t.established));
  text($("c-acc"), count(t.accepted));
  text($("c-opn"), count(t.opened));
  text($("c-ret"), count(t.retrans_segs));
  text($("c-ret-sub"), t.out_segs ? `${(100 * t.retrans_segs / t.out_segs).toFixed(2)} % of ${count(t.out_segs)} segments` : "");
  portsTable.update(d.listeners);
  $("ports-empty").hidden = d.listeners.length > 0;
  drawUsage();
}

// ---- chart ----
let plot = null;
/// Seconds before the newest sample at which point `i` of `n` ends.
const age = (i, n, d) => i === n - 1 ? 0 : d.tail + (n - 2 - i) * d.step;

function drawChart() {
  const d = traffic, sel = shown, svg = $("chart");
  const W = svg.clientWidth, H = svg.clientHeight;
  if (!W) return;
  const m = { l: 58, r: 12, t: 12, b: 22 }, pw = W - m.l - m.r, ph = H - m.t - m.b;
  const n = sel.rx.length;
  const peak = Math.max(1 / perByte(), ...sel.rx.map(Number), ...sel.tx.map(Number));
  const u = scaled(peak * perByte(), RATE[unit]);
  const raw = u.v / 4, p10 = 10 ** Math.floor(Math.log10(raw)), f = raw / p10;
  const step = (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p10;
  const top = Math.max(step, Math.ceil(u.v / step - 1e-9) * step);
  const X = i => m.l + pw * (1 - age(i, n, d) / d.window);
  const Y = b => m.t + ph * (1 - b * perByte() / u.div / top);

  const kids = [];
  for (let v = 0; v <= top + step / 2; v += step) {
    const y = m.t + ph * (1 - v / top);
    kids.push(s("line", { class: "grid", x1: m.l, x2: W - m.r, y1: y, y2: y }),
      s("text", { x: m.l - 8, y: y + 4, "text-anchor": "end" }, String(+v.toPrecision(6))));
  }
  kids.push(s("text", { x: m.l + 4, y: m.t + 11 }, u.name));
  const parts = pw < 420 ? 2 : 4;
  for (let k = 0; k <= parts; k++) {
    const t = clock(new Date(d.sampled_at_ms - (1 - k / parts) * d.window * 1000));
    kids.push(s("text", { x: m.l + pw * k / parts, y: H - 5, "text-anchor": k === 0 ? "start" : k === parts ? "end" : "middle" },
      d.window > 300 ? t.slice(0, 5) : t));
  }
  // Null means nothing was measured: a gap, not a zero.
  const path = a => a.map((v, i) => v === null ? ""
    : `${i && a[i - 1] !== null ? "L" : "M"}${X(i).toFixed(1)} ${Y(v).toFixed(1)}${(!i || a[i - 1] === null) && (i === n - 1 || a[i + 1] === null) ? "h0.1" : ""}`).join("");
  if (n > 1) {
    kids.push(s("path", { class: "line out", d: path(sel.tx) }), s("path", { class: "line in", d: path(sel.rx) }));
  } else {
    kids.push(s("text", { x: m.l + pw / 2, y: m.t + ph / 2, "text-anchor": "middle" }, iface && !d.selection.iface ? "no data" : "collecting data…"));
  }
  kids.push(s("g", { id: "cross" }));
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.replaceChildren(...kids);
  const says = `Traffic over the last ${span(Math.min(d.window, d.monitor_secs))}. Incoming mean ${rate(sel.mean_rx)}, peak ${rate(sel.peak_rx)}. Outgoing mean ${rate(sel.mean_tx)}, peak ${rate(sel.peak_tx)}. Arrow keys read single points.`;
  if (document.activeElement !== svg) svg.setAttribute("aria-label", says);
  plot = { m, pw, ph, W, n, X, Y };
  drawCursor();
}

function drawCursor() {
  const g = $("cross"), tip = $("tip"), d = traffic;
  if (!g || !plot) return;
  if (cursor === null || plot.n < 2) { g.replaceChildren(); tip.hidden = true; return; }
  const { n, X, Y, m, ph, W } = plot;
  const i = Math.max(0, n - 1 - cursor), rx = shown.rx[i], tx = shown.tx[i], x = X(i);
  g.replaceChildren(s("line", { class: "cross", x1: x, x2: x, y1: m.t, y2: m.t + ph }),
    ...(rx === null ? [] : [s("circle", { class: "out", cx: x, cy: Y(tx), r: 4.5 }), s("circle", { class: "in", cx: x, cy: Y(rx), r: 4.5 })]));
  const when = clock(new Date(d.sampled_at_ms - age(i, n, d) * 1000));
  const line = (k, v) => h("div", {}, h("i", { class: "key " + k }), h("b", {}, rate(v)), ` ${k}`);
  tip.replaceChildren(h("div", { class: "dim" }, d.step > 1 ? `${d.step} s mean to ${when}` : when),
    ...(rx === null ? [h("div", {}, "nothing measured")] : [line("in", rx), line("out", tx)]));
  tip.hidden = false;
  const w = tip.offsetWidth;
  tip.style.left = `${Math.max(0, x + 14 + w > W ? x - 14 - w : x + 14)}px`;
}

// ---- usage: what each program and each host has moved ----

let usage = null;               // last answer of api/programs
let usageBy = store("usageBy") === "hosts" ? "hosts" : "programs";
let usageWindow = ["today", "week", "month", "all"].includes(store("usageWindow")) ? store("usageWindow") : "today";
let usageAll = false;           // every row, or only the first ones
let usageSort = { programs: { by: "total", down: true }, hosts: { by: "total", down: true }, ...store("usageSort") };
const opened = new Set();       // programs whose hosts are shown
const FIRST_ROWS = 12, FIRST_LANDS = 9;

const NO_PROGRAM = "Traffic that no program could be found for";
const OTHER = "Hosts that were too many to keep apart";
const REGISTERED = "where the network is registered, not where the server stands";
const regions = new Intl.DisplayNames("en", { type: "region" });

/// Flags are pairs of letters that only a colour font turns into a picture.
/// Without one the country code stands alone.
const FLAGS = (() => {
  const g = Object.assign(document.createElement("canvas"), { width: 24, height: 20 }).getContext("2d", { willReadFrequently: true });
  g.font = '14px "Noto Color Emoji", "Twemoji Mozilla", "Apple Color Emoji", "Segoe UI Emoji", sans-serif';
  g.fillText("\u{1F1FA}\u{1F1F8}", 0, 15);
  const p = g.getImageData(0, 0, 24, 20).data;
  for (let i = 0; i < p.length; i += 4) if (p[i + 3] > 200 && Math.abs(p[i] - p[i + 2]) > 60) return true;
  return false;
})();
const landCode = code => /^[A-Z]{2}$/.test(code || "") && code !== "ZZ" ? code : null;
const landName = code => regions.of(code);
const flag = code => FLAGS && h("span", { class: "emoji", "aria-hidden": "true" },
  code && landName(code) !== code ? String.fromCodePoint(...[...code].map(x => 0x1F1E6 + x.charCodeAt(0) - 65)) : "");
/// Flag and code, or a word for the own network, always as wide.
function land(code, local) {
  code = local ? null : landCode(code);
  return h("span", { class: "land dim", title: local ? "On your own network" : code ? `${landName(code)}: ${REGISTERED}` : null }, flag(code), h("span", {}, code || (local ? "lan" : "–")));
}

const bytes = v => v === null || v === undefined ? "–" : size(v);
const both = x => (x.in || 0) + (x.out || 0);
const placed = () => Boolean(usage && usage.geo && usage.geo.state !== "off" && (usage.countries || []).some(c => landCode(c.country)));
/// The name a host has on the internet, or on the map of the own network.
function hostName(x) {
  const d = x.name || !net ? null : net.devices.find(d => d.ip === x.ip);
  return x.name || d && label(d) || x.ip;
}
/// Hosts that were too many to keep apart are one without an address.
const addressOf = x => x.ip === "0.0.0.0" ? "" : x.ip;
const hostLine = ([name, code, local, places, owner], x) => h("div", { class: "host-line" }, places && land(code, local && addressOf(x)),
  h("span", { class: "ident", title: !addressOf(x) ? OTHER : name === x.ip ? name : `${name}, ${x.ip}` }, name), owner && h("span", { class: "dim owner", title: owner }, owner));
/// Where the page is too narrow for columns of their own, address and owner
/// stand below the name.
const hostCell = ([name, code, local, places, owner], x) => [hostLine([name, code, local, places], x),
  h("div", { class: "below dim" }, [name !== x.ip && addressOf(x), owner].filter(Boolean).join(", "))];

/// The part of all traffic, in tenths of a percent, received and sent.
function shareOf(x, all) { return all && typeof x.in === "number" ? [x.in, x.out].map(v => Math.round(1000 * (v || 0) / all)) : null; }
function shareBar(v) {
  if (!v) return null;
  const sum = v[0] + v[1], says = sum ? `${(sum / 10).toFixed(1)} %` : "under 0.1 %";
  return s("svg", { class: "share", viewBox: "0 0 1000 4", preserveAspectRatio: "none", role: "img", "aria-label": says }, s("title", {}, says),
    s("rect", { class: "all", width: 1000, height: 4 }), s("rect", { class: "in", width: v[0], height: 4 }), s("rect", { class: "out", x: v[0], width: v[1], height: 4 }));
}

const sortUsage = kind => c => {
  const now = usageSort[kind];
  // Numbers are first wanted from the top.
  usageSort = { ...usageSort, [kind]: { by: c.sort, down: now.by === c.sort ? !now.down : Boolean(c.num || c.most) } };
  store("usageSort", usageSort);
  drawUsage();
};
const byProgram = sortUsage("programs"), byHost = sortUsage("hosts");
const PROGRAM_SORTS = { name: p => p.name ? p.name.toLowerCase() : null, in: p => p.in, out: p => p.out, total: both, rateIn: p => p.active ? p.rate_in : null, rateOut: p => p.active ? p.rate_out : null, hosts: p => p.host_count };
const HOST_SORTS = { name: x => hostName(x).toLowerCase(), in: x => x.in, out: x => x.out, total: x => x.in === null ? null : both(x),
  conns: x => x.conns ? x.conns.inbound + x.conns.outbound : null, programs: x => (x.programs || []).join(", ").toLowerCase() || null, owner: x => x.owner ? x.owner.toLowerCase() : null, ip: x => x.ip.replace(/\d+/g, n => n.padStart(4, "0")) };

/// Hosts that were left out of the record may have been others every day.
const atLeast = (n, p) => count(n) + (p.host_count_more ? "+" : "");

/// A row is a program { p }, one of its hosts { p, host }, or the rest of them { p, rest }.
const canOpen = r => Boolean(r.p.hosts && r.p.hosts.length);
const programsTable = new Table("programs", [
  { title: "program", sort: "name", onSort: byProgram,
    value: r => r.host ? [hostName(r.host), r.host.country, r.host.local, placed(), r.host.owner] : r.rest ? [atLeast(r.rest, r.p)] : [r.p.name, r.p.path, canOpen(r), opened.has(r.key)],
    node: (v, r) => {
      if (r.host) return hostLine(v, r.host);
      if (r.rest) return h("div", { class: "host-line dim" }, `${v[0]} more ${v[0] === "1" ? "host" : "hosts"}`);
      const [name, path, can, open] = v, title = name ? path : NO_PROGRAM;
      return [can ? h("button", { class: "pick fold", type: "button", "aria-expanded": String(open), title }, name || "unnamed") : h("span", { class: "fold", title }, name || "unnamed"),
        open && path && h("span", { class: "dim path-of" }, path)];
    } },
  { title: "received", num: true, width: "w-size", sort: "in", onSort: byProgram, value: r => bytes((r.host || r.sum || r.p).in) },
  { title: "sent", num: true, width: "w-size", sort: "out", onSort: byProgram, value: r => bytes((r.host || r.sum || r.p).out) },
  { title: "share", most: true, width: "w-bar", class: "w-bar", sort: "total", onSort: byProgram, value: r => shareOf(r.host || r.sum || r.p, r.all), node: shareBar },
  { title: "in now", num: true, width: "w-rate", sort: "rateIn", onSort: byProgram, value: r => r.host || r.rest ? "" : r.p.active ? rate(r.p.rate_in || 0) : "–" },
  { title: "out now", num: true, width: "w-rate", sort: "rateOut", onSort: byProgram, value: r => r.host || r.rest ? "" : r.p.active ? rate(r.p.rate_out || 0) : "–" },
  { title: "hosts", num: true, width: "w-count", sort: "hosts", onSort: byProgram, value: r => r.host || r.rest ? "" : atLeast(r.p.host_count || 0, r.p) },
], {
  key: r => r.key,
  rowClass: r => r.host || r.rest ? "of" : opened.has(r.key) ? "opened" : "",
  canPick: r => !r.host && !r.rest && canOpen(r),
  onPick: key => {
    if (!opened.delete(key)) opened.add(key);
    drawUsage();
  },
});

/// Many names can share one address, and one name can move between addresses.
const hostKey = x => `${x.name || ""} ${x.ip}`;
const connections = c => c ? [c.outbound && `${count(c.outbound)} out`, c.inbound && `${count(c.inbound)} in`].filter(Boolean).join(", ") || "–" : "–";
const hostsTable = new Table("hosts", [
  { title: "host", width: "w-host", sort: "name", onSort: byHost, value: x => [hostName(x), x.country, x.local, placed(), x.owner], node: hostCell },
  { title: "received", num: true, width: "w-size counted", class: "counted", sort: "in", onSort: byHost, value: x => bytes(x.in) },
  { title: "sent", num: true, width: "w-size counted", class: "counted", sort: "out", onSort: byHost, value: x => bytes(x.out) },
  { title: "share", most: true, width: "w-bar counted", class: "w-bar counted", sort: "total", onSort: byHost, value: x => shareOf(x, x.all), node: shareBar },
  { title: "connections", hint: "Open now. Out: opened by this machine. In: by the other side.", num: true, width: "w-conns", sort: "conns", onSort: byHost, value: x => connections(x.conns) },
  { title: "programs", width: "w-programs counted", class: "counted", sort: "programs", onSort: byHost, value: x => (x.programs || []).map(n => n || "unnamed").join(", ") || "–", node: v => h("span", { title: v }, v) },
  { title: "owner", width: "w-owner counted folds", class: "counted folds", sort: "owner", onSort: byHost, value: x => x.owner || "–", node: v => h("span", { title: v }, v) },
  { title: "address", width: "folds", class: "wrap folds", sort: "ip", onSort: byHost, value: addressOf },
], { key: hostKey });

/// The hosts that were counted, then those with a connection that were not.
function hostRows(on) {
  const live = new Map(traffic ? traffic.remotes.map(r => [r.ip, r]) : []);
  const rows = on ? (usage.hosts || []).map(x => ({ ...x, conns: live.get(x.ip) })) : [];
  for (const x of rows) live.delete(x.ip);
  return [...rows, ...[...live.values()].map(r => ({ ip: r.ip, name: null, in: null, out: null, conns: r }))];
}

function drawUsage() {
  if (view() !== "traffic") return;
  // What was counted earlier is shown even if counting is not possible now.
  const on = Boolean(usage && (usage.on || (usage.programs || []).length));
  // Until the first answer it is open whether programs can be told apart.
  const waiting = !usage && !(programsPoll && programsPoll.error);
  const by = on ? usageBy : "hosts", remotes = traffic ? traffic.remote_count : 0, listed = traffic ? traffic.remotes.length : 0;
  text($("usage-title"), on || waiting ? "usage" : remotes > listed ? `remote hosts, top ${listed} of ${count(remotes)}` : "remote hosts");
  for (const id of ["usage-by", "usage-window", "usage-filter", "usage-since"]) $(id).hidden = !on;
  $("programs-box").hidden = by !== "programs" || waiting;
  $("hosts-box").hidden = by !== "hosts" || waiting;
  $("hosts").classList.toggle("bare", !on);
  const why = usage ? usage.why || (on ? "" : "Turned off with --no-programs.") : "";
  $("usage-why").hidden = !why;
  text($("usage-why"), why);
  className($("usage-why"), why.includes("--no-programs") ? "dim" : "notice");      // no fault if it was asked for
  const since = on && usage.since ? new Date(usage.since * 1000) : null;
  text($("usage-since"), since ? `since ${day(since) === day(new Date()) ? clock(since).slice(0, 5) : day(since)}` : "");
  drawLands(on);

  const words = on ? wordsOf($("usage-filter")) : [];
  const has = list => { const hay = list.join(" ").toLowerCase(); return words.every(w => hay.includes(w)); };
  const hostHay = x => [hostName(x), x.ip, x.owner, landCode(x.country), landCode(x.country) && landName(x.country), x.local && "lan"];
  const { by: key, down } = usageSort[by] || {};
  const keep = words.length || usageAll ? Infinity : FIRST_ROWS;
  const programs = on && usage.programs || [], all = programs.reduce((a, p) => a + both(p), 0);
  let found, total;
  if (by === "programs") {
    const list = programs.filter(p => has([p.name || "unnamed", p.path, ...(p.hosts || []).flatMap(hostHay)]));
    sorted(list, PROGRAM_SORTS[key] || both, down ?? true, (a, b) => both(b) - both(a) || ((a.name || "") < (b.name || "") ? -1 : 1));
    programsTable.mark(key, down);
    programsTable.update(list.slice(0, keep).flatMap(p => programRows(p, all)));
    [found, total] = [list.length, programs.length];
  } else {
    const rows = hostRows(on);
    for (const x of rows) x.all = all;
    const list = rows.filter(x => has([...hostHay(x), ...(x.programs || [])]));
    const most = x => x.conns ? x.conns.inbound + x.conns.outbound : 0;
    sorted(list, on ? HOST_SORTS[key] || HOST_SORTS.total : most, on ? down ?? true : true, (a, b) => both(b) - both(a) || most(b) - most(a) || (a.ip < b.ip ? -1 : 1));
    hostsTable.mark(on ? key : "", down);
    hostsTable.update(list.slice(0, on ? keep : Infinity));
    [found, total] = [list.length, rows.length];
  }
  $("usage-empty").hidden = found > 0 || waiting;
  text($("usage-empty"), total ? "Nothing matches." : on ? "Nothing counted yet." : "No connections to other machines.");
  $("usage-more").hidden = !on || words.length > 0 || found <= FIRST_ROWS;
  text($("usage-more"), usageAll ? "show fewer" : `show all ${count(found)}`);
  text($("usage-live"), on && by === "hosts" && remotes ? `${count(remotes)} connected now` : "");
}

function programRows(p, all) {
  const key = JSON.stringify([p.name, p.path]), rows = [{ key, p, all }];
  if (!opened.has(key)) return rows;
  const hosts = p.hosts || [];
  for (const host of hosts) rows.push({ key: `${key} ${hostKey(host)}`, p, host, all });
  const rest = (p.host_count || 0) - hosts.length, left = k => Math.max(0, p[k] - hosts.reduce((a, x) => a + (x[k] || 0), 0));
  if (hosts.length && rest > 0) rows.push({ key: `${key} rest`, p, rest, all, sum: { in: left("in"), out: left("out") } });
  return rows;
}

/// The countries, most traffic first, or why there are none.
let allLands = false;
function drawLands(on) {
  const geo = on && usage.geo || {};
  const list = on && placed() ? [...usage.countries].sort((a, b) => !landCode(a.country) - !landCode(b.country) || both(b) - both(a)) : [];
  // It is renewed every week; a single miss is not worth a word.
  const aged = geo.error && geo.t && Date.now() / 1000 - geo.t > 14 * 86400;
  const says = geo.state === "loading" ? "Loading countries and owners."
    : geo.state === "off" ? "Countries and owners are off (--no-geo)."
      : aged ? `Countries and owners as of ${day(new Date(geo.t * 1000))}: ${geo.error}.`
        : geo.state === "error" && !geo.t ? `No countries and owners: ${geo.error || "no reason given"}.` : "";
  $("lands").hidden = !list.length && !says;
  const key = JSON.stringify([list.map(c => [c.country, size(both(c))]), says, allLands]);
  if ($("lands").dataset.key === key) return;
  $("lands").dataset.key = key;
  const held = $("lands").contains(document.activeElement);
  const more = list.length - FIRST_LANDS;
  $("lands").replaceChildren(...list.slice(0, allLands || more < 2 ? Infinity : FIRST_LANDS).map(c => {
    const code = landCode(c.country), name = code ? `${landName(code)}: ${REGISTERED}. ` : "";
    return h("span", { class: "of-land", title: `${name}${size(c.in || 0)} received, ${size(c.out || 0)} sent` }, code && flag(code), code || "unknown", h("b", {}, size(both(c))));
  }), more > 1 ? h("button", { class: "quiet", type: "button", on: { click: () => { allLands = !allLands; drawUsage(); } } }, allLands ? "fewer" : `${more} more`) : "",
  says && h("span", { class: geo.error ? "notice" : null }, says));
  if (held) $("lands").querySelector("button")?.focus({ preventScroll: true });
}

// -------------------------------------------------------------- uptime ----

let uptime = null;              // last answer of api/uptime
const UP_WINDOWS = [60, 300, 900, 3600, 21600];
/// A whole number within the limits, or the fallback.
const within = (v, lo, hi, or) => Number.isInteger(v) && v >= lo && v <= hi ? v : or;
let upWindow = within(store("upWindow"), 60, 28800, 300);
let upMinutes = within(store("upMinutes"), 1, 480, 120);       // the window named "other"
let upPeriod = ["hour", "6h", "day", "week", "all", "custom"].includes(store("upPeriod")) ? store("upPeriod") : "day";
let upHours = within(store("upHours"), 1, 2160, 8);            // the period named "other"

/// The stretches of the way out, which have the same names everywhere.
const WAY = {
  router: { name: "this PC → router", what: "cable, Wi-Fi or the router itself" },
  provider: { name: "router → provider", what: "the modem or the provider's line" },
  internet: { name: "provider → internet", what: "the provider's network or further out" },
};
const CAUSES = {
  link: `${WAY.router.name}, no connection`,
  router: `${WAY.router.name}, router did not answer`,
  provider: `${WAY.provider.name}, provider did not answer`,
  internet: `${WAY.internet.name}, nothing further answered`,
  beyond: "past the router",
  unknown: "unknown",
};

/// Never rounded up to 100 while something was down.
function percent(t) {
  if (!t.watched) return ["–", ""];
  if (!t.down) return ["100", "%"];
  const p = Math.max(0, 100 * (1 - t.down / t.watched));
  const places = p >= 99.9 ? 3 : p >= 10 ? 2 : 1;
  return [(Math.floor(p * 10 ** places) / 10 ** places).toFixed(places), "%"];
}
/// Short outages are told apart by their seconds.
const lasted = v => v < 9950 ? `${(v / 1000).toFixed(1)}s` : span(v / 1000);

const outagesTable = new Table("outages", [
  { title: "began", value: o => `${day(new Date(o.start))} ${clock(new Date(o.start))}` },
  { title: "lasted", num: true, value: o => lasted((o.end ?? uptime.now) - o.start) },
  { title: "what was broken", value: o => [o.cause, o.end === null, o.cut], node: ([cause, now, cut]) => [
    h("span", {}, CAUSES[cause]),
    now ? h("span", { class: "tag bad" }, "now") : null,
    cut ? h("span", { class: "tag" }, "then nobody watched") : null] },
], { key: o => o.start });

function drawUptime() {
  const d = uptime;
  const has = Boolean(d);
  for (const id of ["up-tiles", "up-path-panel", "up-chart-panel", "up-outages-panel"]) $(id).hidden = !has;
  $("top-net").hidden = !has;
  title();
  $("up-notice").hidden = has && !d.note;
  text($("up-notice"), has ? d.note || "" : uptimePoll && uptimePoll.okAt !== null ? "Uptime tracking is off (--no-uptime)." : "Loading…");
  if (!has) return;

  const best = d.targets.map(t => t.ms).filter(v => v !== null).sort((a, b) => a - b)[0];
  const down = d.state === "down";
  className($("top-net"), down ? "net down" : d.state === "up" ? "net up" : "net");
  text($("top-net-text"), down ? `down ${span(d.lasting / 1000)}` : best === undefined ? "–" : ms(best));
  if (view() !== "uptime") return;

  className($("up-now"), down ? "panel tile is-down" : "panel tile");
  text($("up-state"), { up: "up", down: "down", waiting: "waiting" }[d.state]);
  text($("up-state-sub"), down
    ? `for ${span(d.lasting / 1000)}: ${CAUSES[d.cause]}`
    : d.state === "waiting" ? "waiting for a first answer"
      : d.outages.length ? `for ${span(d.lasting / 1000)} since the last outage` : `no outage in ${span(d.lasting / 1000)}`);

  // Three of the periods have a tile.
  for (const p of d.periods.filter(p => $("up-" + p.name))) {
    big($("up-" + p.name), percent(p));
    const watched = span(p.watched / 1000);
    text($(`up-${p.name}-sub`), !p.watched ? "nothing recorded yet"
      : p.outages ? `${plural(p.outages, "outage")}, ${span(Math.min(p.down, p.watched) / 1000)} down in ${watched}`
        : `no outage in ${watched}`);
  }
  drawPath(d);
  drawReplies();
  drawOutages(d);
}

/// The stretch that is broken right now, if nothing on the internet answers.
function brokenAt(d, provider) {
  if (d.targets.some(t => t.ms !== null)) return null;
  if (d.router ? d.router.ms === null && d.router_talks : d.cause === "link") return "router";
  // The provider's router leaves out a ping now and then.
  return provider && d.provider === null && d.cause !== "internet" ? "provider" : "internet";
}

const added = v => v == null ? "" : v < 0.005 ? "+0 ms" : `+${ms(v)}`;
/// The hops at the end of the named stretches, with what all hops since the one
/// before add.
function stretches(way) {
  const ends = {};
  let adds = null, warn = [];
  for (const x of [...way.hops, way.target]) {
    if (x.adds != null) adds = (adds || 0) + x.adds;
    if (x.slow || x.lossy) warn.push(x);
    if (!x.role) continue;
    // What a tunnel adds to the router's part cannot be told apart.
    ends[x.role] = { ...x, adds: way.tunnel ? null : adds, warn: warn.length > 0, lossy: warn.find(w => w.lossy) };
    [adds, warn] = [null, []];
  }
  return ends;
}

/// The way from here to the internet, each stretch with what it adds.
function drawPath(d) {
  const way = d.way || { hops: [], target: {} };
  const ends = stretches(way), provider = ends.provider, broken = brokenAt(d, provider);
  let cut = false;               // no box after the broken stretch is green
  const box = (title, v, ip, name) => h("span", { class: `hop ${v !== null ? "ok" : cut ? "bad" : ""}` },
    h("span", {}, title, v === undefined ? null : h("b", {}, v === null ? "no answer" : ms(v))), h("small", { title: name }, [ip, name].filter(Boolean).join(" ")));
  const stretch = (key, label) => {
    // Nobody can tell what is past the broken one.
    const bad = broken === key, x = !cut && ends[key] || {}, kind = bad ? "bad" : cut ? "off" : x.warn ? "warn" : "";
    cut = cut || bad;
    return h("span", { class: `wire ${kind}`, title: WAY[key].what }, h("small", {}, label), h("i", { "aria-hidden": "true" }, bad ? "✕" : ""),
      h("small", {}, bad ? "broken" : [added(x.adds), x.lossy ? `${percentLost(x.lossy)} lost` : ""].filter(Boolean).join(", ") || "\u00a0"));
  };
  const items = [h("li", {}, box("this PC", undefined, traffic ? traffic.hostname : ""))];
  if (d.router || broken === "router") {
    const { ip = "", ms: v = null } = d.router || {};
    items.push(h("li", {}, stretch("router", WAY.router.name), box("router", v === null && !cut && !d.router_talks ? undefined : v, ip, v === null && !cut ? "ignores pings" : ends.router && ends.router.name)));
  }
  if (provider) items.push(h("li", {}, stretch("provider", d.router ? WAY.provider.name : "this PC → provider"), box("provider", d.provider, provider.ip, provider.name)));
  const last = stretch("internet", provider ? WAY.internet.name : d.router ? "router → internet" : "this PC → internet");
  items.push(h("li", {}, last, ...d.targets.flatMap((t, i) => [i ? h("span", { class: "dim or" }, "or") : null, box("internet", t.ms, t.ip)])));
  const key = items.map(i => i.outerHTML).join("");
  if ($("up-path").dataset.key !== key) {
    $("up-path").dataset.key = key;
    $("up-path").replaceChildren(...items);
  }
  drawHops(d, way);
}

const hopsTable = new Table("hops", [
  { title: "hop", num: true, class: "whole", value: x => x.n },
  { title: "address", class: "wrap", value: x => [x.ip, x.also, x.name, x.role], node: ([ip, also, name, role]) => [
    ip ? h("span", {}, ip) : h("span", { class: "dim" }, "no answer"), " ", role && h("span", { class: "tag" }, role),
    // On a phone long names break after a dot.
    name && h("span", { class: "hop-name dim" }, ...name.split(/(?<=\.)/).flatMap(part => [part, h("wbr")])),
    also && also.length ? h("span", { class: "hop-name dim" }, `in turns with ${also.join(", ")}`) : null] },
  { title: "reply", num: true, class: "whole", value: x => took(x.ms) },
  { title: "lost", num: true, value: x => [lostOf(x), x.lossy], node: flagged },
  { title: "adds", num: true, class: "whole", value: x => [added(x.adds) || "–", x.slow], node: flagged },
], { key: x => x.key });
let allHops = false;

function drawHops(d, way) {
  const n = way.hops.length + 1;
  const none = !way.reached && way.hops.length < 2;
  $("hops-more").hidden = none;
  $("hops-more").setAttribute("aria-expanded", String(allHops));
  text($("hops-more"), allHops ? "hide the hops" : way.reached ? `show all ${n} hops` : "show the hops");
  $("hops-box").hidden = !allHops || none;
  const provider = way.hops.find(x => x.role === "provider");
  text($("way-note"), way.tunnel ? "The way leads through a VPN: its hops are those after the far end of it, and the provider stays hidden."
    : provider && /^(192\.168|172\.(1[6-9]|2\d|3[01]))\./.test(provider.ip) ? `${provider.ip} is a private address: it may be a modem or a second router in the house.` : "");
  if (!allHops) return;
  hopsTable.update([...way.hops.map((x, i) => ({ ...x, key: i, n: i + 1 })), { ...way.target, key: "end", ip: d.targets[0].ip, n: way.reached ? n : "–" }]);
  text($("hops-note"), `Of the last ${way.minutes} minutes. Routers answer these pings when they have time, so a slow or lossy hop means nothing if the hops after it are fine. That is why "adds" counts only what all later hops show too.`
    + (way.reached ? "" : " The last hops may be missing: the end of the way did not answer."));
}

/// The date of a bar that is a day long. Its middle tells it, because the bars
/// begin an hour off midnight on the other side of a change to summer time.
const dayOf = (p, i) => day(new Date(p.from + (i + .5) * p.step));

function drawOutages(d) {
  const p = d.periods.find(x => x.name === upPeriod);
  const n = p.bars.length;
  const key = JSON.stringify([p.from, p.bars]);
  if ($("up-bars").dataset.key !== key) {
    $("up-bars").dataset.key = key;
    $("up-bars").setAttribute("viewBox", `0 0 ${n * 10} 34`);
    $("up-bars").replaceChildren(...p.bars.map(([watched, broken], i) => {
      const t = new Date(p.from + i * p.step), end = new Date(p.from + (i + 1) * p.step), down = Math.min(broken, watched);
      const when = p.step >= 86400000 ? dayOf(p, i) : `${day(t).slice(5)} ${clock(t).slice(0, 5)} to ${clock(end).slice(0, 5)}`;
      const says = `${when}: ${!watched ? "not watched" : down ? `${lasted(down)} down, ${percent({ watched, down }).join(" ")} up` : "no outage"}`;
      // A short outage still has to be seen.
      const red = down ? Math.max(6, 34 * down / watched) : 0;
      return s("g", {}, s("title", {}, says),
        s("rect", { class: watched ? "fine" : "none", x: i * 10, y: watched ? 0 : 26, width: 8, height: watched ? 34 - red : 8 }),
        red ? s("rect", { class: "down", x: i * 10, y: 34 - red, width: 8, height: red }) : null);
    }));
  }
  $("up-bars").setAttribute("aria-label", `Uptime over the period: ${percent(p).join(" ")}, ${plural(p.outages, "outage")}. The table below lists them.`);
  text($("up-from"), p.step >= 86400000 ? dayOf(p, 0) : `${day(new Date(p.from))} ${clock(new Date(p.from)).slice(0, 5)}`);

  const since = p.span == null ? 0 : d.now - p.span;
  const list = d.outages.filter(o => (o.end ?? d.now) > since);
  const by = c => list.filter(o => o.cause === c).length;
  const found = [[WAY.router, by("router") + by("link")], [WAY.provider, by("provider")], [WAY.internet, by("internet")],
    [{ name: "past the router", what: "the modem, the provider or further out" }, by("beyond")]].filter(([, n]) => n);
  text($("up-blame"), !found.length ? "" : [...found.map(([x, n]) => `${n}× ${x.name} (${x.what})`), by("unknown") ? `${by("unknown")}× unclear` : ""].filter(Boolean).join(" · "));
  outagesTable.update(list);
  const more = p.outages - list.length;
  $("outages-empty").hidden = list.length > 0 && more <= 0;
  text($("outages-empty"), list.length ? `and ${count(more)} earlier ones` : "No outages.");
}

// ---- reply time chart ----
let upPlot = null, upCursor = null;      // the cursor is an age in seconds

function drawReplies() {
  const d = uptime, svg = $("up-chart");
  const W = svg.clientWidth, H = svg.clientHeight;
  if (!W) return;
  const m = { l: 58, r: 12, t: 12, b: 22 }, pw = W - m.l - m.r, ph = H - m.t - m.b;
  const pts = d.points;
  const peak = Math.max(10, ...pts.map(p => Math.max(p[1] ?? 0, p[2] ?? 0)));
  const raw = peak / 4, p10 = 10 ** Math.floor(Math.log10(raw)), f = raw / p10;
  const step = (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p10;
  const top = Math.ceil(peak / step - 1e-9) * step;
  const X = age => m.l + pw * (1 - Math.min(age, d.window) / d.window);
  // The provider's router may take its time for a ping. That does not set the scale.
  const Y = v => m.t + ph * (1 - Math.min(v, top) / top);

  const kids = [];
  for (let v = 0; v <= top + step / 2; v += step) {
    kids.push(s("line", { class: "grid", x1: m.l, x2: W - m.r, y1: Y(v), y2: Y(v) }),
      s("text", { x: m.l - 8, y: Y(v) + 4, "text-anchor": "end" }, String(+v.toPrecision(6))));
  }
  kids.push(s("text", { x: m.l + 4, y: m.t + 11 }, "ms"));
  if (top > 100) kids.push(s("line", { class: "slow", x1: m.l, x2: W - m.r, y1: Y(100), y2: Y(100) }));
  for (const o of d.outages) {
    const from = (d.now - o.start) / 1000, to = o.end === null ? 0 : (d.now - o.end) / 1000;
    if (to < d.window) kids.push(s("rect", { class: "outage", x: X(from), y: m.t, width: Math.max(2, X(to) - X(from)), height: ph }));
  }
  // A line only joins points that follow each other. In an outage the tries
  // move up to 5 s apart, and with longer steps some then hold none.
  const gap = Math.max(2.6, 1.6 * d.step), slowGap = Math.max(gap, 5 + Math.max(1.6, d.step));
  const path = k => pts.map((p, i) => {
    if (p[k] === null) return "";
    const prev = pts[i - 1], next = pts[i + 1];
    const follows = (a, b) => a && b && a[k] !== null && b[k] !== null && a[0] - b[0] <= (a[1] === null ? slowGap : gap);
    const joins = follows(prev, p), alone = !joins && !follows(p, next);
    return `${joins ? "L" : "M"}${X(p[0]).toFixed(1)} ${Y(p[k]).toFixed(1)}${alone ? "h0.1" : ""}`;
  }).join("");
  const lost = pts.filter(p => p[3]).map(p => `M${X(p[0]).toFixed(1)} ${m.t + ph}v-9`).join("");
  if (pts.length) kids.push(s("path", { class: "line gw", d: path(2) }), s("path", { class: "line isp", d: path(5) }), s("path", { class: "line wan", d: path(1) }), s("path", { class: "lost", d: lost }));
  else kids.push(s("text", { x: m.l + pw / 2, y: m.t + ph / 2, "text-anchor": "middle" }, "collecting data…"));
  const parts = pw < 420 ? 2 : 4;
  for (let k = 0; k <= parts; k++) {
    const t = clock(new Date(d.now - (1 - k / parts) * d.window * 1000));
    kids.push(s("text", { x: m.l + pw * k / parts, y: H - 5, "text-anchor": k === 0 ? "start" : k === parts ? "end" : "middle" },
      d.window > 300 ? t.slice(0, 5) : t));
  }
  kids.push(s("g", { class: "cursor-layer" }));
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.replaceChildren(...kids);

  const r = d.replies;
  const says = !r.rounds ? "" : r.mean === null ? `None of ${count(r.rounds)} pings was answered.`
    : `${count(r.rounds)} pings: mean ${ms(r.mean)}, slowest ${ms(r.worst)}${r.slow ? `, ${count(r.slow)} slower than 100 ms` : ""}, ${r.lost ? `${count(r.lost)} lost (${(100 * r.lost / r.rounds).toFixed(1)} %)` : "none lost"}.`;
  text($("up-replies"), says);
  const slow = slowReplies(d.slow);
  text($("up-slow"), slow);
  if (document.activeElement !== svg) svg.setAttribute("aria-label", `Reply time of the internet, the provider and the router. ${says} ${slow} Arrow keys read single points.`);
  upPlot = { m, ph, W, X, Y };
  drawUpCursor();
}

/// Where slow replies were held up, as far as pings can tell.
function slowReplies(slow) {
  const found = [
    [slow.router, "the router was late too, so the delay is between this PC and the router, or in the PC or the router itself"],
    [slow.provider, "the router answered in time and the provider late, so the delay is between router and provider"],
    [slow.internet, "router and provider answered in time, so the delay is past the provider"],
    [slow.beyond, "the router answered in time, so the delay is past the router"],
    [slow.unknown, "the router answers no pings, so nobody can tell where the delay is"],
  ].filter(([n]) => n);
  const all = found.reduce((sum, [n]) => sum + n, 0);
  return all ? `${count(all)} ${all === 1 ? "reply" : "replies"} took much longer than usual: ${found.map(([n, says]) => (n < all ? `${count(n)}× ` : "") + says).join("; ")}.` : "";
}

function upPoint() {
  if (upCursor === null || !uptime.points.length) return -1;
  let best = 0;
  uptime.points.forEach((p, i, a) => { if (Math.abs(p[0] - upCursor) < Math.abs(a[best][0] - upCursor)) best = i; });
  return best;
}
function drawUpCursor() {
  const g = $("up-chart").querySelector(".cursor-layer"), tip = $("up-tip");
  if (!g || !upPlot) return;
  const i = upPoint();
  if (i < 0) { g.replaceChildren(); tip.hidden = true; return; }
  const { m, ph, W, X, Y } = upPlot, [age, wan, gw, lost, worst, isp] = uptime.points[i], x = X(age);
  g.replaceChildren(s("line", { class: "cross", x1: x, x2: x, y1: m.t, y2: m.t + ph }),
    ...(gw === null ? [] : [s("circle", { class: "gw", cx: x, cy: Y(gw), r: 4.5 })]),
    ...(isp === null ? [] : [s("circle", { class: "isp", cx: x, cy: Y(isp), r: 4.5 })]),
    ...(wan === null ? [] : [s("circle", { class: "wan", cx: x, cy: Y(wan), r: 4.5 })]));
  const when = clock(new Date(uptime.now - age * 1000)), many = uptime.step > 1;
  const line = (k, v, name) => h("div", {}, h("i", { class: "key " + k }), h("b", {}, v === null ? "no answer" : ms(v)), ` ${name}`);
  tip.replaceChildren(...[h("div", { class: "dim" }, many ? `${uptime.step} s mean to ${when}` : when),
    line("wan", wan, "internet"), isp === null ? null : line("isp", isp, "provider"), line("gw", gw, "router"),
    many && wan !== null ? h("div", { class: "dim" }, `slowest ${ms(worst)}`) : null,
    many && lost ? h("div", {}, `${lost} without an answer`) : null].filter(Boolean));
  tip.hidden = false;
  const w = tip.offsetWidth;
  tip.style.left = `${Math.max(0, x + 14 + w > W ? x - 14 - w : x + 14)}px`;
}
$("up-chart").addEventListener("pointermove", e => {
  if (!upPlot) return;
  const { m, W } = upPlot, x = e.clientX - $("up-chart").getBoundingClientRect().left;
  upCursor = (1 - (x - m.l) / (W - m.l - m.r)) * uptime.window;
  drawUpCursor();
});
for (const type of ["pointerleave", "blur"]) $("up-chart").addEventListener(type, () => { upCursor = null; drawUpCursor(); });
$("up-chart").addEventListener("keydown", e => {
  const by = { ArrowLeft: -1, ArrowRight: 1, PageUp: -10, PageDown: 10 }[e.key];
  if (!by || !uptime || !uptime.points.length) return;
  e.preventDefault();
  const n = uptime.points.length, i = upCursor === null ? n - 1 : upPoint() + by;
  upCursor = uptime.points[Math.min(n - 1, Math.max(0, i))][0];
  drawUpCursor();
  $("up-chart").setAttribute("aria-label", $("up-tip").innerText.replace(/\n/g, ", "));
});

// ---------------------------------------------------------- speed test ----

let speed = null;               // last answer of api/speedtest
let refused = "";               // why the last test did not start
let forgiven = 0;               // the timer that takes that away
let starting = false;           // asked for a test, no answer yet

const LIMIT_HINT = "about 1.2 GB on a fast connection: mind a data limit";
/// The kinds of test, under the server's names.
const TESTS = {
  all: { name: "everything", about: `All three, one after the other. About 35 s, ${LIMIT_HINT}.` },
  packets: { name: "packet loss", about: "Many small packets to the internet and to the router. About 7 s, hardly any data." },
  files: { name: "small files", about: "20 downloads and 20 uploads of 100 kB. Up to 10 s, 4 MB." },
  speed: { name: "speed", about: `Download, then upload, as fast as the connection goes. About 18 s, ${LIMIT_HINT}.` },
};
const PHASES = {
  connect: "finding the server", latency: "finding the server",
  packets: "sending small packets",
  files_down: "downloading small files", files_up: "uploading small files",
  download: "downloading as fast as it goes", upload: "uploading as fast as it goes",
};
let speedWhat = Object.hasOwn(TESTS, store("speedWhat")) ? store("speedWhat") : "all";
const testName = what => (TESTS[what] || TESTS.speed).name;
const testing = d => Boolean(d && (d.running || d.phase));

/// From where on a number counts as trouble, for the boxes in the table and the
/// verdict alike. The measure are calls and games, which begin to suffer at
/// about 1 % of loss, 30 ms of jitter and 100 ms of reply time.
const LIMITS = {
  loss: 0.01,          // of the packets, while idle
  busyLoss: 0.02,      // during a download or upload, when some have to be dropped
  fewest: 3,           // lost packets; one or two are chance, whatever their share
  elsewhere: 0.25,     // loss up to the router below this part of all loss: it happens past the router
  jitter: 30,          // ms
  slow: 100,           // ms of reply time
  slower: 60,          // ms more than while idle, for the download or upload to be the reason
  stall: 1000,         // ms for the slowest small file ...
  stallTimes: 5,       // ... if that is also this many times the usual
  together: 3600000,   // ms; older idle numbers are nothing to compare a busy connection with
};
const share = q => q.lost / q.sent;
const lossy = (q, limit) => Boolean(q && q.sent) && q.lost >= LIMITS.fewest && share(q) >= limit;
const shaky = q => Boolean(q) && q.jitter >= LIMITS.jitter;
const stalled = f => Boolean(f) && f.worst >= LIMITS.stall && f.worst >= LIMITS.stallTimes * f.ms;
/// Whether a download or upload slows the replies down. Without idle numbers,
/// what is slow in itself counts.
const delayed = (q, idle) => Boolean(q) && q.ms >= LIMITS.slow && !(idle && idle.ms > q.ms - LIMITS.slower);

// Connections are sold in bits, so this does not follow the unit switch.
const bitParts = v => { const x = scaled(v * 8, RATE.bits); return [digits(x.v), x.name]; };
const bits = v => v === null || v === undefined ? "–" : bitParts(v).join(" ");
const took = v => v === null || v === undefined ? "–" : v >= 999.5 ? `${(v / 1000).toFixed(1)} s` : ms(v);
const percentLost = q => `${share(q) < 0.0005 ? "<0.1" : (100 * share(q)).toFixed(1)}\u00a0%`;
function lostOf(q) {
  if (!q || !q.sent) return "–";
  const of = `of\u00a0${count(q.sent)}`;
  return q.lost === q.sent ? `all ${of}` : `${count(q.lost)}\u00a0${of}${q.lost ? ` (${percentLost(q)})` : ""}`;
}

/// Before there were kinds of test, a direction was a bare rate.
const lineOf = v => typeof v === "number" ? { rate: v } : v || null;
const outcome = o => ({ ...o, down: lineOf(o.down), up: lineOf(o.up) });
const FILES = 20;               // small files each way
/// Files of a test that did not finish may be the ones it stopped at.
const finished = (o, f) => f && !(o.error && f.count < FILES) ? f : null;
const measuredAny = o => Boolean(o.packets || o.files_down || o.files_up || o.down || o.up);
/// A word for a test that went wrong.
const wrong = o => !o.error ? "" : measuredAny(o) ? "incomplete" : "failed";

const rowName = ([name, t], r) => [HINTS[r.key] || r.router ? h("span", { title: HINTS[r.key] || WAY.router.what }, name) : name, t && " ", t && h("small", {}, `from ${stamp(t / 1000)}`)];

const HINTS = { idle: "This test sends only small packets: no download, no upload" };

const linesTable = new Table("speed-lines", [
  { title: "when", row: true, value: r => [r.name, r.router ? null : r.old], node: rowName },
  { title: "speed", num: true, class: "rate", value: r => r.router || r.key === "idle" ? "" : bits(r.rate) },
  { title: "reply time", num: true, class: "whole", value: r => [took(r.q && r.q.ms), r.late], node: flagged },
  { title: "jitter", hint: "How much the reply time changes from one packet to the next", num: true, class: "whole", value: r => [took(r.q && r.q.jitter), r.uneven], node: flagged },
  { title: "packets lost", num: true, value: r => [r.router && r.q.sent && r.q.lost === r.q.sent ? "no answer" : lostOf(r.q), r.lossy], node: flagged },
], { key: r => r.key, rowClass: r => [r.router ? "router" : r.above ? "has-router" : "", r.old && "older"].filter(Boolean).join(" ") });

const filesTable = new Table("speed-files", [
  { title: "small files", row: true, value: r => [r.name, r.old], node: rowName },
  { title: "each took", num: true, class: "whole", value: r => took(r.f && r.f.ms) },
  { title: "slowest", num: true, class: "whole", value: r => [took(r.f && r.f.worst), r.stuck], node: flagged },
  { title: "speed", num: true, class: "rate whole", value: r => bits(r.f && r.f.rate) },
], { key: r => r.key, rowClass: r => r.old ? "older" : "" });

/// Both directions of a test as one: the slower reply time, the losses added up.
function whenFull(o) {
  const of = [o.down, o.up].map(l => l && l.internet).filter(Boolean);
  const sum = k => of.reduce((a, q) => a + (q[k] || 0), 0);
  const times = of.map(q => q.ms).filter(v => typeof v === "number");
  return { ms: times.length ? Math.max(...times) : null, sent: sum("sent"), lost: sum("lost") };
}
const idleOf = o => o.packets && o.packets.internet;
const speedsTable = new Table("speeds", [
  { title: "when", value: o => `${day(new Date(o.t)).slice(5)} ${clock(new Date(o.t)).slice(0, 5)}` },
  { title: "test", value: o => [testName(o.what), wrong(o), o.error], node: ([name, word, why]) => [h("span", {}, name), word && h("span", { class: "tag bad", title: why }, word)] },
  { title: "reply, idle", num: true, value: o => took(idleOf(o) && idleOf(o).ms) },
  { title: "jitter, idle", num: true, value: o => took(idleOf(o) && idleOf(o).jitter) },
  { title: "lost, idle", num: true, value: o => lostOf(idleOf(o)) },
  { title: "download", num: true, value: o => bits(o.down && o.down.rate) },
  { title: "upload", num: true, value: o => bits(o.up && o.up.rate) },
  { title: "reply, busy", num: true, value: o => took(whenFull(o).ms) },
  { title: "lost, busy", num: true, value: o => lostOf(whenFull(o)) },
  { title: "file down", num: true, value: o => took(o.files_down && o.files_down.ms) },
  { title: "file up", num: true, value: o => took(o.files_up && o.files_up.ms) },
  { title: "data used", num: true, value: o => o.used ? size(o.used) : "–" },
  { title: "server", value: o => o.place || "" },
], { key: o => o.t });

/// What the numbers of one test mean, by fixed rules: [how bad, a word for it,
/// why], for the gravest thing found. Says nothing about what it did not
/// measure. `before` is an older idle result { t, v }, only to compare with.
function verdict(o, before) {
  const toRouter = `the stretch ${WAY.router.name} (${WAY.router.what})`;
  const measured = q => q && q.sent ? q : null;
  const q = measured(o.packets && o.packets.internet);
  const talks = measured(o.packets && o.packets.router);
  const near = talks && talks.lost < talks.sent ? talks : null;    // many routers ignore pings
  const idle = q || (before && before.v.internet), idleNear = near || (before && before.v.router);
  const full = [["download", o.down], ["upload", o.up]].filter(([, l]) => l && measured(l.internet));
  const all = [q, ...full.map(([, l]) => l.internet)].filter(Boolean);

  const notes = (all.some(x => x.limited) ? " Pings are throttled on the way, so UDP packets were counted instead." : "")
    + (q && !lossy(q, LIMITS.loss) && lossy(near, LIMITS.loss) ? ` The router skipped ${near.lost} of ${count(near.sent)} pings, but passed everything on.` : "");
  const says = (kind, word, why) => [kind, word, why + notes + (o.error ? " Not everything could be measured." : "")];

  if (q && q.lost === q.sent) {
    return says("bad", "no answer", near ? `None of ${count(q.sent)} packets came back, although the router answers: the fault is past the router, or something there blocks them.`
      : talks ? `None of ${count(q.sent)} packets came back, and the router did not answer either. That points to ${toRouter}, unless something blocks them.`
        : `None of ${count(q.sent)} packets came back: the connection is down, or something blocks them.`);
  }
  if (lossy(q, LIMITS.loss)) {
    if (!near) return says("bad", "packets lost", `${percentLost(q)} of the packets got lost. The router does not answer pings, which leaves open whether up to it or past it.`);
    if (lossy(near, LIMITS.loss)) {
      return says("bad", `loss, ${WAY.router.name}`, `${percentLost(near)} of the packets got lost already on ${toRouter}.`
        + (share(q) >= 2 * share(near) ? ` On the whole way it was ${percentLost(q)}, so more goes missing past the router.` : ""));
    }
    if (share(near) < LIMITS.elsewhere * share(q)) return says("bad", "loss past the router", `${percentLost(q)} of the packets got lost past the router: in the modem, at the provider or further out.`);
    return says("bad", "packets lost", `${percentLost(q)} of the packets got lost. The router missed ${near.lost} of ${count(near.sent)}, which leaves open whether up to the router or past it.`);
  }
  if (shaky(q)) {
    return says("warn", "uneven replies", `The reply time changed by ${took(q.jitter)} from one packet to the next, so calls and games may stutter.`
      + (shaky(near) ? ` It does so already on ${toRouter}.` : ""));
  }
  if (q && q.ms >= LIMITS.slow) return says("warn", "slow replies", `A reply took ${took(q.ms)} even while idle, so calls and games may lag.`);

  const bad = full.filter(([, l]) => delayed(l.internet, idle) || lossy(l.internet, LIMITS.busyLoss) || shaky(l.internet));
  if (bad.length) {
    const late = bad.some(([, l]) => delayed(l.internet, idle)), lost = bad.some(([, l]) => lossy(l.internet, LIMITS.busyLoss));
    const facts = bad.map(([name, { internet: x }]) => `during the ${name} ` + [
      delayed(x, idle) ? `the reply time ${q ? "rose to" : "was"} ${took(x.ms)}` : shaky(x) ? `the reply time changed by ${took(x.jitter)} from one packet to the next` : "",
      lossy(x, LIMITS.busyLoss) ? `${percentLost(x)} of the packets got lost` : "",
    ].filter(Boolean).join(" and ")).join(", and ");
    const home = bad.some(([, l]) => delayed(l.router, idleNear) || lossy(l.internet, LIMITS.busyLoss) && lossy(l.router, LIMITS.busyLoss));
    return says("warn", late ? "slow when busy" : lost ? "loss when busy" : "uneven when busy",
      `${q ? `Fine while idle${q.ms ? ` (${took(q.ms)})` : ""}, but ${facts}` : facts[0].toUpperCase() + facts.slice(1)}. `
      + (late && !q && idle && idle.ms ? `While idle it was ${took(idle.ms)} at ${stamp(before.t / 1000)}. ` : "")
      + `Calls and games are likely to stutter then${late ? " (bufferbloat)" : ""}.${home ? ` It begins on ${toRouter}.` : ""}`);
  }
  const stuck = [finished(o, o.files_down), finished(o, o.files_up)].find(stalled);
  if (stuck) return says("warn", "a file got stuck", `Small files usually took ${took(stuck.ms)}, but one took ${took(stuck.worst)}: the connection hung for a moment.`);

  if (o.error && !measuredAny(o)) return ["bad", "failed", "Nothing was measured this time."];
  if (!all.length) return o.error ? ["warn", "incomplete", "Too little was measured to judge the connection."] : says("", "", "Loss and jitter were not measured.");
  const add = k => all.reduce((a, x) => a + x[k], 0);
  const lost = add("lost") ? `Only ${count(add("lost"))} of ${count(add("sent"))} packets` : "No packet";
  const during = full.map(([name]) => name).join(" and ");
  return says(o.error ? "warn" : "fine", wrong(o) || "no trouble found",
    !q ? `${lost} got lost and replies stayed quick during the ${during}.`
      : full.length ? `${lost} got lost, and replies were fast enough for calls and games, even during the ${during}.`
        : `${lost} got lost and replies came evenly while idle.`);
}

function drawSpeed() {
  $("speed").hidden = !speed;
  if (!speed || view() !== "uptime") return;
  const d = speed, running = testing(d);
  const past = d.results.map(outcome);
  // The one that runs, or the last one, may be missing among the results.
  const tests = d.current && d.current.t && !past.some(o => o.t === d.current.t) ? [outcome(d.current), ...past] : past;
  const last = tests[0];

  text($("speed-about"), TESTS[speedWhat].about);
  // Not `disabled`, which would throw the focus back to the top of the page.
  $("speed-go").setAttribute("aria-disabled", String(running || starting));
  const done = Math.round(100 * Math.min(1, Math.max(0, d.overall ?? d.done ?? 0)));
  className($("speed-bar"), running ? "progress on" : "progress");
  $("speed-bar").firstElementChild.style.width = `${running ? done : 0}%`;
  $("speed-bar").setAttribute("aria-valuenow", done);

  if (running) refused = "";
  const error = !running && (d.error || last && last.error);
  className($("speed-text"), !running && (refused || error) ? "failed" : "dim");
  text($("speed-text"), running ? `${testName(d.running)}: ${PHASES[d.phase] || "running"}`
    : refused ? `could not start: ${refused}`
      : !last ? error ? `the last test failed: ${error}` : "no test yet"
        : `last test: ${testName(last.what)}, ${stamp(last.t / 1000)}${last.used ? `, ${size(last.used)} moved` : ""}${error ? `, ${wrong({ ...last, error })}: ${error}` : ""}`);
  const now = d.phase === "packets" ? `${count(d.sent || 0)} sent, ${count(d.lost || 0)} lost`
    : d.phase === "download" || d.phase === "upload" ? `${bits(d.rate)} now` : "";
  text($("speed-live"), running ? `${now}${String(done).padStart(6)} %` : "");

  // For each measure the newest test that has it.
  const found = {};
  for (const k of ["packets", "files_down", "files_up", "down", "up"]) {
    const o = tests.find(o => o[k]);
    found[k] = o ? { t: o.t, old: o === last ? null : o.t, v: o[k] } : null;
  }
  $("speed-results").hidden = !running && !Object.values(found).some(Boolean);
  const idleAt = found.packets, before = idleAt && idleAt.old && last.t - idleAt.t <= LIMITS.together ? idleAt : null;
  const line = (key, name, f) => {
    const { internet = null, router = null, rate = null } = f ? f.v : {};
    const idle = key !== "idle" && (last && last.packets || before && before.v) || {};
    const limit = key === "idle" ? LIMITS.loss : LIMITS.busyLoss;
    // Only the latest test is judged, here as in the verdict.
    const old = f && f.old, lost = !old && lossy(internet, limit);
    return [{ key, name, old, rate, q: internet, above: Boolean(router), late: !old && delayed(internet, idle.internet), uneven: !old && shaky(internet), lossy: lost },
      // A router that skips pings but passes everything on is fine.
      router && { key: key + "-router", name: WAY.router.name, router: true, old, q: router, late: !old && delayed(router, idle.router), uneven: !old && shaky(router), lossy: lost && lossy(router, limit) }];
  };
  const lines = [...line("idle", "idle", idleAt), ...line("down", "while downloading", found.down), ...line("up", "while uploading", found.up)].filter(Boolean);
  linesTable.update(lines);
  const files = (key, name, f) => ({ key, name: f ? `${f.v.count} ${name} of ${size(f.v.bytes).replace(" ", "\u00a0")}` : name, old: f && f.old, f: f && f.v, stuck: Boolean(f && !f.old) && stalled(finished(last, f.v)) });
  filesTable.update([files("down", "downloads", found.files_down), files("up", "uploads", found.files_up)]);

  const [kind, word, why] = !last ? ["", "", ""] : running ? ["", "", ""]
    : verdict({ ...last, error }, before);
  className($("speed-verdict"), kind ? "verdict" : "verdict dim");
  className($("speed-word"), word ? `tag ${kind}` : "");
  text($("speed-word"), word);
  text($("speed-why"), why);
  $("speed-verdict").hidden = !why && !running;       // its place is kept for the outcome

  const place = (tests.find(o => o.place) || {}).place;
  text($("speed-note"), `Runs on ${traffic ? traffic.hostname : "this machine"}, against ${d.server}${place ? ` (${place})` : ""}.`);
  linesTable.columns.find(c => c.title === "reply time").th.title = `A small packet to ${d.target || "the internet"} and back`;
  $("speed-past").hidden = past.length < 2;
  speedsTable.update(past);
}
async function runSpeedTest() {
  if (!speed || testing(speed) || starting) return;
  starting = true;
  refused = "";
  drawSpeed();
  try {
    await post(`api/speedtest?what=${speedWhat}`);
    speed = { ...speed, running: speedWhat, phase: "connect", done: 0, overall: 0, error: null };
  } catch (e) {
    refused = e.message;
    // "wait 7 s" is not true for longer than that.
    clearTimeout(forgiven);
    forgiven = setTimeout(() => { refused = ""; drawSpeed(); }, 1000 * ((/^wait (\d+) s/.exec(refused) || [])[1] || 10));
  }
  starting = false;
  drawSpeed();
  speedPoll.now();
}

// ------------------------------------------------------------ controls ----

$("chart").addEventListener("pointermove", e => {
  if (!plot || plot.n < 2) return;
  const x = e.clientX - $("chart").getBoundingClientRect().left;
  let best = 0;
  for (let i = 1; i < plot.n; i++) if (Math.abs(plot.X(i) - x) < Math.abs(plot.X(best) - x)) best = i;
  cursor = plot.n - 1 - best;
  drawCursor();
});
const clearCursor = () => { cursor = null; drawCursor(); };
$("chart").addEventListener("pointerleave", clearCursor);
$("chart").addEventListener("blur", clearCursor);
$("chart").addEventListener("keydown", e => {
  const by = { ArrowLeft: 1, ArrowRight: -1, PageUp: 10, PageDown: -10 }[e.key];
  if (!by || !plot) return;
  e.preventDefault();
  cursor = cursor === null ? 0 : Math.min(plot.n - 1, Math.max(0, cursor + by));
  drawCursor();
  $("chart").setAttribute("aria-label", $("tip").innerText.replace(/\n/g, ", "));
});
addEventListener("resize", () => VIEWS[view()]());

$("iface").addEventListener("change", e => pickIface(e.target.value));
segmented("window", windowSecs, v => { windowSecs = Number(v); store("window", windowSecs); trafficPoll.now(); });
segmented("unit", unit, v => { unit = v; store("unit", unit); drawTraffic(); });
/// A number box beside the buttons, for the choice "other".
function ownNumber(id, value, shown, pick) {
  const label = $(id), box = label.querySelector("input");
  box.value = value;
  label.hidden = !shown;
  box.addEventListener("change", () => {
    const v = within(Math.round(Number(box.value)), Number(box.min), Number(box.max), null);
    if (v == null) box.value = value; else { value = v; box.value = v; pick(v); }
  });
  return on => { label.hidden = !on; if (on) box.select(); };
}
const showMinutes = ownNumber("up-window-own", upMinutes, !UP_WINDOWS.includes(upWindow), v => {
  upMinutes = v; upWindow = v * 60; store("upMinutes", v); store("upWindow", upWindow); uptimePoll.now();
});
segmented("up-window", UP_WINDOWS.includes(upWindow) ? upWindow : "own", v => {
  showMinutes(v === "own");
  upWindow = v === "own" ? upMinutes * 60 : Number(v);
  store("upWindow", upWindow); uptimePoll.now();
});
const showHours = ownNumber("up-period-own", upHours, upPeriod === "custom", v => { upHours = v; store("upHours", v); uptimePoll.now(); });
segmented("up-period", upPeriod, v => { showHours(v === "custom"); upPeriod = v; store("upPeriod", v); drawUptime(); });
segmented("speed-what", speedWhat, v => { speedWhat = v; store("speedWhat", v); drawSpeed(); });
$("speed-go").addEventListener("click", runSpeedTest);
$("hops-more").addEventListener("click", () => { allHops = !allHops; drawUptime(); });
segmented("usage-by", usageBy, v => { usageBy = v; usageAll = false; store("usageBy", v); drawUsage(); });
segmented("usage-window", usageWindow, v => { usageWindow = v; store("usageWindow", v); programsPoll.now(); });
$("usage-filter").addEventListener("input", drawUsage);
$("usage-more").addEventListener("click", () => { usageAll = !usageAll; drawUsage(); });
segmented("show", show, v => { show = v; drawNetwork(); });
$("filter").addEventListener("input", drawNetwork);
$("net").addEventListener("change", e => { chosenNet = e.target.value; store("net", chosenNet); chosen = null; drawNetwork(); });
$("scan").addEventListener("click", sweep);

async function sweep() {
  if (!net || !net.enabled || $("scan").disabled) return;
  $("scan").disabled = true;
  try { await post("api/scan"); } catch (e) { text($("scan-state"), `could not start a sweep: ${e.message}`); }
  setTimeout(() => networkPoll.now(), 350);
}

addEventListener("keydown", e => {
  const typing = /^(INPUT|SELECT|TEXTAREA)$/.test(e.target.tagName);
  if (e.key === "Escape") {
    if (e.target === $("filter") || e.target === $("usage-filter")) { e.target.value = ""; e.target.blur(); VIEWS[view()](); }
    else if (!typing && chosen) closeDevice();
    return;
  }
  if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === "1") location.hash = "network";
  else if (e.key === "2") location.hash = "traffic";
  else if (e.key === "3") location.hash = "uptime";
  else if (e.key === "s") sweep();
  else if (e.key === "/") {
    e.preventDefault();
    if (view() === "traffic") return $("usage-filter").focus();
    location.hash = "network";
    route();
    $("filter").focus();
  }
});

// --------------------------------------------------------------- start ----

let trafficPoll, networkPoll, uptimePoll, speedPoll, programsPoll;
trafficPoll = new Poller(
  () => `api/traffic?window=${windowSecs}&iface=${encodeURIComponent(iface)}`,
  () => 1000,
  d => { traffic = d; connection.moved(d.sampled_at_ms); drawTraffic(); });
networkPoll = new Poller(
  () => "api/network",
  () => net && net.networks.some(n => n.scanning) ? 400 : net && net.devices.some(inspecting) ? 600 : view() === "network" ? 2000 : 5000,
  d => { net = d; drawNetwork(); });

uptimePoll = new Poller(
  () => `api/uptime?window=${upWindow}&hours=${upHours}&tz=${-new Date().getTimezoneOffset()}${view() === "uptime" && !document.hidden ? "&way=1" : ""}`,
  () => document.hidden ? 5000 : view() === "uptime" ? 1000 : 3000,
  d => { uptime = d; drawUptime(); }, { restless: true });
speedPoll = new Poller(
  () => "api/speedtest",
  () => testing(speed) ? 250 : 5000,
  d => { speed = d; drawSpeed(); });
programsPoll = new Poller(
  () => `api/programs?window=${usageWindow}`,
  () => programsPoll.error && programsPoll.error.status === 404 ? 60000 : 2000,
  d => { usage = d; drawUsage(); }, { wanted: () => view() === "traffic" });

setInterval(() => {
  connection.check();
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  text($("foot-time"), `${clock(new Date())} ${zone}`);
}, 1000);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) for (const p of [trafficPoll, networkPoll, uptimePoll, speedPoll, programsPoll]) p.now();
});
addEventListener("hashchange", route);
route();
