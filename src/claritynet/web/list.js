/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- drawing ---------- */
let roleShown = null;                  // server mode: "owner" or "viewer", as the page was drawn
function draw(state) {
  if (roleShown && state.role !== roleShown) return location.reload();   // signed in again as someone else: draw it all anew
  roleShown = state.role || null;
  S = state;
  if (stopped) { stopped = false; scope.classList.remove("off"); if (!updating) toast("Scanner is running again"); }
  watchUpdate();
  if (linkedSettings !== null && !locked) { const page = linkedSettings; linkedSettings = null; openSettings(page); }   // a #settings/ link (views.js)
  const net = S.network || {};
  setHTML($("brand"), S.demo ? 'ClarityNet<span class="brand-demo"> demo</span>' : "ClarityNet");
  if ($("net-info").dataset.cidr !== (net.cidr || "")) {      // only when it changes, so an open "i" stays put
    $("net-info").dataset.cidr = net.cidr || "";
    $("net-info").innerHTML = net.cidr ? info("net") : "";
  }

  if (S.scanning && !wasScanning) {    // start the progress ring from empty, without a rewind
    scope.classList.add("reset");
    scope.style.setProperty("--p", 0);
    scope.getBoundingClientRect();
    scope.classList.remove("reset");
  }
  wasScanning = S.scanning;
  scope.classList.remove("off");
  watched = watched || S.scanning;
  scope.classList.toggle("busy", S.scanning);
  if (S.scanning) scope.style.setProperty("--p", Math.round(S.progress * 100));

  if (!S.scanning && S.finished && S.finished !== shownAt) {
    shownAt = S.finished;
    doneAt = watched ? Date.now() : Math.min(Date.now(), S.finished * 1000);
    watched = false;
    render(true);
    announce();
    notifyWatched();
    if (linkedDevice) { openDevice(linkedDevice); linkedDevice = ""; }      // an alert's link (views.js)
  } else if (shownAt === null) {
    showWaiting();
  } else if (!S.scanning) {
    render();
  }
  bar();
}

function showWaiting() {
  $("first").hidden = !!SNAPSHOT;
  setHTML($("first"), `<b>Looking around your network</b>${S && S.phase ? `<small>${esc(S.phase)}</small>` : ""}`);
  if (!rows.children.length) {
    rows.innerHTML = [46, 62, 38, 54, 44].map((width, i) => `<li class="row wait" style="--i:${i}"><div class="cols main">
      <span class="ico"></span>
      <div><div class="sk" style="width:${width}%"></div></div><div><div class="sk" style="width:70%"></div></div>
      <div><div class="sk" style="width:80%"></div></div><div><div class="sk" style="width:60%"></div></div><div><div class="sk" style="width:50%"></div></div><span></span></div></li>`).join("");
  }
}

const FILTERS = {
  all:     ["All", () => true],
  online:  ["Online", d => !d.away && d.responding],
  quiet:   ["Quiet", d => !d.away && !d.responding],
  away:    ["Away", d => d.away],
  new:     ["New", d => d.new],
  unknown: ["Unknown", d => !d.known],
};
const rank = d => d.self ? 0 : d.gateway ? 1 : d.away ? 4 : d.responding ? 2 : 3;
const SORTS = {
  status: (a, b) => rank(a) - rank(b) || (rank(a) === 2 ? (a.ms ?? 1e9) - (b.ms ?? 1e9) : rank(a) === 4 ? (b.last_seen || 0) - (a.last_seen || 0) : 0) || ipNum(a.ip) - ipNum(b.ip),
  name:   (a, b) => a.name.localeCompare(b.name, undefined, {sensitivity: "base", numeric: true}),
  ip:     (a, b) => ipNum(a.ip) - ipNum(b.ip),
  seen:   (a, b) => (b.away ? b.last_seen || 0 : 9e12) - (a.away ? a.last_seen || 0 : 9e12) || ipNum(a.ip) - ipNum(b.ip),
};
const haystack = d => [d.name, d.host, d.label, d.ip, d.mac, d.vendor, d.model, d.note, d.group, kindName(d.kind)].join(" ").toLowerCase();
const visible = () => S.devices.filter(d => (FILTERS[filter][1](d) || (filter === "new" && open.has(d.key))) && (!groupSel || d.group === groupSel) && (!query || haystack(d).includes(query))).sort(SORTS[order]);

/* Everything below the top bar. `force` redraws even while someone is typing in a row. */
function render(force) {
  if (!S || shownAt === null) return;
  const typing = rows.contains(document.activeElement) && document.activeElement.matches("input, textarea");
  if (typing && !force) { deferred = true; return; }
  deferred = false;
  if (S.error) return showError();
  $("err").hidden = true;
  $("first").hidden = true;
  networkChip();                       // here, not in draw: a rename or forget from this page only renders
  const past = viewingPast(), shown = shownNetwork();
  const devs = S.devices, present = devs.filter(d => !d.away), others = present.filter(d => !d.self);
  const counts = Object.fromEntries(Object.entries(FILTERS).map(([key, [, fn]]) => [key, devs.filter(fn).length]));

  $("count").classList.remove("wait");
  number($("n-total"), past ? devs.length : present.length);
  $("n-label").innerHTML = past ? `${plural(devs.length, "device", "devices")} seen on ${esc(shown.name)}`
    : plural(present.length, "device", "devices") + (present.length <= 1 ? info("alone") : "");
  $("stats").hidden = past;
  scope.classList.toggle("off", past);
  $("dial").classList.toggle("past", past);
  $("n-on").textContent = others.filter(d => d.responding).length;
  for (const key of ["quiet", "away", "new"]) {
    $("n-" + key).textContent = counts[key];
    $("s-" + key).hidden = !counts[key];
  }

  const router = present.find(d => d.gateway);
  $("hero-acts").hidden = !!SNAPSHOT || past || (viewer() && !router);
  $("find-btn").hidden = viewer();
  $("router").hidden = !router;
  if (router) {
    $("router").href = router.web || `http://${router.ip}/`;
    $("router").innerHTML = `Open router page ${I.ext}`;
    $("router").hidden = false;
    if (!$("router").nextElementSibling) $("router").insertAdjacentHTML("afterend", info("router"));
  }

  const fresh = devs.filter(d => d.new), nameless = toReview().filter(d => !d.away && !d.new);
  const later = keep.get("later", "").split(","), askNames = nameless.some(d => !later.includes(d.key));
  const ask = !past && !!shown && !shown.asked && !readOnly() && alertsAny();    // a new network: may it send alerts? (only asked while alerts go somewhere)
  const mode = past ? "past" : ask ? "ask" : fresh.length ? "new" : askNames ? "names" : "";
  $("notice").hidden = !mode || (readOnly() && !past);         // family view: no naming or marking; only "Viewing <network>"
  $("notice").className = "notice " + mode;
  const here = connectedNetwork();
  $("notice-text").innerHTML = mode === "past" ? `Viewing ${esc(shown.name)}<span class="nt-sub">Last seen ${esc(when(shown.last_seen))}</span>${info("viewing")}`
    : mode === "ask" ? `New network: ${esc(shown.name)}<span class="nt-sub">Alerts for it?</span>${info("newnet")}`
    : fresh.length === 1 ? `New device: ${esc(fresh[0].name)}${info("new")}`
    : fresh.length ? `${fresh.length} new devices${info("new")}`
    : `${nameless.length} ${plural(nameless.length, "device has", "devices have")} no name${info("noname")}`;
  $("known-all").hidden = mode !== "new";
  $("review").hidden = mode !== "new" && mode !== "names";
  $("later").hidden = mode !== "names";
  $("net-off").hidden = $("net-on").hidden = mode !== "ask";
  $("back-net").hidden = mode !== "past" || !here || !!SNAPSHOT;
  if (here) setText($("back-net"), `Back to ${here.name}`);
  document.title = past ? `${shown.name} · ClarityNet` : fresh.length ? `${fresh.length} new · ClarityNet` : "ClarityNet";   // say what the number is

  $("tools").hidden = false;
  $("makers").hidden = readOnly() || S.vendors;
  if (!counts[filter]) filter = "all";
  setHTML($("seg"), Object.entries(FILTERS).filter(([key]) => key === "all" || counts[key])
    .map(([key, [label]]) => `<button type="button" data-filter="${key}" aria-pressed="${key === filter}"${counts[key] >= 1000 ? ` title="${counts[key]}"` : ""}>${label}<i>${short(counts[key])}</i></button>`).join(""));

  const groups = [...new Set(devs.map(d => d.group).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  if (groupSel && !groups.includes(groupSel)) groupSel = "";
  $("group-wrap").hidden = !groups.length;
  setHTML($("group"), `<option value="">All</option>` + groups.map(g => `<option${g === groupSel ? " selected" : ""}>${esc(g)}</option>`).join(""));
  setHTML($("groups"), groups.map(g => `<option value="${esc(g)}">`).join(""));

  mixedLinks = new Set(present.map(d => d.link).filter(Boolean)).size > 1;
  $("views").hidden = false;
  $("t-devices").textContent = past ? devs.length : present.length;
  $("views-mini").textContent = past ? `${shown.name} · ${devs.length} ${plural(devs.length, "device", "devices")}`
    : `${present.length} ${plural(present.length, "device", "devices")} · ${others.filter(d => d.responding).length} online`;

  renderList();
  renderView();
  activityBadge();
  moveInk();                           // the tab badges may have changed width
  plot(present);
  plotInternet();
  offerWatch();
  if (settingsOpen) renderSettings();
}

/* Alerts for devices someone chose to watch: they came online or went away since the last scan. Events are told
   apart by what they are, not only their time: "left" carries the time a device was last seen, which can be older. */
let toldEvents = null;
function notifyWatched() {
  if (SNAPSHOT || !S.events) return;
  const id = e => `${e.t} ${e.key} ${e.what}`, before = toldEvents;
  toldEvents = new Set(S.events.map(id));
  if (!before) return;                                           // don't replay what happened before this page opened
  S.events.filter(e => !before.has(id(e)) && (e.what === "back" || e.what === "left")).forEach(e => {
    const d = device(e.key);
    if (!d || !d.watch) return;
    const text = `${d.name} ${EVENT_TEXT[e.what]}`;  // EVENT_TEXT lives in views.js
    toast(text, I.bellSm);
  });
}

/* Show one device's row, opened, clearing filters if they hide it. */
function openDevice(key) {
  showView("devices");
  const d = device(key);
  if (d && d.away && !awayOpen) { awayOpen = true; keep.set("away-open", "yes"); renderList(); }
  let row = rows.querySelector(`[data-key="${CSS.escape(key)}"]`);
  if (!row) { filter = "all"; query = ""; $("q").value = ""; render(true); row = rows.querySelector(`[data-key="${CSS.escape(key)}"]`); }
  if (!row) return toast("That device has been forgotten");
  toggle(row, true);
  row.scrollIntoView({behavior: calm ? "auto" : "smooth", block: "center"});
}

/* The list, updated in place. Devices that left fold into one "Away" row (open it to see them),
   unless the Away filter or a search asks for them. */
let awayOpen = keep.get("away-open", "no") === "yes";
function renderList() {
  const list = visible();
  const folded = filter !== "away" && !query && !viewingPast() ? list.filter(d => d.away) : [];
  const main = folded.length ? list.filter(d => !d.away) : list;
  const before = new Set([...rows.children].map(el => el.dataset && el.dataset.key).filter(Boolean));
  let fresh = 0;
  const item = d => ({key: d.key, html: rowHTML(d, before.size && before.has(d.key) ? -1 : fresh++)});
  const items = main.map(item);
  if (folded.length) {
    const days = keepDays();
    items.push({key: "__away", html: `<li class="fold${awayOpen ? " open" : ""}" data-key="__away"><button class="fold-btn" type="button" aria-expanded="${awayOpen}">
      <span class="fold-ico">${I.chev}</span><b>Away</b><i class="dot away"></i><span>${folded.length} ${plural(folded.length, "device", "devices")} seen in the last ${days} ${plural(days, "day", "days")}</span></button></li>`});
    if (awayOpen) items.push(...folded.map(item));
  }
  patchList(rows, items);
  setHTML($("chips"), groupSel ? chip(`Group: ${groupSel}`, "group") : "");
  $("empty").hidden = !!list.length;
  const shown = new Set(list.map(d => d.key));
  arms.forEach((arm, key) => arm.el.classList.toggle("dim", !shown.has(key)));
}

function showError() {
  $("count").classList.remove("wait");
  number($("n-total"), 0);
  $("n-label").textContent = "Scan failed";
  $("err").textContent = S.error;
  $("err").hidden = false;
  for (const id of ["stats", "tools", "notice", "hero-acts", "first"]) $(id).hidden = true;
  rows.innerHTML = "";
  $("empty").hidden = true;
  $("views").hidden = true;
  plot([]);
}

/* The big number counts up or down to its new value. */
function number(el, to) {
  const from = +el.textContent || 0;
  if (calm || from === to) { el.textContent = to; return; }
  const start = performance.now();
  const step = now => {
    const t = Math.min(1, (now - start) / 700), eased = 1 - Math.pow(1 - t, 3);
    el.textContent = Math.round(from + (to - from) * eased);
    if (t < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

function rowHTML(d, entering) {
  const tags = (d.new ? '<span class="tag new">New</span>' : "") + (d.gateway && d.named ? '<span class="tag">Router</span>' : "")
    + (d.group ? `<span class="tag">${esc(d.group)}</span>` : "");
  const subs = [];
  if (d.label && d.host && d.host.split(".")[0] !== d.label) subs.push(esc(d.host.split(".")[0]));
  if (d.vendor) subs.push(esc(d.vendor));
  else if (d.private) subs.push("Private address" + info("private"));
  const sub = subs.length ? `<div class="sub"><span>${subs.join(" · ")}</span></div>` : "";
  const state = d.self ? '<i class="dot me"></i>This computer'
    : d.away ? `<i class="dot away"></i>Away <small>${d.last_seen ? ago(d.last_seen) : ""}</small>`
    : d.responding ? `<i class="dot on${d.gateway ? " gw" : ""}"></i>Online` + (d.ms == null ? "" : ` <small>${took(d.ms)}</small>`)
    : d.missing && d.last_seen ? `<i class="dot"></i><span class="st-two"><span>Quiet${info("missing")}</span><small>Not seen ${dur(nowS() - d.last_seen)}</small></span>`
    : '<i class="dot"></i>Quiet';
  const isOpen = open.has(d.key);
  const cls = ["row", entering < 0 ? "" : "enter", isOpen ? "open" : "", d.away ? "away" : "", d.new ? "fresh" : "", d.self ? "me" : "", d.gateway ? "gw" : ""].filter(Boolean).join(" ");
  return `<li class="${cls}" style="--i:${Math.max(entering, 0)}" data-key="${esc(d.key)}">
    <div class="cols main">
      <span class="ico" role="img" aria-label="${esc(kindName(d.kind))}" title="${esc(kindName(d.kind))}">${kindIcon(d.kind)}</span>
      <div class="who"><div class="name"><span title="${esc(d.host || d.name)}">${esc(d.name)}</span>${mixedLinks && d.link ? `<span class="link-ico ${d.link}" role="img" title="${esc(linkTitle(d))}" aria-label="${esc(linkTitle(d))}">${I[d.link]}</span>` : ""}${tags}</div>${sub}</div>
      <div class="cell ip"><span>${esc(d.ip)}</span>${d.ip ? `<button class="copy" type="button" data-copy="${esc(d.ip)}" aria-label="Copy IP address" title="Copy">${I.copy}</button>` : ""}</div>
      <div class="cell mac"><span>${esc(d.mac || "Not known")}</span>${d.mac ? `<button class="copy" type="button" data-copy="${esc(d.mac)}" aria-label="Copy hardware address" title="Copy">${I.copy}</button>` : ""}</div>
      <div class="trend">${d.self ? "" : spark(d.history)}</div>
      <div class="state">${state}</div>
      <button class="chev" type="button" aria-expanded="${isOpen}" aria-label="Details for ${esc(d.name)}">${I.chev}</button>
    </div>
    <div class="more"><div class="inner">${isOpen ? detailHTML(d) : ""}</div></div></li>`;
}
