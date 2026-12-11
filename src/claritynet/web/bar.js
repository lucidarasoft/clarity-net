/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- top bar ---------- */
function bar() {
  if (SNAPSHOT) {
    for (const id of ["scan", "export-html", "gear"]) $(id).hidden = true;
    $("export").disabled = false;
    setText($("status"), "Saved " + when(S.finished));
    return;
  }
  const busy = S ? !!S.scanning : !stopped;      // before the first answer arrives, a scan is under way
  const every = cfg().every, auto = every > 0;
  $("scan").hidden = viewer();                   // family view: the scans run on their own; "Viewing only" says why
  $("ro-tag").hidden = !viewer();
  $("scan").disabled = busy || stopped;
  $("scan").classList.toggle("busy", busy && !stopped);
  $("export").disabled = shownAt === null || !S || !!S.error;
  let text = "";
  if (stopped) text = "Scanner stopped";
  else if (busy) text = S ? `Scanning ${Math.round(S.progress * 100)}%` : "Scanning";
  else if (S && S.finished && auto) {
    const left = Math.ceil(S.finished + every - nowS());
    text = left > 0 ? `Next scan in ${left > 90 ? Math.ceil(left / 60) + " min" : left + " s"}` : "Scanning";
  } else if (S && S.finished) text = "Scanned " + clock(S.finished);
  setText($("status"), text);
  setText($("m-status"), text);              // phones show the status in the summary, not the bar
  $("status").classList.toggle("stopped", stopped);
  $("m-status").classList.toggle("stopped", stopped);
  const title = stopped ? "Start ClarityNet again to scan" : busy && S ? S.phase : auto ? "Background scan is on (Settings)" : "";
  if ($("status").title !== title) $("status").title = title;
}

/* ---------- the network chip ---------- */
/* Which network the page shows, once there are two or more. Its menu lists the networks seen most recently:
   open one, turn its alerts on or off (the bell), rename it in place (the pencil), or forget a past one.
   Past 8 networks the menu gets a search box; all of them are in Settings > Networks ("Manage networks"). */
const NET_MENU_ROWS = 8;
const shownNetwork = () => ((S && S.networks) || []).find(n => n.id === S.viewing) || null;
const connectedNetwork = () => ((S && S.networks) || []).find(n => n.connected) || null;
const networkOf = id => ((S && S.networks) || []).find(n => n.id === id) || null;
function viewingPast() { const n = shownNetwork(); return !!n && !n.connected; }
const netMatch = (n, q) => !q || [n.name, n.cidr, n.router].some(v => String(v || "").toLowerCase().includes(q));

function networkChip() {
  const shown = shownNetwork();
  $("net-drop").hidden = !shown || S.networks.length < 2;    // one network: nothing to choose (its range and router are in the "i")
  if ($("net-drop").hidden) return;
  setHTML($("net"), `<span class="nc-name">${esc(shown.name)}</span>${SNAPSHOT ? "" : I.chev}`);
  $("net").disabled = !!SNAPSHOT;
  $("net").classList.toggle("past", !shown.connected);
  const title = shown.connected ? `${shown.name} · ${shown.cidr}` : `Viewing ${shown.name}`;
  if ($("net").title !== title) $("net").title = title;
  if (!$("net-menu").hidden && !typingName()) networkMenu();   // not while a name is being typed
}

/* One network as a row, in the menu and in Settings > Networks: open it, its bell, rename, forget (past ones only),
   and on the page its port checks (the door). Bells show only while Desktop alerts is on, and with two or more
   networks (with one, the alerts settings alone decide). */
const hasBells = () => alertsAny() && S.networks.length > 1;
/* Limited data on a network: the person's choice, or (the network this computer is on) what the system says. */
function netLimited(n) {
  const sys = (S.update && S.update.system_limited) || [null, ""];
  return n.limited != null ? {on: n.limited, from: ""} : {on: n.connected && sys[0] === true, from: n.connected && sys[0] === true ? sys[1] : ""};
}

function networkRow(n, inMenu) {
  const id = esc(n.id), name = esc(n.name), lim = S.update && !inMenu ? netLimited(n) : null, ro = readOnly();   // family view: open one, nothing else
  const status = (n.connected ? '<i class="dot on"></i>Connected' : "Last seen " + esc(ago(n.last_seen))) + ` · ${n.devices} ${plural(n.devices, "device", "devices")}`
    + (lim && lim.on ? " · Limited data" + (lim.from ? ` (from ${esc(lim.from)})` : "") : "");
  return `<${inMenu ? "div" : "li"} class="nm-row${n.id === S.viewing ? " on" : ""}" data-row="${id}" data-key="${id}">
    <button class="nm-pick" type="button"${inMenu ? ` role="menuitemradio" aria-checked="${n.id === S.viewing}"` : ""} data-net="${id}" title="${name}${n.cidr ? " · " + esc(n.cidr) : ""}">
      <span class="nm-ico">${kindIcon("router")}</span><span class="nm-txt"><b>${name}</b><small>${status}</small></span></button>
    ${ro ? "" : `<button class="nm-act" type="button" data-rename="${id}" aria-label="Rename ${name}" title="Rename">${I.edit}</button>`}
    ${n.connected || ro ? "" : `<button class="nm-act nm-forget" type="button" data-forget="${id}" aria-label="Forget ${name}" title="Forget this network">${I.trash}</button>`}
    ${lim ? `<button class="bell gauge${lim.on ? " on" : ""}" type="button" data-limited="${id}" aria-pressed="${lim.on}" aria-label="Limited data on ${name}"
      title="${lim.on ? "Limited data on. Click to turn off" : "Limited data off. Click to turn on"}">${I.gauge}</button>` : ""}
    ${inMenu ? "" : `<button class="bell door${n.ports ? " on" : ""}" type="button" data-ports="${id}" aria-pressed="${n.ports}" aria-label="Port checks on ${name}"
      title="${n.ports ? "Port checks on. Click to turn off" : "Port checks off. Click to turn on"}">${n.ports ? I.door : I.dooroff}</button>`}
    ${hasBells() && !ro ? `<button class="bell${n.alerts ? " on" : ""}" type="button" data-bell="${id}" aria-pressed="${n.alerts}" aria-label="Desktop alerts from ${name}"
      title="${n.alerts ? "Alerts on. Click to turn off" : "Alerts off. Click to turn on"}">${n.alerts ? I.bellSm : I.bellOffSm}</button>` : ""}</${inMenu ? "div" : "li"}>`;
}

function networkMenu() {
  const menu = $("net-menu"), many = S.networks.length > NET_MENU_ROWS;
  if (!menu.querySelector(".nm-list") || !!$("nm-q") !== many) {      // the frame once; typing in the search box keeps it
    menu.innerHTML = `<p class="nm-head">Networks${info("networks")}</p>`
      + (many ? `<label class="search nm-search"><span class="sr">Find a network</span><input id="nm-q" type="search" placeholder="Find a network" autocomplete="off" spellcheck="false" data-autofocus>${I.search}</label>` : "")
      + `<div class="alerts-note" hidden></div><div class="nm-list"></div><button class="nm-manage" type="button" role="menuitem" data-manage></button>`;
  }
  alertsNote(menu.querySelector(".alerts-note"));
  const q = many ? $("nm-q").value.trim().toLowerCase() : "", found = S.networks.filter(n => netMatch(n, q));
  let rows = found.slice(0, NET_MENU_ROWS);                 // the connected one first, then the most recent
  const viewing = found.find(n => n.id === S.viewing);
  if (viewing && !rows.includes(viewing)) rows = [...rows.slice(0, -1), viewing];
  morphHTML(menu.querySelector(".nm-list"), rows.length ? rows.map(n => networkRow(n, true)).join("") : '<p class="nm-none">No networks match</p>');
  menu.querySelector(".nm-manage").hidden = viewer();      // Settings > Networks changes things
  setHTML(menu.querySelector(".nm-manage"), `${I.sliders}<span>Manage networks</span><small>${q && found.length > rows.length ? `${found.length - rows.length} more` : S.networks.length}</small>`);
}

/* While no alerts go anywhere there are no bells: a note over the network rows (menu and Settings > Networks)
   says why, with "Turn on" (desktop alerts) or "Set up" (a server: Settings > Alerts). Only with two or more networks,
   where there would be bells. */
function alertsNote(note) {
  const off = !readOnly() && !alertsAny() && S.networks.length > 1;
  note.hidden = !off;
  if (off) setHTML(note, `<span class="an-ico">${I.bellOffSm}</span><p><b>${S.server ? "Alerts are not set up" : "Desktop alerts are off"}</b><small>Turn them on to choose which networks alert.</small></p>
    <button class="btn sm" type="button" data-notify>${S.server ? "Set up" : "Turn on"}</button>`);
}
function alertsOn() {
  if (!S.server) return change("/api/settings", {notify: true}, "Desktop alerts on");
  closeMenu();
  if (!settingsOpen) openSettings(); else if (netPage) showNetsPage(false);
  setTimeout(() => { const add = $("set-body").querySelector('[data-pl="add"]'); if (add) { add.scrollIntoView({block: "center"}); add.focus({preventScroll: true}); } }, 120);
}

/* The bell: alerts on or off for one network. Turning them on rings it once. */
async function ringBell(id) {
  const n = networkOf(id);
  if (!n) return;
  const on = !n.alerts;
  await change("/api/network", {id, alerts: on}, `Alerts ${on ? "on" : "off"} for ${n.name}`);
  if (on && !calm) document.querySelectorAll(`[data-bell="${CSS.escape(id)}"] svg`).forEach(svg => svg.animate(
    [{transform: "rotate(0)"}, {transform: "rotate(16deg)"}, {transform: "rotate(-12deg)"}, {transform: "rotate(6deg)"}, {transform: "rotate(0)"}],
    {duration: 650, easing: "ease-out"}));
}

/* The door: port checks on or off for one network. Turned on for the network this computer is on, its devices
   not checked in the last day are checked now (the program does it, slowly). */
function togglePorts(id) {
  const n = networkOf(id);
  if (n) change("/api/network", {id, ports: !n.ports}, `Port checks ${n.ports ? "off" : "on"} for ${n.name}`);
}

/* Forget a past network: the first click asks, the second forgets. */
function forgetNetwork(button) {
  if (!button.dataset.sure) return sure(button, "Forget?");
  const n = networkOf(button.dataset.forget);
  if (button.dataset.forget === viewNet) viewNet = "";
  change("/api/network", {id: button.dataset.forget, forget: true}, `Forgot ${n ? n.name : "the network"}`);
}

const typingName = () => !!document.activeElement && document.activeElement.matches(".nm-input");

/* Rename in place: the name becomes a field. Enter or leaving it saves; Esc puts the name back.
   `box` holds the rows (the menu's list or Settings > Networks); `redraw` draws them again. */
function renameInPlace(id, box, redraw) {
  const row = box.querySelector(`[data-row="${CSS.escape(id)}"]`), n = networkOf(id);
  if (!row || !n) return;
  row.querySelector(".nm-pick").outerHTML = `<div class="nm-pick"><span class="nm-ico">${kindIcon("router")}</span><span class="nm-txt">
    <input class="nm-input" type="text" maxlength="60" value="${esc(n.name)}" aria-label="New name for ${esc(n.name)}" spellcheck="false" autocomplete="off">
    <small>Enter to save, Esc to cancel</small></span></div>`;
  const field = row.querySelector(".nm-input");
  row.classList.add("editing");
  field.focus();
  field.select();
  let done = false;
  const finish = save => {
    if (done) return;
    done = true;
    field.blur();                      // so the redraw below is not held back for typing
    row._html = box._html = null;      // edited by hand: the next redraw must draw it again
    const value = field.value.trim();
    if (save && value && value !== n.name) change("/api/network", {id, name: value}, "Network renamed");
    else redraw();
    const again = box.querySelector(`[data-rename="${CSS.escape(id)}"]`);
    if (again) again.focus();
  };
  field.addEventListener("keydown", event => {
    if (event.key === "Enter") { event.preventDefault(); finish(true); }
    else if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); finish(false); }
  });
  field.addEventListener("blur", () => finish(true));
  field.addEventListener("click", event => event.stopPropagation());
}

/* Show another network (or, with its id or "", the one this computer is on). */
async function showNetwork(id) {
  const here = connectedNetwork();
  viewNet = here && id === here.id ? "" : id;
  stateTag = "";
  open.clear();
  try { const next = await api("/api/state"); if (next) { draw(next); render(true); } } catch (err) { halted(); }
}

/* The theme, and the colour of the phone's bar (theme-color, live page only): the system's choice on Auto. */
function paintTheme() {
  if (theme === "auto") delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = theme;
  const bars = document.querySelectorAll('meta[name="theme-color"]'), pick = [...bars].find(m => theme !== "auto" && m.media.includes(theme));
  bars.forEach(m => { m.content = (pick || m).dataset.auto; });
  const name = {auto: "Auto", light: "Light", dark: "Dark"}[theme];
  $("theme").innerHTML = I[theme === "auto" ? "auto" : theme === "light" ? "sun" : "moon"];
  $("theme").title = $("theme").ariaLabel = `Theme: ${name}. Click to change`;
}
