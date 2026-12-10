/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- settings panel (the gear) ---------- */
let settingsOpen = false, beforeSettings = null;
/* Settings > Security (server mode): where the owner is signed in (fetched when Settings opens), and the password form. */
let sessionRows = null, sessionsAll = false, pwOpen = false, securityFrozen = "";
const SESSIONS_SHOWN = 5;

/* `nets`: open straight on Settings > Networks (from the network menu), searching for `query`. */
function openSettings(nets, query) {
  settingsOpen = true;
  beforeSettings = document.activeElement;
  if (nets) { netQuery = query || ""; netFilter = "all"; }
  showNetsPage(!!nets, true);
  if (S && S.server && !SNAPSHOT) loadSessions();
  if (!calm && !nets) {                    // sections rise in once, on opening; refreshes don't replay it
    $("settings").classList.add("anim");
    setTimeout(() => $("settings").classList.remove("anim"), 1200);
  }
  $("settings").inert = false;
  $("settings").setAttribute("aria-hidden", "false");
  $("settings").classList.add("open");
  $("scrim").classList.add("open");
  setTimeout(() => (nets ? netsFocus() : $("set-close")).focus({preventScroll: true}), 60);
}

function closeSettings() {
  if (!settingsOpen) return;
  settingsOpen = false;
  pwOpen = false;                          // a half-typed password doesn't wait in the closed panel
  securityFrozen = "";
  $("settings").classList.remove("open");
  $("scrim").classList.remove("open");
  $("settings").setAttribute("aria-hidden", "true");
  $("settings").inert = true;
  if (beforeSettings && beforeSettings.focus) beforeSettings.focus();
}

const choice = (name, options, current) => `<div class="seg" role="group">${options.map(([value, label]) =>
  `<button type="button" data-set="${name}" data-value="${value}" aria-pressed="${String(value) === String(current)}">${label}</button>`).join("")}</div>`;
const setRow = (label, tipKey, control, note, cls) => `<div class="set-row${cls ? " " + cls : ""}"><div><b>${label}${tipKey ? info(tipKey) : ""}</b>${note ? `<small>${note}</small>` : ""}</div>${control}</div>`;
const setSwitch = (name, on) => `<button class="switch" type="button" role="switch" data-set="${name}" aria-checked="${!!on}" aria-label="${name}"><span class="track"><span class="thumb"></span></span></button>`;

const INTERNET = [["", "Off"], ["1.1.1.1", "Cloudflare"], ["8.8.8.8", "Google"]];      // another address comes from --internet
const internetChoices = target => INTERNET.some(([value]) => value === target) ? INTERNET : [...INTERNET, [target, target]];
function internetNote() {
  const net = S.internet || {};
  return !net.target ? "Off, nothing is sent" : net.ms != null ? `${took(net.ms)} to ${net.target}` : `Pings ${net.target} with each scan`;
}

/* One card: the version and build (what a bug report needs, one tap to copy), and under it the update status and the
   automatic updates switch (updates.js), like "About" in a browser; the maker in a quiet line under the card. A source
   build says so once, in the version line: it has no updates to show. Saved reports show the version only. */
function aboutCard() {
  const version = S.version || "", full = `ClarityNet ${version}` + (S.build ? ` (build ${S.build})` : "");
  const u = upd(), rows = u ? updateBlock(u) : "";
  const built = S.build ? "Build " + esc(S.build) : u && u.how === "home-assistant" ? "Updated by Home Assistant"
    : "Built from source" + (u && u.how === "source" ? " · update with git pull" : "");
  const urls = S.addresses || [];
  const server = S.server && !SNAPSHOT ? `<div class="ab-row ab-server"><div><b>Running as a server${info("server")}</b>`
    + `<small>Open it on other devices at home${info("addresses")}</small></div></div>`
    + `<ul class="ab-addrs">${urls.map(url => `<li><span>${esc(url)}</span>`
      + `<button class="copy" type="button" data-copy="${esc(url)}" aria-label="Copy ${esc(url)}" title="Copy address">${I.copy}</button></li>`).join("")}</ul>` : "";
  return `<div class="set-about"><div class="ab-top"><div class="ab-ver"><b>ClarityNet ${esc(version)}</b><small>${built}</small></div>`
    + `<button class="copy" type="button" data-copy="${esc(full)}" aria-label="Copy version" title="Copy version">${I.copy}</button></div>${server}${rows}</div>`
    + `<p class="ab-by">by <a class="brandlink" href="https://lucidarasoft.com" target="_blank" rel="noopener">${I.star}LucidaraSoft</a> · `
    + `<a class="lic" href="https://www.apache.org/licenses/LICENSE-2.0" target="_blank" rel="noopener">Apache 2.0</a></p>`;
}

function renderSettings() {
  if (!S) return;
  if (netPage) return renderNets();        // the main page is drawn again on the way back
  const c = cfg(), nets = S.networks || [], data = S.data || {}, away = (S.devices || []).filter(d => d.away).length;
  const size = data.bytes ? (data.bytes < 1048576 ? Math.max(1, Math.round(data.bytes / 1024)) + " KB" : (data.bytes / 1048576).toFixed(1) + " MB") : "";
  const clear = (what, label, danger) => `<button class="btn sm${danger ? " warn" : ""}" type="button" data-clear="${what}">${label}</button>`;
  const sections = [      // the page's own look first (one short row), then what the program does, which belongs together
    ["Appearance", setRow("Theme", "", choice("theme", [["auto", "Auto"], ["light", "Light"], ["dark", "Dark"]], theme))],
    !SNAPSHOT && ["Scanning",
      setRow("Background scan", "background", choice("every", [...(S.server ? [] : [[0, "Off"]]), [60, "1 min"], [300, "5 min"], [900, "15 min"]], c.every))   // a server always scans
      + setRow("Gone after", "gone", choice("gone", [[5, "5 min"], [10, "10 min"], [20, "20 min"], [30, "30 min"]], goneMin()), goneNote(c))],
    !SNAPSHOT && !S.server && ["Alerts", alertRows(c)],         // desktop alerts: a server has no desktop
    !SNAPSHOT && ["Networks",
      setRow("Your networks", "netmanage", `<button class="btn sm" type="button" data-set="nets">Manage${I.next}</button>`, `${nets.length} ${plural(nets.length, "network", "networks")}`)],
    !SNAPSHOT && ["Internet", setRow("Internet check", "internet", choice("internet", internetChoices(c.internet || ""), c.internet || ""), internetNote())],
    !SNAPSHOT && ["System",
      (S.startup == null ? "" : setRow("Start at sign-in", "startup", setSwitch("startup", S.startup)))
      + setRow("ClarityNet program", S.server ? "serverstop" : "quit", S.server ? "" : '<button class="btn sm warn" type="button" data-set="quit">Quit</button>',
               `Running since ${day(S.started)}, ${clock(S.started)}`)
      + setRow("Maker names", "makers", S.vendors ? `<span class="ok">${I.check}Installed</span>` : '<button class="btn sm" type="button" data-set="makers">Download</button>',
               S.vendors ? "" : "About 1.4 MB, one time")],
    !SNAPSHOT && S.server && ["Security", securityBody()],
    !SNAPSHOT && ["Data",
      setRow("Answer times", "trend", clear("history", "Clear"), `${data.answers || 0} saved`)
      + setRow("Online history and activity", "presence", clear("sessions", "Clear"), `${data.stays || 0} ${plural(data.stays || 0, "time", "times")} online, last ${Math.max(8, keepDays())} days`)
      + setRow("Keep away devices", "keep", choice("keep", [[1, "1 day"], [7, "7 days"], [30, "30 days"]], keepDays()))
      + setRow("Away devices", "away", clear("away", "Forget all"), `${away} ${plural(away, "device", "devices")}`)
      + setRow("Everything", "reset", clear("all", "Reset", true), "Names, groups, notes and history")
      + (data.path ? `<div class="set-path"><span title="${esc(data.path)}">${esc(data.path)}</span>${size ? `<small>${size}</small>` : ""}
          <button class="copy" type="button" data-copy="${esc(data.path)}" aria-label="Copy file location" title="Copy">${I.copy}</button></div>` : "")
      + ((S.env || []).length ? `<p class="set-env">Settings from the environment: ${esc(S.env.join(", "))}${info("envvars")}</p>` : "")],
    [SNAPSHOT || !S.update ? "About" : "About and updates", aboutCard()],
  ].filter(Boolean);
  patchList($("set-body"), sections.map(([title, body], i) => ({key: title,       // each section updates on its own, controls in place
    html: `<section class="set-sec" data-key="${title}" style="--i:${i}"><h3>${title}</h3>${body}</section>`})), true);
}

/* What "Gone after" waits for in fact: two missed scans when the scans are further apart than the choice. */
function goneNote(c) {
  return c.every * 2 > goneMin() * 60 ? `Waits ${c.every / 30} min: two scans` : "";
}

/* Security: the password (Change opens a form in place) and every signed-in device, this one first. While the form is
   open the section is not redrawn, so what is typed, shown and said in it stays. */
function securityBody() {
  if (pwOpen && securityFrozen) return securityFrozen;
  const rows = sessionRows || [], shown = sessionsAll ? rows : rows.slice(0, SESSIONS_SHOWN), more = rows.length - shown.length;
  const html = setRow("Password", "security", pwOpen ? "" : '<button class="btn sm" type="button" data-sec="change">Change</button>',
                      pwOpen ? "Type your current password, then the new one" : "Changing it signs out other devices")
    + (pwOpen ? passwordForm() : "")
    + setRow("Signed in", "sessions", "", sessionRows ? `${rows.length} ${plural(rows.length, "device", "devices")}` : "Looking…", "ss-head")
    + (shown.length ? `<ul class="ss-list">${shown.map(sessionRow).join("")}</ul>` : "")
    + (more > 0 ? `<button class="btn sm ss-more" type="button" data-sec="more">Show ${more} more</button>` : "")
    + (rows.length > 1 ? '<div class="ss-acts"><button class="btn sm" type="button" data-sec="others">Sign out everywhere else</button></div>' : "");
  return pwOpen ? (securityFrozen = html) : html;
}

const sessionIcon = device => glyph(KINDS[/Android|iPhone|iPad/.test(device) ? "phone" : "computer"][1], 18);
function sessionRow(r) {
  return `<li class="ss-row${r.current ? " me" : ""}"><span class="ss-ico">${sessionIcon(r.device)}</span>
    <div><b><span>${esc(r.device)}</span>${r.current ? '<em class="ss-this">This device</em>' : ""}</b>
      <small>${esc(r.address || "Address unknown")} · ${r.current ? "Now" : "Last used " + ago(r.last)}</small></div>
    <button class="btn sm" type="button" data-end="${esc(r.id)}"${r.current ? ' data-me="1"' : ""} aria-label="Sign out ${esc(r.device)}${r.current ? " (this device)" : ""}">Sign out</button></li>`;
}

/* The same password boxes and rules as setup (signin.js). The hidden user name lets password managers update it. */
function passwordForm() {
  return `<form class="pw-form" id="pw-form" novalidate aria-label="Change password">
    <input class="sr" type="text" name="username" value="owner" autocomplete="username" tabindex="-1" aria-hidden="true">
    ${authPassword("pw-cur", `Current password${info("forgot")}`, "current-password")}
    ${authPassword("pw-new", "New password", "new-password", true)}
    ${authPassword("pw-again", "New password again", "new-password")}
    <div class="a-suggest"><button class="a-link" type="button" data-sec="suggest">Suggest a passphrase</button>${info("passphrase")}</div>
    <p class="a-note" id="pw-written" hidden aria-live="polite">Write it down or save it in your password manager before you save.</p>
    <div class="pw-acts"><button class="btn sm" type="button" data-sec="cancel">Cancel</button><button class="btn sm solid pw-go" type="submit">Save password</button></div>
  </form>`;
}

async function loadSessions() {
  try {
    sessionRows = (await api("/api/sessions", "POST", {})).sessions;
    renderSettings();
  } catch (err) { /* signed out: the sign-in card shows; offline: the list waits for the next opening */ }
}

async function securityAction(button) {
  const what = button.dataset.sec;
  if (what === "change" || what === "cancel") {
    pwOpen = what === "change";
    securityFrozen = "";
    renderSettings();
    if (pwOpen) authLength($("pw-new"));
    const to = pwOpen ? $("pw-cur") : $("set-body").querySelector('[data-sec="change"]');
    if (to) to.focus();
  } else if (what === "more") {
    sessionsAll = true;
    renderSettings();
  } else if (what === "suggest") {
    try { authFill($("pw-new"), $("pw-again"), (await api("/api/passphrase", "POST", {})).passphrase, $("pw-written")); }
    catch (err) { toast(err.fromScanner ? err.message : "ClarityNet doesn't answer"); }
  } else if (what === "others") {
    if (!button.dataset.sure) return sure(button, "Click again to sign out the others");
    endSessions({others: true}, "Signed out everywhere else");
  }
}

/* Sign out one row at once. This device's own row: the same as signing out (the page then shows the sign-in page). */
function endSession(button) {
  if (button.dataset.me) {
    button.disabled = true;
    return fetch("/api/logout", {method: "POST", headers: {"X-ClarityNet": "1"}, cache: "no-store"})
      .catch(() => {}).finally(() => location.replace("/"));
  }
  const row = (sessionRows || []).find(r => r.id === button.dataset.end);
  endSessions({id: button.dataset.end}, row ? `Signed out ${row.device}` : "Signed out");
}

async function endSessions(body, done) {
  try {
    sessionRows = (await api("/api/sessions/end", "POST", body)).sessions;
    renderSettings();
    toast(done, I.check);
    const next = $("set-body").querySelector("[data-end]");    // the button pressed is gone: the focus moves on, not to the page
    if (next && (!document.activeElement || document.activeElement === document.body)) next.focus();
  } catch (err) { toast(err.fromScanner ? err.message : "ClarityNet doesn't answer"); }
}

async function savePassword(form) {
  const cur = $("pw-cur"), pass = $("pw-new"), again = $("pw-again"), go = form.querySelector(".pw-go");
  if (go.disabled) return;
  const problem = !cur.value ? [cur, "Type your current password."] : authNewProblem(pass, again);
  if (problem) { authSay(...problem); return problem[0].focus(); }
  authBusy(go, "Saving…");
  const answer = await authPost("/api/password", {current: cur.value, new: pass.value});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (answer.ok) {
    pwOpen = false;
    securityFrozen = "";
    renderSettings();
    toast("Password changed. Other devices are signed out", I.check, 3600);
    loadSessions();
    const change = $("set-body").querySelector('[data-sec="change"]');
    return change && change.focus();
  }
  const field = answer.field === "new" ? pass : cur;
  if (answer.wait) return authWait(field, go, answer.wait, "throttle");
  authSay(field, answer.error);
  field.focus();
}

$("settings").addEventListener("submit", event => {
  if (event.target.id !== "pw-form") return;
  event.preventDefault();
  savePassword(event.target);
});
$("settings").addEventListener("input", event => {
  const id = event.target.id;
  if (id !== "pw-cur" && id !== "pw-new" && id !== "pw-again") return;
  authSay(event.target, "");
  if (id === "pw-new") { authLength(event.target); $("pw-written").hidden = true; }
});
authClicks($("set-body"));                 // Show / Hide on the password boxes

/* First run only: one button to keep watching (a scan every 5 minutes, and start at sign-in), so alerts and
   history keep working with the page closed. Asked once: "Turn on", "Not now" or choosing a background scan in
   Settings answers it for good, so it never comes back after someone turned scanning off on purpose.
   The same place shows an update notice first (updates.js): one notice at a time. */
function offerWatch() {
  const box = $("watch-offer"), note = !SNAPSHOT && !viewingPast() && updateNotice();
  if (note) {
    box.hidden = false;
    box.className = `watch-offer u-note ${note.cls}`;
    return setHTML(box, note.html);
  }
  box.className = "watch-offer";
  const show = !SNAPSHOT && !S.server && !cfg().every && !cfg().asked && !viewingPast();     // a server always scans
  box.hidden = !show;
  if (show) setHTML(box, `<span class="wo-icon">${I.eye}</span>
    <div><b>Keep watching${info("keepwatch")}</b><small>A scan every 5 min${S.startup == null ? "" : ", from sign-in"}</small></div>
    <button class="btn sm solid" type="button" data-watch="on">Turn on</button>
    <button class="ghost wo-x" type="button" data-watch="no" aria-label="Not now" title="Not now">${I.close}</button>`);
}
$("watch-offer").addEventListener("click", async event => {
  const button = event.target.closest("[data-watch]");
  if (!button) return;
  if (button.dataset.watch === "no") return change("/api/settings", {asked: true});
  button.disabled = true;
  let done = "Watching: a scan every 5 min";
  if (S.startup === false) {
    try {
      await api("/api/startup", "POST", {on: true});
      done += ", from sign-in";
    } catch (err) {
      done += ". Start at sign-in did not work";
    }
  }
  change("/api/settings", {every: 300}, done);
});

const NEW_NET_DONE = {ask: "New networks will ask about alerts", on: "New networks will send alerts", off: "New networks will stay quiet"};
const CLEARED = {history: "Answer times cleared", sessions: "Online history and activity cleared",
                 away: "Away devices forgotten", all: "Everything reset"};
$("settings").addEventListener("click", event => {
  const copyBtn = event.target.closest("[data-copy]");
  if (copyBtn) return copy(copyBtn.dataset.copy);
  const set = event.target.closest("[data-set]");
  if (set) {
    const name = set.dataset.set, value = set.dataset.value;
    if (name === "every") return change("/api/settings", {every: +value}, +value ? `Scanning every ${+value / 60} min` : "Background scan off");
    if (name === "gone") return change("/api/settings", {gone: +value}, `Gone after ${+value} min missing`);
    if (name === "keep") return change("/api/settings", {keep: +value}, `Away devices are kept ${+value} ${plural(+value, "day", "days")}`);
    if (name === "internet") {
      const label = (internetChoices(value).find(([v]) => v === value) || [])[1];
      return change("/api/settings", {internet: value}, value ? `Internet check on: ${label}` : "Internet check off");
    }
    if (name === "new_net") return change("/api/settings", {new_net: value}, NEW_NET_DONE[value]);
    if (name === "nets") return showNetsPage(true);
    if (name === "notify") return change("/api/settings", {notify: !cfg().notify}, cfg().notify ? "Desktop alerts off" : "Desktop alerts on");
    if (name === "theme") { setTheme(value, set); return renderSettings(); }
    if (name === "startup") return change("/api/startup", {on: !S.startup}, S.startup ? "ClarityNet won't start at sign-in" : "ClarityNet will start at sign-in");
    if (name === "quit") {
      if (!set.dataset.sure) return sure(set, "Click again to quit");
      return api("/api/quit", "POST", {}).catch(() => {}).finally(() => { closeSettings(); halted(); toast("ClarityNet stopped"); });
    }
    if (name === "makers") return $("get-makers").click();
  }
  const sec = event.target.closest("[data-sec]"), end = event.target.closest("[data-end]");
  if (sec) return securityAction(sec);
  if (end) return endSession(end);
  const button = event.target.closest("[data-clear]");
  if (button) {
    if (button.dataset.sure) change("/api/clear", {what: button.dataset.clear}, CLEARED[button.dataset.clear]);
    else sure(button, "Click again");
  }
});
$("gear").addEventListener("click", () => settingsOpen ? closeSettings() : openSettings());
$("inet").addEventListener("click", () => {                  // the chip on the radar leads to the internet check, and lights it up
  openSettings();
  const on = $("set-body").querySelector('[data-set="internet"][aria-pressed="true"]');
  if (!on) return;
  const row = on.closest(".set-row");
  row.scrollIntoView({block: "nearest"});
  row.classList.remove("flash");
  row.getBoundingClientRect();                               // so a second click plays it again
  row.classList.add("flash");
  row.addEventListener("animationend", () => row.classList.remove("flash"), {once: true});
  setTimeout(() => on.focus({preventScroll: true}), 80);
});
$("set-close").addEventListener("click", closeSettings);
$("set-back").addEventListener("click", () => showNetsPage(false));
$("scrim").addEventListener("click", closeSettings);

/* ---------- Settings > Networks: every network this computer joined, for hundreds of them ----------
   Search (past 8), All / Alerts on / Past, 50 rows at a time, and two clean-ups. Rows are keyed and patched
   in place; one listener on the page handles every row. Opening a network closes Settings and shows it. */
const NET_PAGE = 50, OLD_DAYS = 30;
let netPage = false, netQuery = "", netFilter = "all", netShow = NET_PAGE;
const quietable = () => (S.networks || []).filter(n => !n.connected && n.alerts);
const oldNetworks = () => (S.networks || []).filter(n => !n.connected && Date.now() / 1000 - (n.last_seen || 0) > OLD_DAYS * DAY);
const netsFocus = () => !$("nets-find").hidden && finePointer ? $("nets-q") : $("set-back");

/* Alerts, all in one place: the switch first; only while it is on, the choices that depend on it (what new
   networks do, and which networks alert), so nothing on screen says "on" while alerts are off. */
function alertRows(c) {
  const nets = S.networks || [], on = nets.filter(n => n.alerts).length;
  return setRow("Desktop alerts", "alerts", setSwitch("notify", c.notify))
    + (c.notify ? setRow("New networks", "newnets", choice("new_net", [["ask", "Ask"], ["on", "On"], ["off", "Off"]], c.new_net || "ask"), "When this computer joins one", "set-dep")
      + (nets.length > 1 ? setRow("Networks that alert", "netbells", `<button class="btn sm" type="button" data-set="nets">Choose${I.next}</button>`, `${on} of ${nets.length}`, "set-dep") : "") : "");
}

/* Slide to the Networks page or back. `instant`: no slide (opening Settings straight on a page). */
function showNetsPage(on, instant) {
  const drawer = $("settings");
  if (instant) {
    drawer.classList.add("still");
    requestAnimationFrame(() => requestAnimationFrame(() => drawer.classList.remove("still")));
  }
  netPage = on;
  drawer.classList.toggle("on-nets", on);
  $("set-body").inert = on;
  $("nets-body").inert = !on;
  $("set-back").hidden = !on;
  setText($("set-title"), on ? "Networks" : "Settings");
  if (on) {
    netShow = NET_PAGE;
    $("nets-q").value = netQuery;
    renderNets();
    $("nets-body").scrollTop = 0;
  } else renderSettings();
  if (instant) return;
  setTimeout(() => {
    const to = on ? netsFocus() : $("set-body").querySelector('[data-set="nets"]');
    if (to) to.focus({preventScroll: true});
  }, 60);
}

function renderNets() {
  const nets = S.networks || [], many = nets.length > NET_MENU_ROWS, q = netQuery.trim().toLowerCase();
  $("nets-find").hidden = !many;
  const bells = hasBells();
  if (!bells && netFilter === "on") netFilter = "all";
  $("nets-seg").hidden = nets.length < 2;
  const counts = {all: nets.length, on: nets.filter(n => n.alerts).length, past: nets.filter(n => !n.connected).length};
  morphHTML($("nets-seg"), [["all", "All"], bells && ["on", "Alerts on"], ["past", "Past"]].filter(Boolean).map(([value, label]) =>
    `<button type="button" data-filter="${value}" aria-pressed="${netFilter === value}">${label}<i>${counts[value]}</i></button>`).join(""));
  setHTML($("nets-legend"), (S.update ? `<span>${I.gauge}Limited data${info("limiteddata")}</span>` : "")
    + `<span>${I.door}Port checks${info("portchecks")}</span>` + (bells ? `<span>${I.bellSm}Alerts${info("netbells")}</span>` : ""));
  alertsNote($("nets-hint"));

  const list = nets.filter(n => (netFilter === "all" || (netFilter === "on" ? n.alerts : !n.connected)) && netMatch(n, q));
  const shown = list.slice(0, netShow);
  if (!typingName()) patchList($("nets-list"), shown.map(n => ({key: n.id, html: networkRow(n, false)})), true);
  $("nets-empty").hidden = list.length > 0;
  if (!list.length) setHTML($("nets-empty"), q ? `<p>No networks match <b>${esc(netQuery.trim())}</b>.</p><button class="btn sm" type="button" data-clear-q>Clear search</button>`
    : netFilter === "on" ? `<p>No network sends alerts.</p><small>Click a bell to turn alerts on.</small>`
    : "<p>No past networks yet.</p><small>Networks this computer joined before show here.</small>");
  const more = list.length - shown.length;
  $("nets-more").hidden = !more;
  if (more) setHTML($("nets-more"), `<span>${shown.length} of ${list.length}</span><button class="btn sm" type="button" data-more>Show ${Math.min(NET_PAGE, more)} more</button>`);

  const quiet = bells ? quietable().length : 0, old = oldNetworks().length;
  $("nets-bulk").hidden = !quiet && !old;
  setHTML($("nets-bulk"), `<h3>Clean up</h3>`
    + (quiet ? setRow("Quiet all past networks", "netquiet", '<button class="btn sm" type="button" data-bulk="quiet">Quiet</button>', `${quiet} past ${plural(quiet, "network has", "networks have")} alerts on`) : "")
    + (old ? setRow(`Forget networks not seen in ${OLD_DAYS} days`, "netold", '<button class="btn sm warn" type="button" data-bulk="old">Forget</button>', `${old} ${plural(old, "network", "networks")}`) : ""));
}

$("nets-find").insertAdjacentHTML("beforeend", I.search);
$("set-back").innerHTML = I.back;
$("nets-body").addEventListener("input", event => {
  if (event.target.id !== "nets-q") return;
  netQuery = event.target.value;
  netShow = NET_PAGE;
  renderNets();
});
$("nets-body").addEventListener("click", event => {
  const t = event.target;
  if (t.closest(".nm-input")) return;
  const limit = t.closest("[data-limited]");
  if (limit) {
    const n = (S.networks || []).find(net => net.id === limit.dataset.limited), on = n && netLimited(n).on;
    return n && change("/api/network", {id: n.id, limited: !on}, `Limited data ${on ? "off" : "on"} for ${n.name}`);
  }
  const bell = t.closest("[data-bell]"), door = t.closest("[data-ports]"), rename = t.closest("[data-rename]"), forget = t.closest("[data-forget]"),
        pick = t.closest("[data-net]"), filter = t.closest("[data-filter]"), bulk = t.closest("[data-bulk]");
  if (bell) ringBell(bell.dataset.bell);
  else if (door) togglePorts(door.dataset.ports);
  else if (rename) renameInPlace(rename.dataset.rename, $("nets-list"), renderNets);
  else if (forget) forgetNetwork(forget);
  else if (pick) { closeSettings(); if (pick.dataset.net !== S.viewing) showNetwork(pick.dataset.net); }
  else if (filter) { netFilter = filter.dataset.filter; netShow = NET_PAGE; renderNets(); }
  else if (t.closest("[data-more]")) { netShow += NET_PAGE; renderNets(); }
  else if (t.closest("[data-clear-q]")) { $("nets-q").value = netQuery = ""; renderNets(); $("nets-q").focus(); }
  else if (t.closest("[data-notify]")) alertsOn();
  else if (bulk) {
    if (!bulk.dataset.sure) return sure(bulk, "Click again");
    const ids = (bulk.dataset.bulk === "quiet" ? quietable() : oldNetworks()).map(n => n.id), count = `${ids.length} ${plural(ids.length, "network", "networks")}`;
    if (bulk.dataset.bulk === "quiet") return change("/api/network", {ids, alerts: false}, `Quieted ${count}`);
    if (ids.includes(viewNet)) viewNet = "";
    change("/api/network", {ids, forget: true}, `Forgot ${count}`);
  }
});
