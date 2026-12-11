/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- settings panel (the gear) ---------- */
let settingsOpen = false, beforeSettings = null;

/* `nets`: open straight on Settings > Networks (from the network menu), searching for `query`. */
function openSettings(nets, query) {
  settingsOpen = true;
  beforeSettings = document.activeElement;
  if (nets) { netQuery = query || ""; netFilter = "all"; }
  showNetsPage(!!nets, true);
  if (S && S.server && !readOnly()) loadSecurity();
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
  tokenForm = false;                       // nor a token form, nor a token shown once
  tokenMade = null;
  famForm = famMade = "";                  // nor a family password, nor the recovery codes shown once
  twoSetup = twoCodes = null;
  twoOff = false;
  securityFrozen = "";
  placeForm = null;                        // nor a half-filled alert place
  placeAdding = false;
  alertsFrozen = "";
  restoreCard = null;                      // nor a backup waiting to be restored, nor why one was refused
  restoreError = "";
  backupFrozen = "";
  $("settings").classList.remove("open");
  $("scrim").classList.remove("open");
  $("settings").setAttribute("aria-hidden", "true");
  $("settings").inert = true;
  if (beforeSettings && beforeSettings.focus) beforeSettings.focus();
}

const choice = (name, options, current) => `<div class="seg" role="group">${options.map(([value, label]) =>
  `<button type="button" data-set="${name}" data-value="${value}" aria-pressed="${String(value) === String(current)}">${label}</button>`).join("")}</div>`;
const setRow = (label, tipKey, control, note, cls) => `<div class="set-row${cls ? " " + cls : ""}"><div><b>${label}${tipKey ? info(tipKey) : ""}</b>${note ? `<small>${note}</small>` : ""}</div>${control}</div>`;
const setSwitch = (name, on, label) => `<button class="switch" type="button" role="switch" data-set="${name}" aria-checked="${!!on}" aria-label="${label || name}"><span class="track"><span class="thumb"></span></span></button>`;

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
    !readOnly() && ["Scanning",
      setRow("Background scan", "background", choice("every", [...(S.server ? [] : [[0, "Off"]]), [60, "1 min"], [300, "5 min"], [900, "15 min"]], c.every))   // a server always scans
      + setRow("Gone after", "gone", choice("gone", [[5, "5 min"], [10, "10 min"], [20, "20 min"], [30, "30 min"]], goneMin()), goneNote(c))],
    !readOnly() && ["Alerts", alertRows(c)],
    !readOnly() && ["Networks",
      setRow("Your networks", "netmanage", `<button class="btn sm" type="button" data-set="nets">Manage${I.next}</button>`, `${nets.length} ${plural(nets.length, "network", "networks")}`)],
    !readOnly() && ["Internet", setRow("Internet check", "internet", choice("internet", internetChoices(c.internet || ""), c.internet || ""), internetNote())],
    !readOnly() && ["System",
      (S.startup == null ? "" : setRow("Start at sign-in", "startup", setSwitch("startup", S.startup)))
      + setRow("ClarityNet program", S.server ? "serverstop" : "quit", S.server ? "" : '<button class="btn sm warn" type="button" data-set="quit">Quit</button>',
               `Running since ${day(S.started)}, ${clock(S.started)}`)
      + setRow("Maker names", "makers", S.vendors ? `<span class="ok">${I.check}Installed</span>` : '<button class="btn sm" type="button" data-set="makers">Download</button>',
               S.vendors ? "" : "About 1.4 MB, one time")],
    !readOnly() && S.server && ["Security", securityBody()],
    !readOnly() && S.server && ["Integrations", integrationsBody()],
    viewer() && ["Family view", setRow("Viewing only", "viewer", '<button class="btn sm" type="button" data-end="me" data-me="1">Sign out</button>',
                                       "You can look, not change")],
    !readOnly() && ["Data", dataFrozen(backupRows()
      + setRow("Answer times", "trend", clear("history", "Clear"), `${data.answers || 0} saved`)
      + setRow("Online history and activity", "presence", clear("sessions", "Clear"), `${data.stays || 0} ${plural(data.stays || 0, "time", "times")} online, last ${Math.max(8, keepDays())} days`)
      + setRow("Keep away devices", "keep", choice("keep", [[1, "1 day"], [7, "7 days"], [30, "30 days"]], keepDays()))
      + setRow("Away devices", "away", clear("away", "Forget all"), `${away} ${plural(away, "device", "devices")}`)
      + setRow("Everything", "reset", clear("all", "Reset", true), "Names, groups, notes and history")
      + (data.path ? `<div class="set-path"><span title="${esc(data.path)}">${esc(data.path)}</span>${size ? `<small>${size}</small>` : ""}
          <button class="copy" type="button" data-copy="${esc(data.path)}" aria-label="Copy file location" title="Copy">${I.copy}</button></div>` : "")
      + ((S.env || []).length ? `<p class="set-env">Settings from the environment: ${esc(S.env.join(", "))}${info("envvars")}</p>` : ""))],
    [SNAPSHOT || !S.update ? "About" : "About and updates", aboutCard()],
  ].filter(Boolean);
  patchList($("set-body"), sections.map(([title, body], i) => ({key: title,       // each section updates on its own, controls in place
    html: `<section class="set-sec" data-key="${title}" style="--i:${i}"><h3>${title}</h3>${body}</section>`})), true);
}

/* ---------- backup and restore (Settings > Data): move names, groups, notes and history to another ClarityNet ----------
   Choosing a file shows what is in it first (the server checks it and changes nothing), then the owner picks how.
   restoreCard: {name, file, preview} while that card shows (the rows stay as they are, so a choice made in the card
   stays); restoreError: why the last file was refused, under the row until the next try. */
const BACKUP_MOST = 5 * 1024 * 1024;
const RESTORE_HINT = {add: "Names, groups and notes fill only empty ones. History is joined.",
                      replace: "The backup's networks and devices take the place of the ones here."};
let restoreCard = null, restoreError = "", backupFrozen = "";

const dataFrozen = html => restoreCard ? (backupFrozen = backupFrozen || html) : html;   // the whole Data section waits
function backupRows() {
  return setRow("Download backup", "backup", '<button class="btn sm" type="button" data-bk="download">Download</button>', "Networks, names, groups, notes and history")
    + setRow("Restore from backup", "restore", restoreCard ? "" : '<button class="btn sm" type="button" data-bk="choose">Choose file</button>',
             restoreCard ? "Check what is in it, then choose how" : "From a backup file")
    + (restoreError && !restoreCard ? `<p class="bk-err" role="alert">${esc(restoreError)}</p>` : "")
    + (restoreCard ? restoreCardHTML() : "");
}

function restoreCardHTML() {
  const p = restoreCard.preview, count = (n, one, many) => `${n} ${plural(n, one, many)}`;
  const what = [p.networks ? count(p.networks, "network", "networks") : "", count(p.devices, "device", "devices"),
                `${p.named} named`, p.groups ? count(p.groups, "group", "groups") : ""].filter(Boolean).join(", ");
  return `<div class="pl-form bk-card" role="group" aria-label="Restore ${esc(restoreCard.name)}">
    <div class="pl-head"><span class="pl-ico">${I.download}</span><b>${esc(restoreCard.name)}</b></div>
    <p class="bk-sum">${what}<small>${p.made ? "From " + fullDay(p.made) : "A data file from ClarityNet"}</small></p>
    <div class="seg pl-seg" role="group" aria-label="How to restore" data-field="restore">
      <button type="button" data-pick="add" aria-pressed="true">Add to what's here</button>
      <button type="button" data-pick="replace" aria-pressed="false">Replace everything</button></div>
    <p class="bk-hint" id="bk-hint">${RESTORE_HINT.add}</p>
    <label class="a-check"><input type="checkbox" id="bk-settings"><span>Also restore settings</span>${info("restoresettings")}</label>
    <p class="a-err" id="bk-err" aria-live="polite"></p>
    <div class="pw-acts"><button class="btn sm" type="button" data-bk="cancel">Cancel</button><button class="btn sm solid bk-go" type="button" data-bk="go">Restore</button></div>
  </div>`;
}

function restoreOpen(card, error) {
  restoreCard = card;
  restoreError = error || "";
  backupFrozen = "";
  renderSettings();
  const to = $("set-body").querySelector(card ? '.bk-card [data-pick="add"]' : '[data-bk="choose"]');
  if (to) { to.closest(".bk-card, .set-row").scrollIntoView({block: "nearest", behavior: calm ? "auto" : "smooth"}); to.focus({preventScroll: true}); }
}

/* The file picker (made for each choice; phones show their own). */
function chooseBackup() {
  const input = Object.assign(document.createElement("input"), {type: "file", accept: ".json,application/json", hidden: true});
  input.addEventListener("change", () => { const file = input.files[0]; input.remove(); if (file) previewBackup(file); });
  input.addEventListener("cancel", () => input.remove());
  document.body.appendChild(input);
  input.click();
}

async function previewBackup(file) {
  if (file.size > BACKUP_MOST) return restoreOpen(null, "That file is too big. A backup is at most 5 MB.");
  let data;
  try { data = JSON.parse(await file.text()); } catch (err) { return restoreOpen(null, "This file isn't a ClarityNet backup."); }
  try {
    const answer = await api("/api/restore", "POST", {file: data, mode: "preview"});
    restoreOpen({name: file.name, file: data, preview: answer.preview});
  } catch (err) { restoreOpen(null, err.fromScanner ? err.message : "ClarityNet doesn't answer. Check that it still runs, then try again."); }
}

async function runRestore(button) {
  const card = button.closest(".bk-card"), mode = card.querySelector('[data-pick][aria-pressed="true"]').dataset.pick;
  if (button.disabled) return;
  if (mode === "replace" && !button.dataset.sure) return sure(button, "Click again to replace");
  button.disabled = true;
  button.textContent = "Restoring…";
  try {
    S = await api("/api/restore", "POST", {file: restoreCard.file, mode, settings: $("bk-settings").checked});
    const n = restoreCard.preview.devices;
    restoreOpen(null);
    render(true);
    bar();
    toast(`Backup restored: ${n} ${plural(n, "device", "devices")}`, I.check);
  } catch (err) {
    delete button.dataset.sure;
    button.disabled = false;
    button.textContent = "Restore";
    $("bk-err").textContent = err.fromScanner ? err.message : "ClarityNet doesn't answer. Check that it still runs, then try again.";
  }
}

async function downloadBackup(button) {
  button.disabled = true;
  try {
    const res = await fetch(BASE + "/api/backup", {headers: {"X-ClarityNet": "1"}, cache: "no-store"});
    if (res.status === 401) return signedOut();
    if (!res.ok) throw new Error("backup failed");
    saveFile(new Blob([await res.text()], {type: "application/json"}), "backup", "json", true);
  } catch (err) { toast("ClarityNet doesn't answer"); }
  finally { button.disabled = false; }
}

function backupAction(button) {
  const what = button.dataset.bk;
  if (what === "download") downloadBackup(button);
  else if (what === "choose") chooseBackup();
  else if (what === "cancel") restoreOpen(null);
  else if (what === "go") runRestore(button);
}

/* What "Gone after" waits for in fact: two missed scans when the scans are further apart than the choice. */
function goneNote(c) {
  return c.every * 2 > goneMin() * 60 ? `Waits ${c.every / 30} min: two scans` : "";
}

$("settings").addEventListener("submit", event => {
  const id = event.target.id;
  const send = {"pw-form": savePassword, "pl-form": savePlace, "mq-form": saveMqtt, "tk-form": makeToken, "fv-form": saveFamily, "ts-form": confirmTwoStep, "ts-off": turnOffTwoStep,
                "ts-ask": form => beginTwoStep(form.querySelector(".ts-go")), "mx-ask": form => makeMetricsToken(form.querySelector(".mx-go"))}[id];
  if (!send) return;
  event.preventDefault();
  send(event.target);
});
$("settings").addEventListener("input", event => {
  const id = event.target.id;
  if (id.startsWith("pl-")) {
    authSay(event.target, "");
    if (id === "pl-server" || id === "pl-topic") placeSubscribe();
    if ($("pl-said")) { $("pl-said").className = "pl-said"; $("pl-said").textContent = ""; }   // a result says nothing about the new values
    return;
  }
  if (id.startsWith("mq-")) {
    authSay(event.target, "");
    if ($("mq-said")) { $("mq-said").className = "pl-said"; $("mq-said").textContent = ""; }
    return;
  }
  if (["tk-name", "fv-again", "ts-code", "ts-pass", "tk-cur", "fv-cur", "ts-cur", "mx-cur"].includes(id)) return authSay(event.target, "");
  if (id === "fv-pass") { authSay(event.target, ""); authLength(event.target); $("fv-written").hidden = true; return; }
  if (id !== "pw-cur" && id !== "pw-new" && id !== "pw-again") return;
  authSay(event.target, "");
  if (id === "pw-new") { authLength(event.target); $("pw-written").hidden = true; }
});
$("settings").addEventListener("change", event => {     // Enter or leaving the box; a time once it is whole
  if (event.target.id === "pl-link") saveLink(event.target);
  else if (event.target.dataset.time) saveTime(event.target);
});
authClicks($("set-body"));                 // Show / Hide on the password boxes

/* Phones: a one-time tip to add ClarityNet to the home screen, with the steps for this phone's system. "Got it" (or
   installing it) answers it for good on this phone. Not in a saved report, nor once it runs from the home screen.
   Android Chrome over HTTPS offers its own Install dialog: the tip then has an Install button (installPrompt). */
const PHONE = /iPhone|iPad|iPod/.test(navigator.userAgent) || (/Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1) ? "ios"
  : /Android/.test(navigator.userAgent) ? "android" : "";
let installPrompt = null;
const fromHomeScreen = () => matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
const homeTipWanted = () => !SNAPSHOT && !!PHONE && !fromHomeScreen() && !(S && S.ingress) && keep.get("homescreen", "") !== "done";   // not in Home Assistant's app
function homeTip() {
  if (!homeTipWanted()) return null;
  const how = installPrompt ? "One tap, then it opens like an app"
    : PHONE === "ios" ? `Tap Share ${I.share} then Add to Home Screen`
    : `Tap the menu ${I.dots} then ${location.protocol === "https:" ? "Install app" : "Add to Home screen"}`;
  return {cls: "home-note", html: `<span class="wo-icon">${glyph(KINDS.phone[1], 18, 1.8)}</span>`
    + `<div><b>Add ClarityNet to your home screen${info("homescreen")}</b><small>${how}</small></div><div class="u-acts">`
    + (installPrompt ? '<button class="btn sm solid" type="button" data-home="install">Install</button>' : "")
    + '<button class="btn sm" type="button" data-home="done">Got it</button></div>'};
}
function homeTipDone() {
  keep.set("homescreen", "done");
  installPrompt = null;
  if (S) offerWatch();
}
addEventListener("beforeinstallprompt", event => {      // only while the tip may show: else the browser offers it itself
  if (!homeTipWanted()) return;
  event.preventDefault();
  installPrompt = event;
  if (S) offerWatch();
});
addEventListener("appinstalled", homeTipDone);

/* First run only: one button to keep watching (a scan every 5 minutes, and start at sign-in), so alerts and
   history keep working with the page closed. Asked once: "Turn on", "Not now" or choosing a background scan in
   Settings answers it for good, so it never comes back after someone turned scanning off on purpose.
   The same place shows an update notice first (updates.js), then the home screen tip: one notice at a time. */
function offerWatch() {
  const box = $("watch-offer"), note = !SNAPSHOT && !viewingPast() && (updateNotice() || homeTip());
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
  const home = event.target.closest("[data-home]");
  if (home && home.dataset.home === "done") return homeTipDone();
  if (home && installPrompt) {
    const asked = installPrompt;
    installPrompt = null;
    asked.prompt();
    const choice = await asked.userChoice.catch(() => ({}));
    return choice.outcome === "accepted" ? homeTipDone() : offerWatch();
  }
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
  if (copyBtn) return copy(copyBtn.dataset.copy, copyBtn.dataset.said);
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
    if (name === "goinet") return flashInternet();
    if (name === "metrics") { mxAsk = false; mxFrozen = ""; return change("/api/settings", {metrics: !cfg().metrics}, cfg().metrics ? "Prometheus metrics off" : "Prometheus metrics on"); }
    if (name === "quiet" || name === "quietbreak" || name === "summary") return calmSwitch(name);
    if (name === "theme") { setTheme(value, set); return renderSettings(); }
    if (name === "startup") return change("/api/startup", {on: !S.startup}, S.startup ? "ClarityNet won't start at sign-in" : "ClarityNet will start at sign-in");
    if (name === "quit") {
      if (!set.dataset.sure) return sure(set, "Click again to quit");
      return api("/api/quit", "POST", {}).catch(() => {}).finally(() => { closeSettings(); halted(); toast("ClarityNet stopped"); });
    }
    if (name === "makers") return $("get-makers").click();
  }
  const rule = event.target.closest("[data-rule]");
  if (rule) {
    const name = rule.dataset.rule, on = rule.getAttribute("aria-checked") !== "true", label = RULES.find(r => r[0] === name)[1];
    return change("/api/settings", {rules: {[name]: on}}, `${on ? "Alert on" : "No alert"}: ${label.charAt(0).toLowerCase() + label.slice(1)}`);
  }
  const prio = event.target.closest("[data-pick], [data-tk]");
  if (prio) {
    const seg = prio.parentElement, before = (seg.querySelector('[aria-pressed="true"]') || {dataset: {}}).dataset.pick;
    seg.querySelectorAll("button").forEach(b => b.setAttribute("aria-pressed", String(b === prio)));
    if (seg.dataset.field === "security" && before !== prio.dataset.pick) placeSecurity(before, prio.dataset.pick);
    if (seg.dataset.field === "tls" && before !== prio.dataset.pick) mqttTls(before, prio.dataset.pick);
    if (seg.dataset.field === "restore") $("bk-hint").textContent = RESTORE_HINT[prio.dataset.pick];
    return;
  }
  const tok = event.target.closest("[data-tok]");
  if (tok) return tokenAction(tok);
  const two = event.target.closest("[data-two]");
  if (two) return twoAction(two);
  const fam = event.target.closest("[data-fam]");
  if (fam) return familyAction(fam);
  const mx = event.target.closest("[data-mx]");
  if (mx) return metricsAction(mx);
  const mq = event.target.closest("[data-mq]");
  if (mq) return mqttAction(mq);
  const bk = event.target.closest("[data-bk]");
  if (bk) return backupAction(bk);
  const pl = event.target.closest("[data-pl]");
  if (pl) return placeAction(pl);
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
/* The internet check row, lit up: from the chip on the radar, and from the internet alert rule that needs it. */
function flashInternet() {
  const on = $("set-body").querySelector('[data-set="internet"][aria-pressed="true"]');
  if (!on) return;
  const row = on.closest(".set-row");
  row.scrollIntoView({block: "nearest"});
  row.classList.remove("flash");
  row.getBoundingClientRect();                               // so a second click plays it again
  row.classList.add("flash");
  row.addEventListener("animationend", () => row.classList.remove("flash"), {once: true});
  setTimeout(() => on.focus({preventScroll: true}), 80);
}
$("inet").addEventListener("click", () => { openSettings(); flashInternet(); });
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
