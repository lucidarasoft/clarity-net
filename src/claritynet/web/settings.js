/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- settings panel (the gear) ---------- */
let settingsOpen = false, beforeSettings = null;
/* Settings > Security (server mode): the password form, where the owner is signed in, access tokens and the activity
   log (all fetched when Settings opens). tokenForm: the "New token" form is open; tokenMade: {name, token} just made. */
let sessionRows = null, sessionsAll = false, pwOpen = false, securityFrozen = "";
let tokenRows = null, tokenForm = false, tokenMade = null, activity = null, activityMore = false;
/* Family view and two-step sign-in (security.js part below): famForm: the family password form is open ("on" or "change");
   famMade: the password just set, shown once to share; twoSetup: {secret, uri} while the QR code shows; twoCodes: the
   recovery codes, shown once; twoOff: the "Turn off" form (it asks for the password); twoAsk: the password before the QR code. */
let famForm = "", famMade = "", twoSetup = null, twoCodes = null, twoOff = false, twoAsk = false;
const SESSIONS_SHOWN = 5;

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

/* Home Assistant's panel signs the owner in by itself: the password, for ClarityNet's own address, may not be set yet. */
const noPassword = () => !!S.ingress && S.password === false;
/* A change that lets someone in (a new token, a family password, two-step on) asks for the owner's password again, so
   nobody can do it on a device left signed in. In that panel with no password yet there is none to ask (nor does the server). */
const againHTML = id => noPassword() ? "" : authPassword(id, `Your password${info("again")}`, "current-password");
const againSent = id => $(id) ? {current: $(id).value} : {};
function againMissing(id) {
  const field = $(id);
  if (!field || field.value) return false;
  authSay(field, "Type your password.");
  field.focus();
  return true;
}
/* A refused change: about the password (or a wait after wrong ones) under its box, anything else under `other`. */
function againSay(answer, id, other, go) {
  const field = (answer.field === "current" || answer.wait) && $(id) ? $(id) : other;
  if (answer.wait) return authWait(field, go, answer.wait, "throttle");
  authSay(field, answer.error);
  field.focus();
}
/* Security: the password (Change opens a form in place), every signed-in device (this one first), access tokens and
   the activity log. While a form is open (or a new token shows) the section is not redrawn, so what is typed, shown and
   said in it stays. */
const securityBusy = () => pwOpen || tokenForm || !!tokenMade || !!famForm || !!famMade || !!twoSetup || !!twoCodes || twoOff || twoAsk;
function securityBody() {
  if (securityBusy() && securityFrozen) return securityFrozen;
  const rows = sessionRows || [], shown = sessionsAll ? rows : rows.slice(0, SESSIONS_SHOWN), more = rows.length - shown.length;
  const unset = noPassword();
  const html = setRow("Password", unset ? "hapassword" : "security", pwOpen ? "" : `<button class="btn sm" type="button" data-sec="change">${unset ? "Set" : "Change"}</button>`,
                      unset ? (pwOpen ? "For ClarityNet's own address" : "Not set. Needed only outside Home Assistant")
                      : pwOpen ? "Type your current password, then the new one" : "Changing it signs out other devices")
    + (pwOpen ? passwordForm() : "")
    + twoStepBlock() + familyBlock()
    + setRow("Signed in", "sessions", "", sessionRows ? `${rows.length} ${plural(rows.length, "device", "devices")}` : "Looking…", "ss-head")
    + (shown.length ? `<ul class="ss-list">${shown.map(sessionRow).join("")}</ul>` : "")
    + (more > 0 ? `<button class="btn sm ss-more" type="button" data-sec="more">Show ${more} more</button>` : "")
    + (rows.length > 1 ? '<div class="ss-acts"><button class="btn sm" type="button" data-sec="others">Sign out everywhere else</button></div>' : "")
    + tokensBlock() + activityBlock();
  return securityBusy() ? (securityFrozen = html) : html;
}

/* ---------- access tokens: other programs read ClarityNet without the password ---------- */
const RIGHTS = [["read", "Read only"], ["change", "Read and change"]];
const TOKEN_DAYS = [[30, "30 days"], [90, "90 days"], [365, "1 year"], [0, "Never"]];
const fullDay = at => new Date(at * 1000).toLocaleDateString([], {day: "numeric", month: "short", year: "numeric"});

function tokensBlock() {
  const rows = tokenRows || [], busy = tokenForm || tokenMade;
  return setRow("Access tokens", "tokens", busy ? "" : '<button class="btn sm" type="button" data-tok="new">New token</button>',
                !tokenRows ? "Looking…" : rows.length ? `${rows.length} ${plural(rows.length, "token", "tokens")}` : "For Home Assistant or your own scripts", "ss-head tk-head")
    + (tokenMade && !tokenMade.metrics ? tokenMadeHTML() : tokenForm ? tokenFormHTML() : "")
    + (rows.length ? `<ul class="ss-list">${rows.map(tokenRow).join("")}</ul>` : "");
}

function tokenRow(t) {
  const ended = t.ends && t.ends <= nowS(), rights = RIGHTS.find(([v]) => v === t.rights)[1];
  const ends = !t.ends ? "Never ends" : (ended ? "Ended " : "Ends ") + fullDay(t.ends);
  return `<li class="ss-row tk-row${ended ? " ended" : ""}"><span class="ss-ico">${I.code}</span>
    <div><b><span>${esc(t.name)}</span></b><small>${rights} · ${ends} · ${t.used ? "Used " + ago(t.used) : "Not used yet"}</small></div>
    <button class="btn sm" type="button" data-tok="remove" data-id="${esc(t.id)}" aria-label="Remove ${esc(t.name)}">Remove</button></li>`;
}

const tokenSeg = (name, label, options, current) => `<div class="seg pl-prio" role="group" aria-label="${label}">${options.map(([value, text]) =>
  `<button type="button" data-tk="${name}" data-value="${value}" aria-pressed="${value === current}">${text}</button>`).join("")}</div>`;
function tokenFormHTML() {
  return `<form class="pl-form tk-form" id="tk-form" novalidate aria-label="New access token">
    <label class="a-label" for="tk-name">Name</label>
    <div class="a-field"><input id="tk-name" class="pl-plain" type="text" maxlength="40" placeholder="Home Assistant" autocomplete="off" spellcheck="false" aria-describedby="tk-name-err"></div>
    <p class="a-err" id="tk-name-err" aria-live="polite"></p>
    <p class="a-label">It can${info("tokenrights")}</p>${tokenSeg("rights", "It can", RIGHTS, "read")}
    <p class="a-label">Ends</p>${tokenSeg("days", "Ends", TOKEN_DAYS, 365)}
    ${againHTML("tk-cur")}
    <div class="pw-acts"><button class="btn sm" type="button" data-tok="cancel">Cancel</button><button class="btn sm solid tk-go" type="submit">Make token</button></div>
  </form>`;
}

/* The new token, this one time: a code box with Copy, and how a program sends it (Prometheus: its own words). */
function tokenMadeHTML() {
  const how = tokenMade.metrics ? 'Prometheus sends it as a bearer token. The <a href="https://github.com/lucidarasoft/clarity-net/blob/main/docs/api.md#prometheus-metrics" target="_blank" rel="noopener">API guide</a> has a scrape job to copy.'
    : `Your program sends it in the header <code>Authorization: Bearer</code> and the token.${info("tokenhow")}`;
  return `<div class="pl-form tk-made" role="group" aria-label="New token for ${esc(tokenMade.name)}">
    <div class="pl-head"><span class="pl-ico">${I.check}</span><b>${esc(tokenMade.name)}</b></div>
    <p class="tk-warn">${I.alert}<span>Copy it now. You won't see it again.</span></p>
    <div class="tk-code"><code id="tk-code">${esc(tokenMade.token)}</code>
      <button class="btn sm" type="button" data-copy="${esc(tokenMade.token)}" data-said="the token" aria-label="Copy the token">${I.copy}Copy</button></div>
    <small class="tk-how">${how}</small>
    <div class="pw-acts"><button class="btn sm solid" type="button" ${tokenMade.metrics ? 'data-mx="done"' : 'data-tok="done"'}>Done</button></div>
  </div>`;
}

function tokenOpen(open) {
  tokenForm = open;
  tokenMade = null;
  securityFrozen = "";
  renderSettings();
  const to = open ? $("tk-name") : $("set-body").querySelector('[data-tok="new"]');
  if (to) { to.closest(".pl-form, .set-row").scrollIntoView({block: "nearest", behavior: calm ? "auto" : "smooth"}); to.focus({preventScroll: true}); }
}

async function makeToken(form) {
  const name = $("tk-name"), go = form.querySelector(".tk-go");
  if (go.disabled) return;
  if (!name.value.trim()) { authSay(name, "Give the token a name, like Home Assistant."); return name.focus(); }
  if (againMissing("tk-cur")) return;
  const pick = what => form.querySelector(`[data-tk="${what}"][aria-pressed="true"]`).dataset.value;
  authBusy(go, "Making…");
  const answer = await authPost("/api/tokens/new", {name: name.value.trim(), rights: pick("rights"), days: +pick("days"), ...againSent("tk-cur")});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (!answer.ok) return againSay(answer, "tk-cur", name, go);
  tokenRows = answer.body.tokens;
  tokenForm = false;
  tokenMade = {name: tokenRows.find(t => t.id === answer.body.id).name, token: answer.body.token};
  securityFrozen = "";
  renderSettings();
  const copyBtn = $("set-body").querySelector(".tk-code [data-copy]");
  if (copyBtn) { copyBtn.closest(".tk-made").scrollIntoView({block: "nearest", behavior: calm ? "auto" : "smooth"}); copyBtn.focus({preventScroll: true}); }
  loadActivity();
}

async function removeToken(button) {
  if (!button.dataset.sure) return sure(button, "Click again to remove");
  const row = (tokenRows || []).find(t => t.id === button.dataset.id);
  try {
    tokenRows = (await api("/api/tokens/remove", "POST", {id: button.dataset.id})).tokens;
    renderSettings();
    toast(`Removed ${row ? row.name : "the token"}. It works no more`, I.check);
    const next = $("set-body").querySelector('[data-tok="remove"]') || $("set-body").querySelector('[data-tok="new"]');
    if (next) next.focus({preventScroll: true});
    loadActivity();
  } catch (err) { toast(err.fromScanner ? err.message : "ClarityNet doesn't answer"); }
}

function tokenAction(button) {
  const what = button.dataset.tok;
  if (what === "new") tokenOpen(true);
  else if (what === "cancel" || what === "done") tokenOpen(false);
  else if (what === "remove") removeToken(button);
}

/* ---------- integrations (server mode): Prometheus reads /metrics with a read-only access token ---------- */
/* Where Prometheus finds it: this page's address, or the server's own on the network when this page runs on it (or
   inside Home Assistant's panel, whose address is Home Assistant's). */
const pageElsewhere = () => !!S.ingress || /^(localhost|127\.|\[::1\])/.test(location.host);
function metricsAddress() {
  const there = (S.addresses || [])[0];
  return (pageElsewhere() && there ? there.replace(/\/+$/, "") : location.origin) + "/metrics";
}

function integrationsBody() {
  return mqttRows() + metricsRows();
}

/* "Make a token" asks for the password first (mxAsk); while that form is open the rows are not redrawn. */
let mxAsk = false, mxFrozen = "";
function metricsRows() {
  if (mxAsk && mxFrozen) return mxFrozen;
  const on = !!cfg().metrics, url = metricsAddress(), made = (tokenRows || []).filter(t => t.name.startsWith("Prometheus"));
  const last = made[0], note = !made.length ? "Read only, for Prometheus"
    : `${last.name} · ${last.used ? "Used " + ago(last.used) : "Not used yet"}`;
  const html = setRow("Prometheus metrics", "metrics", setSwitch("metrics", on, "Prometheus metrics"), on ? "Counts and answer times at /metrics" : "Off")
    + (on ? `<div class="set-path mx-url"><span title="${esc(url)}">${esc(url)}</span>`
      + `<button class="copy" type="button" data-copy="${esc(url)}" data-said="the address" aria-label="Copy the scrape address" title="Copy">${I.copy}</button></div>`
      + (tokenMade && tokenMade.metrics ? tokenMadeHTML() : mxAsk ? metricsAskHTML()
        : setRow("Access token", "", '<button class="btn sm" type="button" data-mx="token">Make a token</button>', tokenRows ? note : "Looking…")) : "");
  return mxAsk ? (mxFrozen = html) : html;
}

function metricsAskHTML() {
  return `<form class="pw-form mx-ask" id="mx-ask" novalidate aria-label="Make a token for Prometheus">
    ${againHTML("mx-cur")}
    <div class="pw-acts"><button class="btn sm" type="button" data-mx="cancel">Cancel</button><button class="btn sm solid mx-go" type="submit">Make token</button></div>
  </form>`;
}

function mxShow(ask, to) {
  mxAsk = ask;
  mxFrozen = "";
  renderSettings();
  const el = to && $("set-body").querySelector(to);
  if (el) { el.closest(".pw-form, .set-row").scrollIntoView({block: "nearest", behavior: calm ? "auto" : "smooth"}); el.focus({preventScroll: true}); }
}

async function metricsAction(button) {
  const what = button.dataset.mx;
  if (what === "done") {
    tokenMade = null;
    securityFrozen = "";
    renderSettings();
    const to = $("set-body").querySelector('[data-mx="token"]');
    return to && to.focus({preventScroll: true});
  }
  if (what === "cancel") return mxShow(false, '[data-mx="token"]');
  if (!noPassword()) return mxShow(true, "#mx-cur");
  makeMetricsToken(button);
}

/* A read-only token named Prometheus (Prometheus 2 ...), shown once. `go`: the button that waits; the password box, if any, is in its form. */
async function makeMetricsToken(go) {
  if (go.disabled || againMissing("mx-cur")) return;
  const taken = new Set((tokenRows || []).map(t => t.name));
  let name = "Prometheus";
  for (let n = 2; taken.has(name); n++) name = `Prometheus ${n}`;
  authBusy(go, "Making…");
  const answer = await authPost("/api/tokens/new", {name, rights: "read", days: 365, ...againSent("mx-cur")});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (!answer.ok) return $("mx-cur") ? againSay(answer, "mx-cur", $("mx-cur"), go) : toast(answer.error);
  tokenRows = answer.body.tokens;
  tokenForm = false;
  tokenMade = {name, token: answer.body.token, metrics: true};
  mxAsk = false;
  mxFrozen = "";
  securityFrozen = "";
  renderSettings();
  const copyBtn = $("set-body").querySelector(".tk-code [data-copy]");
  if (copyBtn) { copyBtn.closest(".tk-made").scrollIntoView({block: "nearest", behavior: calm ? "auto" : "smooth"}); copyBtn.focus({preventScroll: true}); }
  loadActivity();
}

/* ---------- Home Assistant (MQTT): watched devices as home or away, by MQTT discovery ----------
   Not set up or off: "Set up" opens the form (filled with what is saved). Save turns it on. On: the row says how the
   connection is, and Change opens the form, which also holds Turn off (it asks twice: Home Assistant then removes the
   entities). While the form is open the rows are not redrawn, so what is typed stays. */
const MQTT_PORT = {plain: 1883, tls: 8883};
let mqForm = false, mqFrozen = "";
const mqttIcon = () => `<span class="pl-ico">${glyph(`<path d="M4 11.5L12 4.5l8 7M6.5 9.5v10h11v-10"/><circle cx="12" cy="14.5" r="1.6" fill="currentColor" stroke="none"/>`, 18, 1.7)}</span>`;

function mqttNote(m) {
  const watched = (S.devices || []).filter(d => d.watch && d.mac).length, st = m.status || {};
  if (!m.on) return m.host ? "Off" : "Watched devices as home or away";
  if (st.state === "error") return `<span class="mq-bad">${esc(st.text)}</span>`;
  if (st.state !== "connected") return "Connecting…";
  return `Connected · ${watched ? `${watched} watched ${plural(watched, "device", "devices")}` : "Watch a device to add it"}`;
}

function mqttRows() {
  const m = S.mqtt;
  if (!m) return "";
  if (mqForm && mqFrozen) return mqFrozen;
  const html = setRow("Home Assistant (MQTT)", "mqtt", mqForm ? "" : `<button class="btn sm" type="button" data-mq="open">${m.on ? "Change" : "Set up"}</button>`, mqttNote(m), "mq-head")
    + (mqForm ? mqttFormHTML(m) : "");
  return mqForm ? (mqFrozen = html) : html;
}

function mqttFormHTML(m) {
  const tls = m.tls ? "tls" : "plain";
  return `<form class="pl-form mq-form" id="mq-form" novalidate aria-label="Home Assistant (MQTT)">
    <div class="pl-head">${mqttIcon()}<b>MQTT broker</b><span class="pl-howto">How to set it up${info("mqtthow")}</span></div>
    ${placeField("mq-host", "Broker", m.host, {placeholder: "192.168.1.10", max: 253})}
    ${placeSeg("tls", "Connection", "mqtttls", [["plain", "Plain"], ["tls", "TLS"]], tls)}
    ${placeField("mq-port", "Port", m.port, {type: "number", max: 5})}
    ${placeField("mq-user", "User", m.user, {placeholder: "A Home Assistant user", max: 100})}
    ${placeField("mq-password", "Password", "", {secret: true, max: 200, placeholder: m.password ? "Saved. Leave empty to keep it" : ""})}
    ${placeField("mq-prefix", "Discovery prefix", m.prefix, {placeholder: "homeassistant", max: 64, tip: "mqttprefix"})}
    <div class="pl-test"><button class="btn sm" type="button" data-mq="test">Test connection</button><p class="pl-said" id="mq-said" aria-live="polite"></p></div>
    <div class="pw-acts">${m.on ? '<button class="btn sm warn" type="button" data-mq="off">Turn off</button>' : ""}
      <button class="btn sm" type="button" data-mq="cancel">Cancel</button><button class="btn sm solid mq-go" type="submit">${m.on ? "Save" : "Save and turn on"}</button></div>
  </form>`;
}

function mqttOpen(open) {
  mqForm = open;
  mqFrozen = "";
  renderSettings();
  const to = open ? $("mq-host") : $("set-body").querySelector('[data-mq="open"]');
  if (!to) return;
  to.closest(".pl-form, .set-row").scrollIntoView({block: "nearest", behavior: calm ? "auto" : "smooth"});
  if (!open || finePointer) to.focus({preventScroll: true});
}

/* What the form holds, as /api/integrations takes it: the password only when typed (the page never has the saved one). */
function mqttData(form) {
  const data = {host: $("mq-host").value.trim(), port: Number($("mq-port").value.trim() || 0), user: $("mq-user").value.trim(),
                tls: form.querySelector('[data-field="tls"] [aria-pressed="true"]').dataset.pick === "tls", prefix: $("mq-prefix").value.trim()};
  if ($("mq-password").value) data.password = $("mq-password").value;
  if (!data.user) data.password = "";
  return data;
}

/* A problem the page can see at once (the server checks again): [box, message], or null. */
function mqttProblem() {
  if (!$("mq-host").value.trim()) return [$("mq-host"), "Type the broker's name or address, like 192.168.1.10."];
  const port = Number($("mq-port").value.trim());
  if (!Number.isInteger(port) || port < 1 || port > 65535) return [$("mq-port"), "Pick a port from 1 to 65535. Brokers use 1883, or 8883 with TLS."];
  if ($("mq-password").value && !$("mq-user").value.trim()) return [$("mq-user"), "Type the user that goes with this password."];
  return null;
}

/* A new connection choice brings its usual port, unless another port was typed. */
function mqttTls(before, after) {
  const port = $("mq-port");
  if (port && (!port.value.trim() || +port.value === MQTT_PORT[before])) port.value = MQTT_PORT[after];
}

async function mqttPost(data, button) {
  button.disabled = true;
  try {
    const answer = await authPost("/api/integrations", data);
    if (answer.status === 401) { signedOut(); return null; }
    if (answer.ok) return answer.body;
    const box = answer.field && $("mq-" + answer.field);
    if (box) { authSay(box, answer.error); box.focus(); } else toast(answer.error || "That could not be saved");
  } finally { if (button.isConnected) button.disabled = false; }
  return null;
}

async function testMqtt(button) {
  const said = $("mq-said"), problem = mqttProblem();
  if (problem) { authSay(...problem); return problem[0].focus(); }
  said.className = "pl-said busy";
  said.innerHTML = `<span class="u-spin" aria-hidden="true"></span>Connecting…`;
  const answer = await mqttPost({action: "test", mqtt: mqttData($("mq-form"))}, button);
  if (!said.isConnected) return;
  if (!answer) { said.className = "pl-said"; said.textContent = ""; return; }
  said.className = "pl-said " + (answer.ok ? "ok" : "bad");
  said.innerHTML = (answer.ok ? I.check : I.alert) + `<span>${esc(answer.ok ? "Connected. Save to send your watched devices." : answer.text)}</span>`;
}

async function saveMqtt(form) {
  const go = form.querySelector(".mq-go"), problem = mqttProblem();
  if (go.disabled) return;
  if (problem) { authSay(...problem); return problem[0].focus(); }
  const was = !!S.mqtt.on, answer = await mqttPost({action: "save", mqtt: Object.assign(mqttData(form), {on: true})}, go);
  if (!answer) return;
  S = answer;
  mqttOpen(false);
  render(true);
  toast(was ? "Saved" : "Home Assistant (MQTT) on. Watched devices show up there", I.check);
  loadActivity();
}

async function mqttAction(button) {
  const what = button.dataset.mq;
  if (what === "open" || what === "cancel") return mqttOpen(what === "open");
  if (what === "test") return testMqtt(button);
  if (what !== "off") return;
  if (!button.dataset.sure) return sure(button, "Click again to turn off");
  const answer = await mqttPost({action: "save", mqtt: {on: false}}, button);
  if (!answer) return;
  S = answer;
  mqttOpen(false);
  render(true);
  toast("Home Assistant (MQTT) off. Its entities are removed", I.check);
  loadActivity();
}

/* ---------- activity: sign-ins and security changes, 20 at a time ---------- */
const WHO_DID = e => e.who && e.who.startsWith("token ") ? "Token " + e.who.slice(6) : e.who === "command line" ? "On the server" : e.who === "family" ? "Family" : "";
const SEC_SAY = {
  setup: e => e.who === "command line" ? "Password set from a file at start" : `Set up the password on ${e.device}`,
  signin: e => `${e.who === "family" ? "Family signed in" : "Signed in"} on ${e.device}`,
  failed: () => "Wrong password",
  code: () => "Wrong setup code",
  lockout: () => "Too many wrong tries: sign-in paused",
  token_failed: () => "Wrong access token",
  code_failed: () => "Wrong two-step code",
  recovery_used: () => "Used a recovery code",
  two_step_on: () => "Turned on two-step sign-in",
  two_step_off: e => e.who === "command line" ? "Two-step sign-in turned off on the server" : "Turned off two-step sign-in",
  viewer_on: () => "Turned on family view",
  viewer_changed: () => "Changed the family password",
  viewer_off: () => "Turned off family view",
  signout: e => `${e.who === "family" ? "Family signed out" : "Signed out"} on ${e.device}`,
  ended: e => `Signed out ${e.what || "a device"}`,
  others: () => "Signed out every other device",
  password: () => "Changed the password",
  password_reset: () => "Password set on the server",
  token_new: e => `Made access token ${e.what}`,
  token_removed: e => `Removed access token ${e.what}`,
  place_added: e => `Added alert place ${e.what}`,
  place_changed: e => `Changed alert place ${e.what}`,
  place_removed: e => `Removed alert place ${e.what}`,
  backup: () => "Downloaded a backup",
  restore: e => e.what === "replace" ? "Restored a backup in place of everything" : "Restored a backup, added to what was here",
  alert_known: e => `Marked ${e.what || "a device"} known from an alert`,
  mqtt: e => e.what === "off" ? "Turned off Home Assistant (MQTT)" : "Changed Home Assistant (MQTT)",
  action_failed: () => "Old or wrong alert button",
};
const BAD_EVENTS = ["failed", "code", "lockout", "token_failed", "code_failed", "action_failed"];
function secIcon(e) {
  if (BAD_EVENTS.includes(e.event)) return I.alert;
  if (e.event.startsWith("token")) return I.code;
  if (e.event.startsWith("viewer")) return I.eye;
  if (e.event.startsWith("place") || e.event === "alert_known") return I.bellSm;
  if (e.event === "mqtt") return I.code;
  if (e.event === "backup" || e.event === "restore") return I.download;
  if (["signin", "signout", "setup"].includes(e.event) && e.device) return sessionIcon(e.device);
  return I.shield;
}

function activityRow(e) {
  const say = (SEC_SAY[e.event] || (() => e.event.replace(/_/g, " ")))(e);
  const count = e.count > 1 ? `<em class="sl-count">${e.count} times</em>` : "";
  const facts = [e.address, WHO_DID(e), ago(e.at)].filter(Boolean).join(" · ");
  return `<li class="ss-row sl-row${BAD_EVENTS.includes(e.event) ? " bad" : ""}"><span class="ss-ico">${secIcon(e)}</span>
    <div><b><span>${esc(say)}</span>${count}</b><small title="${esc(stamp(e.at))}">${esc(facts)}</small></div></li>`;
}

function activityBlock() {
  const rows = activity || [];
  return setRow("Activity", "securitylog", "", !activity ? "Looking…" : rows.length ? "Newest first" : "Nothing yet", "ss-head")
    + (rows.length ? `<ul class="ss-list sl-list">${rows.map(activityRow).join("")}</ul>` : "")
    + (activityMore ? '<button class="btn sm ss-more" type="button" data-sec="older">Show more</button>' : "");
}

/* The newest 20 again (after a change), or `older`: the next 20 under the ones shown. */
async function loadActivity(older) {
  try {
    const last = older && activity && activity.length ? {before: activity[activity.length - 1].at} : {};
    const page = await api("/api/security-log", "POST", last);
    activity = older ? [...(activity || []), ...page.entries] : page.entries;
    activityMore = page.more;
    renderSettings();
  } catch (err) { /* signed out: the sign-in card shows; offline: the list waits for the next opening */ }
}

const sessionIcon = device => glyph(KINDS[/Android|iPhone|iPad/.test(device) ? "phone" : "computer"][1], 18);
function sessionRow(r) {
  return `<li class="ss-row${r.current ? " me" : ""}"><span class="ss-ico">${sessionIcon(r.device)}</span>
    <div><b><span>${esc(r.device)}</span>${r.current ? '<em class="ss-this">This device</em>' : r.role === "viewer" ? '<em class="ss-this ss-fam">Family</em>' : ""}</b>
      <small>${esc(r.address || "Address unknown")} · ${r.current ? "Now" : "Last used " + ago(r.last)}</small></div>
    <button class="btn sm" type="button" data-end="${esc(r.id)}"${r.current ? ' data-me="1"' : ""} aria-label="Sign out ${esc(r.device)}${r.current ? " (this device)" : ""}">Sign out</button></li>`;
}

/* The same password boxes and rules as setup (signin.js). The hidden user name lets password managers update it. */
function passwordForm() {
  return `<form class="pw-form" id="pw-form" novalidate aria-label="Change password">
    <input class="sr" type="text" name="username" value="owner" autocomplete="username" tabindex="-1" aria-hidden="true">
    ${noPassword() ? "" : authPassword("pw-cur", `Current password${info("forgot")}`, "current-password")}
    ${authPassword("pw-new", "New password", "new-password", true)}
    ${authPassword("pw-again", "New password again", "new-password")}
    <div class="a-suggest"><button class="a-link" type="button" data-sec="suggest">Suggest a passphrase</button>${info("passphrase")}</div>
    <p class="a-note" id="pw-written" hidden aria-live="polite">Write it down or save it in your password manager before you save.</p>
    <div class="pw-acts"><button class="btn sm" type="button" data-sec="cancel">Cancel</button><button class="btn sm solid pw-go" type="submit">Save password</button></div>
  </form>`;
}

/* ---------- two-step sign-in: a code from an authenticator app after the password ---------- */
const groupKey = key => key.replace(/(.{4})/g, "$1 ").trim();     // JBSW Y3DP ...: easier to type by hand
function twoStepBlock() {
  const t = S.two_step || {on: false, left: 0}, busy = twoSetup || twoCodes || twoOff || twoAsk;
  const left = t.left <= 2 ? `<b class="ts-low">${t.left} recovery ${plural(t.left, "code", "codes")} left</b>` : `${t.left} recovery codes left`;
  const note = twoCodes ? "On" : t.on ? `On · ${left}${info("recovery")}` : twoSetup ? "Scan the code, then type what your app shows" : twoAsk ? "Type your password to go on" : "A code from an app after your password";
  const button = busy ? "" : t.on ? '<button class="btn sm" type="button" data-two="off">Turn off</button>' : '<button class="btn sm" type="button" data-two="begin">Turn on</button>';
  return setRow("Two-step sign-in", "twostep", button, note, "ts-head")
    + (twoCodes ? recoveryHTML() : twoSetup ? twoSetupHTML() : twoOff ? twoOffHTML() : twoAsk ? twoAskHTML() : "");
}

function twoSetupHTML() {
  return `<form class="pl-form ts-form" id="ts-form" novalidate aria-label="Turn on two-step sign-in">
    <div class="ts-scan"><div class="pl-qr">${qrSVG(twoSetup.uri, "QR code for your authenticator app")}</div>
      <div class="pl-how"><b>1. Scan it with your app</b><small>Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden or Aegis.</small></div></div>
    <p class="a-label ts-or">Or type this key${info("twokey")}</p>
    <div class="tk-code ts-key"><code>${esc(groupKey(twoSetup.secret))}</code>
      <button class="btn sm" type="button" data-copy="${esc(twoSetup.secret)}" data-said="the key" aria-label="Copy the key">${I.copy}Copy</button></div>
    <label class="a-label" for="ts-code">2. Type the 6-digit code it shows</label>
    <div class="a-field"><input id="ts-code" class="a-code ts-code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="123456" spellcheck="false" aria-describedby="ts-code-err"></div>
    <p class="a-err" id="ts-code-err" aria-live="polite"></p>
    <div class="pw-acts"><button class="btn sm" type="button" data-two="cancel">Cancel</button><button class="btn sm solid ts-go" type="submit">Turn on</button></div>
  </form>`;
}

/* The recovery codes, this one time: Copy, Download as text, then Done. */
function recoveryHTML() {
  return `<div class="pl-form tk-made rc-made" role="group" aria-label="Recovery codes">
    <div class="pl-head"><span class="pl-ico">${I.check}</span><b>Two-step sign-in is on</b></div>
    <p class="tk-warn">${I.alert}<span>Save these recovery codes now. You won't see them again.</span>${info("recovery")}</p>
    <ol class="rc-list">${twoCodes.map(code => `<li><code>${esc(code)}</code></li>`).join("")}</ol>
    <div class="pw-acts rc-acts"><button class="btn sm" type="button" data-copy="${esc(twoCodes.join("\n"))}" data-said="the recovery codes">${I.copy}Copy</button>
      <button class="btn sm" type="button" data-two="download">${I.download}Download as text</button><span class="rc-gap"></span>
      <button class="btn sm solid" type="button" data-two="done">Done</button></div>
  </div>`;
}

function twoOffHTML() {
  return `<form class="pw-form ts-off" id="ts-off" novalidate aria-label="Turn off two-step sign-in">
    <input class="sr" type="text" name="username" value="owner" autocomplete="username" tabindex="-1" aria-hidden="true">
    ${authPassword("ts-pass", "Your password", "current-password")}
    <div class="pw-acts"><button class="btn sm" type="button" data-two="cancel">Cancel</button><button class="btn sm warn ts-go" type="submit">Turn off</button></div>
  </form>`;
}

function twoAskHTML() {
  return `<form class="pw-form ts-ask" id="ts-ask" novalidate aria-label="Turn on two-step sign-in">
    ${againHTML("ts-cur")}
    <div class="pw-acts"><button class="btn sm" type="button" data-two="cancel">Cancel</button><button class="btn sm solid ts-go" type="submit">Next</button></div>
  </form>`;
}

/* Open or close one of the cards; `to` gets the focus afterwards. */
function twoShow(changes, to) {
  if ("setup" in changes) twoSetup = changes.setup;
  if ("codes" in changes) twoCodes = changes.codes;
  if ("off" in changes) twoOff = changes.off;
  if ("ask" in changes) twoAsk = changes.ask;
  securityFrozen = "";
  renderSettings();
  const el = to && $("set-body").querySelector(to);
  if (el) { el.closest(".pl-form, .pw-form, .set-row").scrollIntoView({block: "nearest", behavior: calm ? "auto" : "smooth"}); el.focus({preventScroll: true}); }
}

async function twoAction(button) {
  const what = button.dataset.two;
  if (what === "begin") return noPassword() ? beginTwoStep(button) : twoShow({ask: true}, "#ts-cur");
  if (what === "off") return twoShow({off: true}, "#ts-pass");
  if (what === "cancel") return twoShow({setup: null, off: false, ask: false}, '[data-two="begin"], [data-two="off"]');
  if (what === "download") {
    const text = ["ClarityNet recovery codes", `For ${homeAddress()}`, `Made ${new Date().toLocaleString()}`, "",
      "Each code signs you in once, in place of a code from your app.", "", ...twoCodes.map((code, i) => `${i + 1}. ${code}`), ""].join("\r\n");
    return saveFile(new Blob([text], {type: "text/plain"}), "recovery-codes", "txt", true);
  }
  if (what === "done") return twoShow({codes: null}, '[data-two="off"]');
}

/* The secret and its QR code (after the password, when there is one). `go`: the button that waits. */
async function beginTwoStep(go) {
  if (go.disabled || againMissing("ts-cur")) return;
  authBusy(go, "Starting…");
  const answer = await authPost("/api/two-step", {action: "begin", ...againSent("ts-cur")});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (!answer.ok) return $("ts-cur") ? againSay(answer, "ts-cur", $("ts-cur"), go) : toast(answer.error);
  twoShow({setup: answer.body, ask: false}, "#ts-code");
}

async function confirmTwoStep(form) {
  const field = $("ts-code"), go = form.querySelector(".ts-go"), code = field.value.replace(/\s/g, "");
  if (go.disabled) return;
  if (!/^\d{6}$/.test(code)) { authSay(field, "Type the 6 digits your app shows."); return field.focus(); }
  authBusy(go, "Checking…");
  const answer = await authPost("/api/two-step", {action: "confirm", code});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (!answer.ok) {
    if (answer.wait) return authWait(field, go, answer.wait, "throttle");
    authSay(field, answer.error);
    field.focus();
    return field.select();
  }
  S.two_step = {on: true, left: answer.body.recovery.length};      // the next state says the same
  twoShow({setup: null, codes: answer.body.recovery}, '.rc-made [data-copy]');
  toast("Two-step sign-in is on", I.check);
  loadActivity();
}

async function turnOffTwoStep(form) {
  const pass = $("ts-pass"), go = form.querySelector(".ts-go");
  if (go.disabled) return;
  if (!pass.value) { authSay(pass, "Type your password."); return pass.focus(); }
  authBusy(go, "Turning off…");
  const answer = await authPost("/api/two-step", {action: "off", password: pass.value});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (!answer.ok) {
    if (answer.wait) return authWait(pass, go, answer.wait, "throttle");
    authSay(pass, answer.error);
    return pass.focus();
  }
  S.two_step = {on: false, left: 0};
  twoShow({off: false}, '[data-two="begin"]');
  toast("Two-step sign-in is off", I.check);
  loadActivity();
}

/* ---------- family view: a second password that can look, not change ---------- */
/* Where family members open the dashboard: this page's address, or the server's own on the network when this page
   runs on the server itself (or in Home Assistant's panel). */
function homeAddress() {
  const there = (S.addresses || [])[0];
  return (pageElsewhere() && there ? there : location.origin).replace(/\/+$/, "");
}

function familyBlock() {
  const on = !!S.family, busy = famForm || famMade, signed = (sessionRows || []).filter(r => r.role === "viewer").length;
  const note = famMade ? "On" : famForm ? (on ? "A new one signs your family out" : "Your family signs in with this password")
    : on ? (sessionRows ? `On · ${signed ? `${signed} family ${plural(signed, "device", "devices")} signed in` : "Nobody signed in yet"}` : "On") : "Off";
  const buttons = busy ? "" : on ? '<span class="fv-acts"><button class="btn sm" type="button" data-fam="change">New password</button>'
    + '<button class="btn sm" type="button" data-fam="off">Turn off</button></span>' : '<button class="btn sm" type="button" data-fam="on">Turn on</button>';
  return setRow("Family view", "family", buttons, note, "fv-head") + (famMade ? familyShareHTML() : famForm ? familyFormHTML() : "");
}

function familyFormHTML() {
  return `<form class="pw-form fv-form" id="fv-form" novalidate aria-label="${famForm === "on" ? "Turn on family view" : "New family password"}">
    <input class="sr" type="text" name="username" value="family" autocomplete="username" tabindex="-1" aria-hidden="true">
    ${authPassword("fv-pass", "Family password", "new-password", true)}
    ${authPassword("fv-again", "Family password again", "new-password")}
    <div class="a-suggest"><button class="a-link" type="button" data-fam="suggest">Suggest a passphrase</button>${info("passphrase")}</div>
    <p class="a-note" id="fv-written" hidden aria-live="polite">You can copy it to share on the next step.</p>
    ${againHTML("fv-cur")}
    <div class="pw-acts"><button class="btn sm" type="button" data-fam="cancel">Cancel</button><button class="btn sm solid fv-go" type="submit">${famForm === "on" ? "Turn on" : "Save password"}</button></div>
  </form>`;
}

/* "Share this with family": the address and the password, each with Copy, this one time. */
function familyShareHTML() {
  const url = homeAddress();
  return `<div class="pl-form tk-made fv-made" role="group" aria-label="Share with family">
    <div class="pl-head"><span class="pl-ico">${I.check}</span><b>Share this with family</b>${info("familyshare")}</div>
    <p class="a-label">Address</p>
    <div class="tk-code"><code>${esc(url)}</code><button class="btn sm" type="button" data-copy="${esc(url)}" data-said="the address" aria-label="Copy the address">${I.copy}Copy</button></div>
    <p class="a-label">Family password</p>
    <div class="tk-code"><code>${esc(famMade)}</code><button class="btn sm" type="button" data-copy="${esc(famMade)}" data-said="the family password" aria-label="Copy the family password">${I.copy}Copy</button></div>
    <small class="tk-how">They see everything and can use Ping now, but can't change anything.</small>
    <div class="pw-acts"><button class="btn sm solid" type="button" data-fam="done">Done</button></div>
  </div>`;
}

function famShow(form, made, to) {
  famForm = form;
  famMade = made;
  securityFrozen = "";
  renderSettings();
  if (form) authLength($("fv-pass"));
  const el = to && $("set-body").querySelector(to);
  if (el) { el.closest(".pl-form, .pw-form, .set-row").scrollIntoView({block: "nearest", behavior: calm ? "auto" : "smooth"}); el.focus({preventScroll: true}); }
}

async function familyAction(button) {
  const what = button.dataset.fam;
  if (what === "on" || what === "change") return famShow(what, "", "#fv-pass");
  if (what === "cancel" || what === "done") return famShow("", "", S.family ? '[data-fam="change"]' : '[data-fam="on"]');
  if (what === "suggest") {
    try { authFill($("fv-pass"), $("fv-again"), (await api("/api/passphrase", "POST", {})).passphrase, $("fv-written")); }
    catch (err) { toast(err.fromScanner ? err.message : "ClarityNet doesn't answer"); }
    return;
  }
  if (what === "off") {
    if (!button.dataset.sure) return sure(button, "Click again to turn off");
    try {
      S = await api("/api/viewer", "POST", {off: true});
      render(true);
      toast("Family view off. Family devices are signed out", I.check, 3600);
      loadSecurity();
      const on = $("set-body").querySelector('[data-fam="on"]');
      if (on) on.focus({preventScroll: true});
    } catch (err) { toast(err.fromScanner ? err.message : "ClarityNet doesn't answer"); }
  }
}

async function saveFamily(form) {
  const pass = $("fv-pass"), again = $("fv-again"), go = form.querySelector(".fv-go");
  if (go.disabled) return;
  const problem = authNewProblem(pass, again);
  if (problem) { authSay(...problem); return problem[0].focus(); }
  if (againMissing("fv-cur")) return;
  const changing = famForm === "change";
  authBusy(go, "Saving…");
  const answer = await authPost("/api/viewer", {password: pass.value, ...againSent("fv-cur")});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (!answer.ok) return againSay(answer, "fv-cur", pass, go);
  S = answer.body;
  famShow("", pass.value, ".fv-made [data-copy]");
  render(true);
  toast(changing ? "New family password. Family devices are signed out" : "Family view on", I.check, 3600);
  loadSecurity();
}

async function loadSecurity() {
  try {
    const [sessions, tokens] = await Promise.all([api("/api/sessions", "POST", {}), api("/api/tokens", "POST", {})]);
    sessionRows = sessions.sessions;
    tokenRows = tokens.tokens;
    renderSettings();
  } catch (err) { /* signed out: the sign-in card shows; offline: the list waits for the next opening */ }
  loadActivity();
}

async function securityAction(button) {
  const what = button.dataset.sec;
  if (what === "change" || what === "cancel") {
    pwOpen = what === "change";
    securityFrozen = "";
    renderSettings();
    if (pwOpen) authLength($("pw-new"));
    const to = pwOpen ? $("pw-cur") || $("pw-new") : $("set-body").querySelector('[data-sec="change"]');
    if (to) to.focus();
  } else if (what === "more") {
    sessionsAll = true;
    renderSettings();
  } else if (what === "older") {
    loadActivity(true);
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
    return fetch(BASE + "/api/logout", {method: "POST", headers: {"X-ClarityNet": "1"}, cache: "no-store"})
      .catch(() => {}).finally(() => location.replace(BASE + "/"));
  }
  const row = (sessionRows || []).find(r => r.id === button.dataset.end);
  endSessions({id: button.dataset.end}, row ? `Signed out ${row.device}` : "Signed out");
}

async function endSessions(body, done) {
  try {
    sessionRows = (await api("/api/sessions/end", "POST", body)).sessions;
    renderSettings();
    toast(done, I.check);
    loadActivity();
    const next = $("set-body").querySelector("[data-end]");    // the button pressed is gone: the focus moves on, not to the page
    if (next && (!document.activeElement || document.activeElement === document.body)) next.focus();
  } catch (err) { toast(err.fromScanner ? err.message : "ClarityNet doesn't answer"); }
}

async function savePassword(form) {
  const cur = $("pw-cur"), pass = $("pw-new"), again = $("pw-again"), go = form.querySelector(".pw-go");
  if (go.disabled) return;
  const problem = cur && !cur.value ? [cur, "Type your current password."] : authNewProblem(pass, again);
  if (problem) { authSay(...problem); return problem[0].focus(); }
  authBusy(go, "Saving…");
  const answer = await authPost("/api/password", cur ? {current: cur.value, new: pass.value} : {new: pass.value});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (answer.ok) {
    pwOpen = false;
    securityFrozen = "";
    if (!cur) S.password = true;
    renderSettings();
    toast(cur ? "Password changed. Other devices are signed out" : "Password set. ClarityNet's own address asks for it", I.check, 3600);
    loadSecurity();
    const change = $("set-body").querySelector('[data-sec="change"]');
    return change && change.focus();
  }
  const field = answer.field === "new" || !cur ? pass : cur;
  if (answer.wait) return authWait(field, go, answer.wait, "throttle");
  authSay(field, answer.error);
  field.focus();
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

/* Alerts, all in one place: where they go (this computer's desktop notices, and the places the owner adds), the address
   their links open, and, while any alerts are on, what new networks do and which networks alert. */
function alertRows(c) {
  if (placeForm && alertsFrozen) return alertsFrozen;
  const a = S.alerts || {}, places = a.places || [], nets = S.networks || [], on = nets.filter(n => n.alerts).length, busy = placeForm || placeAdding;
  const html = setRow("Send alerts to", "places", busy ? "" : `<button class="btn sm" type="button" data-pl="add">Add${I.next}</button>`,
                      places.length || (c.notify && !S.server) ? "" : "Nowhere yet: add your phone")
    + `<ul class="pl-list">${S.server ? "" : desktopRow(c)}${places.map(p => placeForm && placeForm.id === p.id ? `<li>${placeFormHTML(p)}</li>` : placeRow(p)).join("")}</ul>`
    + (placeAdding ? addChoice() : placeForm && !placeForm.id ? placeFormHTML(null) : "")
    + (places.length ? linkRow(a) : "")
    + (alertsAny() ? rulesHTML(c) + calmRows(c) : "")
    + (alertsAny() ? setRow("New networks", "newnets", choice("new_net", [["ask", "Ask"], ["on", "On"], ["off", "Off"]], c.new_net || "ask"), S.server ? "When ClarityNet joins one" : "When this computer joins one", "set-dep")
      + (nets.length > 1 ? setRow("Networks that alert", "netbells", `<button class="btn sm" type="button" data-set="nets">Choose${I.next}</button>`, `${on} of ${nets.length}`, "set-dep") : "") : "");
  return placeForm ? (alertsFrozen = html) : html;
}

/* ---------- alert places: one row each, an inline form to add, edit, test or remove one ---------- */
let placeForm = null, placeAdding = false, alertsFrozen = "", placeClear = new Set();
/* Each kind of place: its name, a short note for the Add list, an example name, whether its form has a "How to get
   this" tip (TIPS key = the kind), and its fields: [field, label, options]. Options: `secret` (kept on the server, shown
   as ••••abcd), `saved` (a secret address, shown with its site), `need` (what to say when it is left empty), `seg`
   (a choice instead of a text box), `value` (what a new form holds), `tip`, `max`, `type`, `placeholder`. */
const PLACE_KINDS = {
  ntfy: {name: "ntfy", note: "Free phone app, with a QR code", group: "Phone", example: "My phone", fields: [
    ["server", "Server", {value: "https://ntfy.sh", placeholder: "https://ntfy.sh"}],
    ["topic", "Topic", {max: 64, tip: "ntfy"}],
    ["token", "Access token", {secret: true, max: 200, placeholder: "Only for a protected topic"}]]},
  pushover: {name: "Pushover", note: "Phone app, paid once", group: "Phone", example: "My phone", how: true, fields: [
    ["user", "User key", {secret: true, max: 30, placeholder: "30 letters and numbers", need: "Paste your user key."}],
    ["token", "App token", {secret: true, max: 30, placeholder: "30 letters and numbers", need: "Paste the app token."}]]},
  gotify: {name: "Gotify", note: "Your own alert server", group: "Phone", example: "Home server", how: true, fields: [
    ["server", "Server", {placeholder: "http://192.168.1.20:8080", need: "Type your Gotify address."}],
    ["token", "App token", {secret: true, max: 200, need: "Paste the app token."}]]},
  telegram: {name: "Telegram", note: "Messages from your own bot", group: "Phone", example: "My phone", how: true, fields: [
    ["token", "Bot token", {secret: true, max: 120, placeholder: "123456789:AAH...", need: "Paste the bot token."}],
    ["chat", "Chat ID", {max: 40, placeholder: "123456789", need: "Type the chat ID."}]]},
  discord: {name: "Discord", note: "A channel on your server", group: "Chat", example: "Family server", how: true, fields: [
    ["url", "Webhook address", {saved: true, max: 2000, placeholder: "https://discord.com/api/webhooks/...", need: "Paste the webhook address."}]]},
  slack: {name: "Slack", note: "A channel in your workspace", group: "Chat", example: "Team channel", how: true, fields: [
    ["url", "Webhook address", {saved: true, max: 2000, placeholder: "https://hooks.slack.com/services/...", need: "Paste the webhook address."}]]},
  teams: {name: "Microsoft Teams", note: "A channel, by a workflow", group: "Chat", example: "Team channel", how: true, fields: [
    ["url", "Workflow address", {saved: true, max: 2000, placeholder: "https://...", need: "Paste the workflow address."}]]},
  email: {name: "Email", note: "Any mail account", group: "Other", example: "My inbox", how: true, fields: [
    ["host", "Mail server", {placeholder: "smtp.gmail.com", max: 253, need: "Type the mail server."}],
    ["security", "Security", {seg: [["starttls", "STARTTLS"], ["ssl", "SSL"], ["none", "None"]], value: "starttls", tip: "emailsec"}],
    ["port", "Port", {type: "number", value: 587, max: 5}],
    ["user", "User", {placeholder: "you@gmail.com", max: 200}],
    ["password", "Password", {secret: true, max: 200, placeholder: "An app password"}],
    ["from", "From", {placeholder: "Same as user", max: 254}],
    ["to", "To", {placeholder: "you@example.com", max: 600, need: "Type the address alerts go to."}]]},
  webhook: {name: "Webhook", note: "Home Assistant, n8n and other apps", group: "Other", example: "Home Assistant", fields: [
    ["url", "Address", {saved: true, tip: "webhook", max: 2000, placeholder: "https://", need: "Type the address that takes the alerts."}],
    ["secret", "Secret", {secret: true, tip: "whsecret", max: 200, placeholder: "Optional"}]]},
};
const PLACE_ICONS = {
  desktop: KINDS.computer[1], ntfy: KINDS.phone[1],
  pushover: `<path d="M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 1.5h-15zM10 20.5a2.2 2.2 0 0 0 4 0"/>`,
  gotify: `<rect x="4" y="4" width="16" height="6.5" rx="1.6"/><rect x="4" y="13.5" width="16" height="6.5" rx="1.6"/><path d="M7.5 7.25h1.5M7.5 16.75h1.5"/>`,
  telegram: `<path d="M20.5 3.5L3.5 10.6l6.4 2.6 2.6 6.8z"/><path d="M9.9 13.2l5-5"/>`,
  discord: `<path d="M5 5h14a1.5 1.5 0 0 1 1.5 1.5v8.5a1.5 1.5 0 0 1-1.5 1.5h-8.5L6 20v-3.5H5A1.5 1.5 0 0 1 3.5 15V6.5A1.5 1.5 0 0 1 5 5z"/>`,
  slack: `<path d="M10 4l-2 16M16 4l-2 16M4.5 9h15.5M4 15h15.5"/>`,
  teams: `<circle cx="9" cy="8.5" r="3"/><path d="M3.5 19.5a5.5 5.5 0 0 1 11 0M15.5 5.8a3 3 0 0 1 0 5.4M17.5 14.3a5.5 5.5 0 0 1 3 5.2"/>`,
  email: `<rect x="3.5" y="5.5" width="17" height="13" rx="1.8"/><path d="M4.5 7l7.5 6 7.5-6"/>`,
  webhook: `<path d="M8.5 7.5L4 12l4.5 4.5M15.5 7.5L20 12l-4.5 4.5M13.5 5l-3 14"/>`,
};
const PRIORITY = {ntfy: [[1, "Min"], [2, "Low"], [3, "Normal"], [4, "High"], [5, "Max"]],      // [value, label], the usual one third
                  gotify: [[2, "Low"], [5, "Normal"], [8, "High"]], pushover: [[-1, "Low"], [0, "Normal"], [1, "High"]]};
const PRIORITY_USUAL = {ntfy: 3, gotify: 5, pushover: 0};
const MAIL_PORT = {starttls: 587, ssl: 465, none: 25};
const SENT = {ntfy: "Sent. Look at your phone.", pushover: "Sent. Look at your phone.", gotify: "Sent. Look at your phone.",
              telegram: "Sent. Look in Telegram.", discord: "Sent. Look in the channel.", slack: "Sent. Look in the channel.",
              teams: "Sent. Look in the channel.", email: "Sent. Look in your inbox, and in spam.", webhook: "Sent. The address answered."};
const placeIcon = kind => `<span class="pl-ico">${glyph(PLACE_ICONS[kind], 18, kind === "desktop" || kind === "ntfy" ? 1.5 : 1.7)}</span>`;
const placeTitle = p => p.name || PLACE_KINDS[p.kind].name;
const savedText = (p, field, o) => !p ? "" : o.saved ? `${p.site}/${p[field]}` : o.secret ? p[field] || "" : "";

function desktopRow(c) {
  return `<li class="pl-row" data-key="desktop">${placeIcon("desktop")}<div><b>This computer${info("alerts")}</b><small>Desktop notices</small></div>${setSwitch("notify", c.notify)}</li>`;
}

/* Where it sends (the address for email), whether it takes only important alerts, and the last send: when it worked,
   or when and why it failed. */
function placeLast(p) {
  const host = esc(p.kind === "email" ? p.to : p.where || ""), only = p.send === "important" ? " · Only important" : "";
  const where = (p.name ? `${PLACE_KINDS[p.kind].name} · ${host}` : host) + only;
  if (!p.last) return `<small>${where}</small>`;
  return p.last.ok ? `<small>${where} · Sent ${clock(p.last.at)}</small>`
    : `<small class="pl-bad">Last send failed at ${clock(p.last.at)}: ${esc(p.last.text)}</small>`;
}

function placeRow(p) {
  return `<li class="pl-row" data-key="${esc(p.id)}">${placeIcon(p.kind)}<div><b><span>${esc(placeTitle(p))}</span></b>${placeLast(p)}</div>
    <button class="btn sm" type="button" data-pl="edit" data-id="${esc(p.id)}" aria-label="Edit ${esc(placeTitle(p))}">Edit</button></li>`;
}

/* The Add list: every kind, in three short groups. */
function addChoice() {
  const groups = ["Phone", "Chat", "Other"].map(group => `<p class="pl-group">${group}</p>` + Object.entries(PLACE_KINDS).filter(([, k]) => k.group === group)
    .map(([kind, k]) => `<button class="pl-pick" type="button" data-pl="new" data-kind="${kind}">${placeIcon(kind)}<span><b>${k.name}</b><small>${k.note}</small></span>${I.next}</button>`).join(""));
  return `<div class="pl-add" role="group" aria-label="Add a place for alerts">${groups.join("")}
    <button class="btn sm pl-cancel" type="button" data-pl="cancel">Cancel</button></div>`;
}

/* A text box of the place form, with its label and error line. `secret`: a saved value shows only as ••••abcd and is
   kept when the box is left empty (the page never has it); "Remove" clears it at Save. */
function placeField(id, label, value, opts = {}) {
  const tip = opts.tip ? info(opts.tip) : "";
  const saved = opts.saved && !placeClear.has(id);
  const hint = opts.saved ? `<p class="a-hint pl-keep" id="${id}-hint">${saved ? `Saved ${esc(opts.saved)}. Leave empty to keep it. <button class="a-link" type="button" data-pl="clear" data-field="${id}">Remove</button>`
    : `Removed at Save. <button class="a-link" type="button" data-pl="clear" data-field="${id}">Keep it</button>`}</p>` : "";
  return `<label class="a-label" for="${id}">${label}${tip}</label>
    <div class="a-field"><input id="${id}" type="${opts.secret ? "password" : opts.type || "text"}" value="${esc(value == null ? "" : value)}" placeholder="${esc(opts.placeholder || "")}" autocomplete="off" spellcheck="false" autocapitalize="off"
      maxlength="${opts.max || 300}" aria-describedby="${id}-err${hint ? ` ${id}-hint` : ""}"${opts.saved ? ' data-saved="1"' : ""}${opts.type === "number" ? ' inputmode="numeric" min="1" max="65535"' : ""}${opts.secret ? "" : ' class="pl-plain"'}>${opts.secret ? `<button class="a-show" type="button" data-show="${id}" aria-pressed="false" aria-label="Show ${label.toLowerCase()}">Show</button>` : ""}</div>
    ${hint}<p class="a-err" id="${id}-err" aria-live="polite"></p>`;
}

/* A choice of the place form (priority, email security, what to send): its value is read from the pressed button. */
const placeSeg = (field, label, tip, options, current, num) => `<p class="a-label">${label}${tip ? info(tip) : ""}</p>
  <div class="seg pl-seg" role="group" aria-label="${label}" data-field="${field}"${num ? ' data-num="1"' : ""}>${options.map(([v, text]) =>
    `<button type="button" data-pick="${v}" aria-pressed="${String(v) === String(current)}">${text}</button>`).join("")}</div>`;

const randomTopic = () => "claritynet-" + [...crypto.getRandomValues(new Uint8Array(16))].map(b => "abcdefghijklmnopqrstuvwxyz0123456789"[b % 36]).join("");

/* The form for one place (`p`), or a new one of placeForm.kind, drawn from its field table. */
function placeFormHTML(p) {
  const kind = p ? p.kind : placeForm.kind, K = PLACE_KINDS[kind], title = p ? `Edit ${esc(placeTitle(p))}` : `Add ${K.name}`;
  const fields = K.fields.map(([field, label, o]) => {
    if (o.seg) {
      const now = p ? p[field] : o.value;
      return placeSeg(field, label, o.tip, o.seg, now) + (field === "security"
        ? `<p class="pl-warn" id="pl-plainwarn"${now === "none" ? "" : " hidden"}>${I.alert}<span>Your email password will be sent without encryption.</span></p>` : "");
    }
    const saved = savedText(p, field, o);
    const value = o.secret || o.saved ? "" : p ? p[field] : field === "topic" ? placeForm.topic : o.value;
    return placeField("pl-" + field, label, value, {...o, saved, placeholder: o.saved && saved ? saved : o.placeholder});
  }).join("");
  const prio = PRIORITY[kind] ? placeSeg("priority", "Priority", kind === "ntfy" ? "ntfyprio" : "placeprio", PRIORITY[kind], p ? p.priority : PRIORITY_USUAL[kind], true) : "";
  return `<form class="pl-form" id="pl-form" novalidate aria-label="${title}" data-kind="${kind}">
    <div class="pl-head">${placeIcon(kind)}<b>${title}</b>${K.how ? `<span class="pl-howto">How to get this${info(kind)}</span>` : ""}</div>
    ${placeField("pl-name", "Name", p ? p.name : "", {placeholder: K.example, max: 40})}
    ${fields}${prio}${kind === "ntfy" ? `<div class="pl-sub" id="pl-sub"></div>` + (S.server ? `<p class="pl-note">Buttons: Open, It's mine${info("alertactions")}</p>` : "") : ""}
    ${placeSeg("send", "Send", "send", [["all", "All alerts"], ["important", "Only important"]], p ? p.send || "all" : "all")}
    <div class="pl-test"><button class="btn sm" type="button" data-pl="test">Send a test</button><p class="pl-said" id="pl-said" aria-live="polite"></p></div>
    <div class="pw-acts">${p ? `<button class="btn sm warn pl-remove" type="button" data-pl="remove" data-id="${esc(p.id)}">Remove</button>` : ""}
      <button class="btn sm" type="button" data-pl="cancel">Cancel</button><button class="btn sm solid pl-go" type="submit">Save</button></div>
  </form>`;
}

/* Email: a new security choice brings its usual port (unless another port was typed), and "None" a plain warning. */
function placeSecurity(before, after) {
  const port = $("pl-port");
  if (port && (!port.value.trim() || +port.value === MAIL_PORT[before])) port.value = MAIL_PORT[after];
  $("pl-plainwarn").hidden = after !== "none";
}

/* ntfy: the QR code and link that subscribe a phone to the topic, drawn again as the server or topic changes. */
function placeSubscribe() {
  const box = $("pl-sub"), server = $("pl-server"), topic = $("pl-topic");
  if (!box) return;
  let url = null;
  try { url = new URL(/^https?:\/\//i.test(server.value.trim()) ? server.value.trim() : "https://" + server.value.trim()); } catch (err) { /* half typed */ }
  const name = topic.value.trim();
  if (!url || !/^[-_A-Za-z0-9]{1,64}$/.test(name)) { box.hidden = true; return; }
  const base = (url.host + url.pathname).replace(/\/+$/, ""), web = `${url.protocol}//${base}/${name}`;
  const app = `ntfy://${base}/${name}` + (url.protocol === "http:" ? "?secure=false" : "");
  box.hidden = false;
  box.innerHTML = `<div class="pl-qr">${qrSVG(app, "QR code to subscribe in the ntfy app")}</div>
    <div class="pl-how"><b>On your phone</b><small>Install ntfy, then scan this code with the phone's camera. Or open:</small>
      <span class="pl-url"><a href="${esc(web)}" target="_blank" rel="noopener noreferrer">${esc(web)}</a>
      <button class="copy" type="button" data-copy="${esc(web)}" aria-label="Copy the link" title="Copy">${I.copy}</button></span></div>`;
}

/* What the form holds, as /api/places takes it: secrets only when typed (or removed), a port only when typed. */
function placeData(form) {
  const kind = form.dataset.kind, data = {kind, name: $("pl-name").value.trim()};
  for (const [field, , o] of PLACE_KINDS[kind].fields) {
    if (o.seg) continue;
    const id = "pl-" + field, value = $(id).value.trim();
    if (o.secret || o.saved) { if (value) data[field] = value; else if (placeClear.has(id)) data[field] = ""; }
    else if (o.type === "number") { if (value) data[field] = Number(value); }
    else data[field] = value;
  }
  form.querySelectorAll(".pl-seg").forEach(seg => {
    const pick = seg.querySelector('[aria-pressed="true"]').dataset.pick;
    data[seg.dataset.field] = seg.dataset.num ? +pick : pick;
  });
  if (placeForm.id) data.id = placeForm.id;
  return data;
}

/* A problem the page can see at once (the server checks again): [box, message], or null. */
function placeProblem(form) {
  const kind = form.dataset.kind;
  if (kind === "ntfy" && !/^[-_A-Za-z0-9]{1,64}$/.test($("pl-topic").value.trim())) return [$("pl-topic"), "Type a topic: letters, numbers, - and _ only, at most 64."];
  for (const [field, , o] of PLACE_KINDS[kind].fields) {
    const box = $("pl-" + field);
    if (o.need && !box.value.trim() && !(box.dataset.saved && !placeClear.has(box.id))) return [box, o.need];
  }
  if (kind === "email" && !$("pl-from").value.trim() && !$("pl-user").value.includes("@")) return [$("pl-from"), "Type the address alerts come from."];
  return null;
}

function openPlaceForm(kind, id) {
  placeAdding = false;
  placeClear = new Set();
  placeForm = {kind, id: id || "", topic: id ? "" : randomTopic()};
  alertsFrozen = "";
  renderSettings();
  placeSubscribe();
  const first = $(id ? "pl-name" : kind === "ntfy" ? "pl-topic" : "pl-" + PLACE_KINDS[kind].fields[0][0]);
  if (first) {
    first.closest(".pl-form").scrollIntoView({block: "nearest", behavior: calm ? "auto" : "smooth"});
    if (finePointer) first.focus({preventScroll: true});
  }
}

function closePlaceForm(focusId) {
  placeForm = null;
  placeAdding = false;
  alertsFrozen = "";
  renderSettings();
  const to = (focusId && $("set-body").querySelector(`[data-pl="edit"][data-id="${CSS.escape(focusId)}"]`)) || $("set-body").querySelector('[data-pl="add"]');
  if (!to) return;
  to.closest(".pl-row, .set-row").scrollIntoView({block: "nearest"});     // the form was taller: keep the place in view
  to.focus({preventScroll: true});
}

/* Send what the form holds; 400 names the box that is wrong. Returns the answer, or null after showing a problem. */
async function placePost(data, button) {
  button.disabled = true;
  try {
    const res = await fetch(BASE + "/api/places", {method: "POST", cache: "no-store", body: JSON.stringify(data),
                                             headers: {"X-ClarityNet": "1", "Content-Type": "application/json"}});
    if (res.status === 401) { signedOut(); return null; }
    const body = await res.json();
    if (res.ok) return body;
    const box = body.field && $("pl-" + body.field);
    if (box) { authSay(box, body.error); box.focus(); } else toast(body.error || "That could not be saved");
  } catch (err) { toast("ClarityNet doesn't answer"); }
  finally { if (button.isConnected) button.disabled = false; }
  return null;
}

async function testPlace(button) {
  const form = $("pl-form"), said = $("pl-said"), problem = placeProblem(form);
  if (problem) { authSay(...problem); return problem[0].focus(); }
  said.className = "pl-said busy";
  said.innerHTML = `<span class="u-spin" aria-hidden="true"></span>Sending…`;
  const answer = await placePost({...placeData(form), action: "test"}, button);
  if (!said.isConnected) return;
  if (!answer) { said.className = "pl-said"; said.textContent = ""; return; }
  said.className = "pl-said " + (answer.ok ? "ok" : "bad");
  said.innerHTML = (answer.ok ? I.check : I.alert) + `<span>${esc(answer.ok ? SENT[form.dataset.kind] : answer.text)}</span>`;
}

async function savePlace(form) {
  const go = form.querySelector(".pl-go"), problem = placeProblem(form);
  if (go.disabled) return;
  if (problem) { authSay(...problem); return problem[0].focus(); }
  const adding = !placeForm.id, answer = await placePost({...placeData(form), action: adding ? "add" : "edit"}, go);
  if (!answer) return;
  const id = placeForm.id || ((answer.alerts || {}).places || []).slice(-1).map(p => p.id)[0];
  S = answer;
  closePlaceForm(id);
  render(true);
  toast(adding ? `${PLACE_KINDS[form.dataset.kind].name} added. Alerts go there now` : "Saved", I.check);
}

async function removePlace(button) {
  if (!button.dataset.sure) return sure(button, "Click again to remove");
  const answer = await placePost({action: "remove", id: button.dataset.id}, button);
  if (!answer) return;
  S = answer;
  closePlaceForm();
  render(true);
  toast("Removed", I.check);
}

function placeAction(button) {
  const what = button.dataset.pl;
  if (what === "add") { placeAdding = true; renderSettings(); const pick = $("set-body").querySelector(".pl-pick"); if (pick) pick.focus(); }
  else if (what === "new") openPlaceForm(button.dataset.kind);
  else if (what === "edit") { const p = ((S.alerts || {}).places || []).find(x => x.id === button.dataset.id); if (p) openPlaceForm(p.kind, p.id); }
  else if (what === "cancel") closePlaceForm(placeForm && placeForm.id);
  else if (what === "test") testPlace(button);
  else if (what === "remove") removePlace(button);
  else if (what === "clear") {
    const id = button.dataset.field;
    if (placeClear.has(id)) placeClear.delete(id); else placeClear.add(id);
    const p = ((S.alerts || {}).places || []).find(x => x.id === placeForm.id), [field, , o] = PLACE_KINDS[placeForm.kind].fields.find(f => "pl-" + f[0] === id);
    $(id + "-hint").innerHTML = placeClear.has(id) ? `Removed at Save. <button class="a-link" type="button" data-pl="clear" data-field="${id}">Keep it</button>`
      : `Saved ${esc(savedText(p, field, o))}. Leave empty to keep it. <button class="a-link" type="button" data-pl="clear" data-field="${id}">Remove</button>`;
    $(id + "-hint").querySelector("button").focus();
  }
}

/* "Tell me when": a switch per event that sends alerts (to every place and this computer's desktop notices). The
   internet rule needs the internet check, and says so with a way to turn it on; sign-ins exist only on a server. */
const RULES = [["new", "A new device joins", "rulenew"], ["watch", "A watched device comes or goes", "rulewatch"],
               ["important", "An important device is offline", "ruleimportant"], ["internet", "The internet stops answering", "ruleinternet"],
               ["scans", "Scans keep failing", "rulescans"], ["address", "A known device gets a new address", "ruleaddress"],
               ["signin", "Someone signs in from a new device", "rulesignin"], ["update", "A new version is out", "ruleupdate"]];
function rulesHTML(c) {
  const on = (S.alerts || {}).rules || {}, marked = (S.devices || []).filter(d => d.important).length;
  const rows = RULES.filter(([name]) => (name !== "signin" || S.server) && (name !== "update" || S.update)).map(([name, label, tip]) => {
    const needs = name === "internet" && !c.internet;
    const note = needs ? `<small>Needs the internet check · <button class="a-link" type="button" data-set="goinet">Turn it on</button></small>`
      : name === "important" ? `<small>${marked ? `${marked} ${plural(marked, "device", "devices")} marked` : "Mark one in its details"}</small>` : "";
    return `<li class="rl-row${needs ? " rl-off" : ""}" data-key="${name}"><div><span>${label}${info(tip)}</span>${note}</div>
      <button class="switch" type="button" role="switch" data-rule="${name}" aria-checked="${!!on[name] && !needs}" aria-label="${label}"${needs ? " disabled" : ""}><span class="track"><span class="thumb"></span></span></button></li>`;
  });
  return `<div class="set-row rl-head"><div><b>Tell me when${info("rules")}</b></div></div><ul class="rl-list">${rows.join("")}</ul>`;
}

/* When alerts go out: quiet hours (two times, and whether new devices still alert), the daily summary (one time) and
   the hourly limit, which is fixed and only explained. Times are saved when whole; two equal quiet times are refused. */
const QUIET_DEFAULT = {on: false, from: "23:00", to: "07:00", new_break: false}, SUMMARY_DEFAULT = {on: false, at: "08:00"};
const quietOf = c => Object.assign({}, QUIET_DEFAULT, c.quiet), summaryOf = c => Object.assign({}, SUMMARY_DEFAULT, c.summary);
const hm = text => { const [h, m] = text.split(":"); return new Date(2000, 0, 1, +h, +m).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"}); };
const timeBox = (name, field, label, value) => `<label class="cm-time"><span>${label}</span><input type="time" data-time="${name}" data-field="${field}"
  value="${esc(value)}" required aria-describedby="cm-${name}-err" aria-label="${label === "At" ? "Daily summary time" : `Quiet hours ${label.toLowerCase()}`}"></label>`;
function calmRows(c) {
  const q = quietOf(c), s = summaryOf(c);
  return setRow("Quiet hours", "quiethours", setSwitch("quiet", q.on, "Quiet hours"), q.on ? `${hm(q.from)} to ${hm(q.to)}` : "Alerts come at any time", "cm-head")
    + (q.on ? `<div class="set-row set-dep cm-times">${timeBox("quiet", "from", "From", q.from)}${timeBox("quiet", "to", "To", q.to)}
        <p class="a-err cm-err" id="cm-quiet-err" aria-live="polite"></p></div>`
      + setRow("New devices still alert", "quietbreak", setSwitch("quietbreak", q.new_break, "New devices still alert"), "", "set-dep") : "")
    + setRow("Daily summary", "summary", setSwitch("summary", s.on, "Daily summary"), s.on ? `Every day at ${hm(s.at)}` : "One message a day")
    + (s.on ? `<div class="set-row set-dep cm-times">${timeBox("summary", "at", "At", s.at)}<p class="a-err cm-err" id="cm-summary-err" aria-live="polite"></p></div>` : "")
    + setRow("Hourly limit", "alertlimit", "", "10 alerts per place, then they wait in Activity");
}
function calmSwitch(name) {
  const q = quietOf(cfg()), s = summaryOf(cfg());
  if (name === "quiet") return change("/api/settings", {quiet: {on: !q.on}}, q.on ? "Quiet hours off" : `Quiet hours on: ${hm(q.from)} to ${hm(q.to)}`);
  if (name === "quietbreak") return change("/api/settings", {quiet: {new_break: !q.new_break}}, q.new_break ? "New devices wait for the morning too" : "New devices still alert in quiet hours");
  change("/api/settings", {summary: {on: !s.on}}, s.on ? "Daily summary off" : `Daily summary at ${hm(s.at)}`);
}
function saveTime(input) {
  const name = input.dataset.time, field = input.dataset.field, err = $(`cm-${name}-err`), q = quietOf(cfg());
  const now = name === "quiet" ? q[field] : summaryOf(cfg()).at;
  setText(err, "");
  input.removeAttribute("aria-invalid");
  if (!/^\d\d:\d\d$/.test(input.value)) { input.value = now; return; }             // emptied: back to the saved time
  if (input.value === now) return;
  if (name === "quiet" && input.value === q[field === "from" ? "to" : "from"]) {
    input.setAttribute("aria-invalid", "true");
    return setText(err, "Pick two different times.");
  }
  if (name === "quiet") {
    const next = Object.assign({}, q, {[field]: input.value});
    return change("/api/settings", {quiet: {[field]: input.value}}, `Quiet hours ${hm(next.from)} to ${hm(next.to)}`);
  }
  change("/api/settings", {summary: {at: input.value}}, `Daily summary at ${hm(input.value)}`);
}

/* Where an alert's link opens: the owner's address, or the first address ClarityNet prints. Saved on Enter or leaving the box. */
function linkRow(a) {
  return `<div class="set-row pl-linkrow"><div><b>Dashboard address for links${info("alertlink")}</b>
    <small>${a.link ? "Your address" : "The address ClarityNet found"}</small></div></div>
    <div class="pl-linkbox a-field"><input id="pl-link" class="pl-plain" type="url" value="${esc(a.link || "")}" placeholder="${esc(a.auto || "http://192.168.1.20:8765")}"
      autocomplete="off" spellcheck="false" autocapitalize="off" maxlength="300" aria-label="Dashboard address for links" aria-describedby="pl-link-err"></div>
    <p class="a-err" id="pl-link-err" aria-live="polite"></p>`;
}

async function saveLink(input) {
  const value = input.value.trim(), now = (S.alerts || {}).link || "";
  if (value === now) return;
  const answer = await placePost({action: "link", link: value}, input);
  if (!answer) return;
  S = answer;
  input.value = S.alerts.link;                       // as saved: https:// added, no final slash
  renderSettings();
  toast(`Alert links open ${S.alerts.link || S.alerts.auto}`, I.check);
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
