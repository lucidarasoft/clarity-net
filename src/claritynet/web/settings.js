/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- settings panel (the gear) ---------- */
let settingsOpen = false, beforeSettings = null;

function openSettings() {
  settingsOpen = true;
  beforeSettings = document.activeElement;
  renderSettings();
  if (!calm) {                             // sections rise in once, on opening; refreshes don't replay it
    $("settings").classList.add("anim");
    setTimeout(() => $("settings").classList.remove("anim"), 1200);
  }
  $("settings").inert = false;
  $("settings").setAttribute("aria-hidden", "false");
  $("settings").classList.add("open");
  $("scrim").classList.add("open");
  setTimeout(() => $("set-close").focus(), 60);
}

function closeSettings() {
  if (!settingsOpen) return;
  settingsOpen = false;
  $("settings").classList.remove("open");
  $("scrim").classList.remove("open");
  $("settings").setAttribute("aria-hidden", "true");
  $("settings").inert = true;
  if (beforeSettings && beforeSettings.focus) beforeSettings.focus();
}

const choice = (name, options, current) => `<div class="seg" role="group">${options.map(([value, label]) =>
  `<button type="button" data-set="${name}" data-value="${value}" aria-pressed="${String(value) === String(current)}">${label}</button>`).join("")}</div>`;
const setRow = (label, tipKey, control, note) => `<div class="set-row"><div><b>${label}${tipKey ? info(tipKey) : ""}</b>${note ? `<small>${note}</small>` : ""}</div>${control}</div>`;
const setSwitch = (name, on) => `<button class="switch" type="button" role="switch" data-set="${name}" aria-checked="${!!on}" aria-label="${name}"><span class="track"><span class="thumb"></span></span></button>`;

const INTERNET = [["", "Off"], ["1.1.1.1", "Cloudflare"], ["8.8.8.8", "Google"]];      // another address comes from --internet
const internetChoices = target => INTERNET.some(([value]) => value === target) ? INTERNET : [...INTERNET, [target, target]];
function internetNote() {
  const net = S.internet || {};
  return !net.target ? "Off, nothing is sent" : net.ms != null ? `${took(net.ms)} to ${net.target}` : `Pings ${net.target} with each scan`;
}

/* Version and build in one block (what a bug report needs, one tap to copy); the maker in a quiet line under it. */
function aboutCard() {
  const version = S.version || "", full = `ClarityNet ${version}` + (S.build ? ` (build ${S.build})` : "");
  return `<div class="set-about"><div class="ab-ver"><b>ClarityNet ${esc(version)}</b><small>${S.build ? "Build " + esc(S.build) : "Built from source"}</small></div>`
    + `<button class="copy" type="button" data-copy="${esc(full)}" aria-label="Copy version" title="Copy version">${I.copy}</button></div>`
    + `<p class="ab-by">by <a class="brandlink" href="https://lucidarasoft.com" target="_blank" rel="noopener">${I.star}LucidaraSoft</a> · `
    + `<a class="lic" href="https://www.apache.org/licenses/LICENSE-2.0" target="_blank" rel="noopener">Apache 2.0</a></p>`;
}

function renderSettings() {
  if (!S) return;
  const c = cfg(), data = S.data || {}, away = (S.devices || []).filter(d => d.away).length;
  const size = data.bytes ? (data.bytes < 1048576 ? Math.max(1, Math.round(data.bytes / 1024)) + " KB" : (data.bytes / 1048576).toFixed(1) + " MB") : "";
  const clear = (what, label, danger) => `<button class="btn sm${danger ? " warn" : ""}" type="button" data-clear="${what}">${label}</button>`;
  const sections = [
    !SNAPSHOT && ["Scanning",
      setRow("Background scan", "background", choice("every", [[0, "Off"], [60, "1 min"], [300, "5 min"], [900, "15 min"]], c.every))
      + setRow("Desktop alerts", "alerts", setSwitch("notify", c.notify))
      + (c.notify && (S.networks || []).length > 1 ? `<div class="set-sub"><p class="set-sub-head">Alerts from${info("netalerts")}</p>${S.networks.map(n =>
        setRow(esc(n.name), "", `<button class="switch" type="button" role="switch" data-set="netalert" data-net="${esc(n.id)}" aria-checked="${n.alerts}" aria-label="Desktop alerts from ${esc(n.name)}"><span class="track"><span class="thumb"></span></span></button>`,
          n.connected ? "Connected now" : "Last seen " + esc(ago(n.last_seen)))).join("")}</div>` : "")],
    ["Appearance", setRow("Theme", "", choice("theme", [["auto", "Auto"], ["light", "Light"], ["dark", "Dark"]], theme))],
    !SNAPSHOT && ["Internet", setRow("Internet check", "internet", choice("internet", internetChoices(c.internet || ""), c.internet || ""), internetNote())],
    !SNAPSHOT && ["System",
      (S.startup == null ? "" : setRow("Start at sign-in", "startup", setSwitch("startup", S.startup)))
      + setRow("ClarityNet program", "quit", '<button class="btn sm warn" type="button" data-set="quit">Quit</button>',
               `Running since ${day(S.started)}, ${clock(S.started)}`)
      + setRow("Maker names", "makers", S.vendors ? `<span class="ok">${I.check}Installed</span>` : '<button class="btn sm" type="button" data-set="makers">Download</button>',
               S.vendors ? "" : "About 1.4 MB, one time")],
    !SNAPSHOT && ["Data",
      setRow("Answer times", "trend", clear("history", "Clear"), `${data.answers || 0} saved`)
      + setRow("Online history and activity", "presence", clear("sessions", "Clear"), `${data.stays || 0} ${plural(data.stays || 0, "time", "times")} online, last ${Math.max(8, keepDays())} days`)
      + setRow("Keep away devices", "keep", choice("keep", [[1, "1 day"], [7, "7 days"], [30, "30 days"]], keepDays()))
      + setRow("Away devices", "away", clear("away", "Forget all"), `${away} ${plural(away, "device", "devices")}`)
      + setRow("Everything", "reset", clear("all", "Reset", true), "Names, groups, notes and history")
      + (data.path ? `<div class="set-path"><span title="${esc(data.path)}">${esc(data.path)}</span>${size ? `<small>${size}</small>` : ""}
          <button class="copy" type="button" data-copy="${esc(data.path)}" aria-label="Copy file location" title="Copy">${I.copy}</button></div>` : "")],
    ["About", aboutCard()],
  ].filter(Boolean);
  patchList($("set-body"), sections.map(([title, body], i) => ({key: title,       // each section updates on its own
    html: `<section class="set-sec" data-key="${title}" style="--i:${i}"><h3>${title}</h3>${body}</section>`})));
}

/* First run only: one button to keep watching (a scan every 5 minutes, and start at sign-in), so alerts and
   history keep working with the page closed. Asked once: "Turn on", "Not now" or choosing a background scan in
   Settings answers it for good, so it never comes back after someone turned scanning off on purpose. */
function offerWatch() {
  const box = $("watch-offer"), show = !SNAPSHOT && !cfg().every && !cfg().asked && !viewingPast();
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

const CLEARED = {history: "Answer times cleared", sessions: "Online history and activity cleared",
                 away: "Away devices forgotten", all: "Everything reset"};
$("settings").addEventListener("click", event => {
  const copyBtn = event.target.closest("[data-copy]");
  if (copyBtn) return copy(copyBtn.dataset.copy);
  const set = event.target.closest("[data-set]");
  if (set) {
    const name = set.dataset.set, value = set.dataset.value;
    if (name === "every") return change("/api/settings", {every: +value}, +value ? `Scanning every ${+value / 60} min` : "Background scan off");
    if (name === "keep") return change("/api/settings", {keep: +value}, `Away devices are kept ${+value} ${plural(+value, "day", "days")}`);
    if (name === "internet") {
      const label = (internetChoices(value).find(([v]) => v === value) || [])[1];
      return change("/api/settings", {internet: value}, value ? `Internet check on: ${label}` : "Internet check off");
    }
    if (name === "netalert") {
      const n = (S.networks || []).find(x => x.id === set.dataset.net), on = !(n && n.alerts);
      return change("/api/network", {id: set.dataset.net, alerts: on}, `Alerts ${on ? "on" : "off"} for ${n ? n.name : "this network"}`);
    }
    if (name === "notify") return change("/api/settings", {notify: !cfg().notify}, cfg().notify ? "Desktop alerts off" : "Desktop alerts on");
    if (name === "theme") { setTheme(value, set); return renderSettings(); }
    if (name === "startup") return change("/api/startup", {on: !S.startup}, S.startup ? "ClarityNet won't start at sign-in" : "ClarityNet will start at sign-in");
    if (name === "quit") {
      if (!set.dataset.sure) return sure(set, "Click again to quit");
      return api("/api/quit", "POST", {}).catch(() => {}).finally(() => { closeSettings(); halted(); toast("ClarityNet stopped"); });
    }
    if (name === "makers") return $("get-makers").click();
  }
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
$("scrim").addEventListener("click", closeSettings);
