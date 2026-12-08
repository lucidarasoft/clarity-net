/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- updates: the Settings card, the notice on the page, Later, the installing card, What's new ----------
   The program checks, downloads and installs (update.py); the page shows S.update and sends /api/update actions. */
let updChecking = false, updNotes = false, updating = false, installAsked = false, runStep = 0, runTimer = 0, pageVersion = "";
const upd = () => (S && !SNAPSHOT && S.update) || null;
const fileSize = bytes => bytes >= 1048576 ? (bytes / 1048576).toFixed(bytes >= 10485760 ? 0 : 1) + " MB" : Math.max(1, Math.round(bytes / 1024)) + " KB";
const released = at => {
  const days = Math.floor(Math.max(0, Date.now() / 1000 - at) / 86400);
  return !at ? "" : days < 1 ? "Released today" : days === 1 ? "Released yesterday" : `Released ${days} days ago`;
};
const noteLine = line => String(line).replace(/^\s*[-*]\s+/, "").replace(/\s*\(#\d+\)\s*$/, "");
const PROBLEM = {check: "Couldn't check for updates", unsafe: "The update didn't pass the safety check", download: "The download didn't finish",
                 test: "The new version didn't pass its start-up test", failed: "The update didn't finish"};
const LATER_FOR = {normal: ["1h", "tomorrow", "skip"], important: ["1h", "tomorrow"], critical: ["1h"]};
const LATER_DONE = {"1h": () => "Reminder in 1 hour", tomorrow: () => `Reminder tomorrow at ${clock(Date.now() / 1000 + 86400)}`, skip: () => "Skipped this version"};
/* How to start ClarityNet again by hand, by how it was installed. */
const START_AGAIN = {"installer-user": "Open ClarityNet from the Start menu.", "installer-all": "Open ClarityNet from the Start menu.",
                     pyz: "Run the claritynet.pyz file again.", pip: "Run claritynet again."};

const uBtn = (action, label, solid, icon) =>
  `<button class="btn sm${solid ? " solid" : ""}" type="button" data-upd="${action}">${icon || ""}${label}</button>`;
const levelChip = level => level === "critical" ? `<span class="u-chip crit">Security fix${info("updateneeded")}</span>`
  : level === "important" ? `<span class="u-chip imp">Important${info("updateneeded")}</span>` : "";
function laterMenu(latest) {
  const label = {"1h": ["In 1 hour", ""], tomorrow: ["Tomorrow", "At " + clock(Date.now() / 1000 + 86400)], skip: ["Skip this version", "Tell me about the next one"]};
  return `<div class="drop u-later"><button class="btn sm" type="button" data-upd="later" aria-haspopup="menu" aria-expanded="false">Later${I.chev}</button>`
    + `<div class="menu u-menu" role="menu" hidden>${(LATER_FOR[latest.level] || []).map(o =>
      `<button type="button" role="menuitem" data-later="${o}"><span>${label[o][0]}</span>${label[o][1] ? `<small>${esc(label[o][1])}</small>` : ""}</button>`).join("")}</div></div>`;
}
/* The command line a tool updates this copy with, ready to copy. */
const commandChip = u => `<div class="u-cmd"><code>${esc(u.command)}</code><button class="copy" type="button" data-copy="${esc(u.command)}" aria-label="Copy command" title="Copy">${I.copy}</button></div>`;

/* What the card says now: [state class, icon, title, small line, buttons, more below the text]. */
function updateView(u) {
  const L = u.latest, v = L ? esc(L.version) : "", ready = u.ready, p = u.progress;
  const sized = L && L.size ? fileSize(L.size) : "";
  const whatsNew = L && L.notes.length ? uBtn("notes", "What's new" + I.chev) : "";
  if (u.how === "source") return ["off", I.code, "Built from source", "Update with git pull", "", ""];
  if (u.how === "home-assistant") return ["off", I.code, "Updated by Home Assistant", "Home Assistant keeps this add-on up to date", "", ""];
  if (u.status === "downloading" && L) {
    const share = p && p[1] ? p[0] / p[1] : 0;
    return ["new", I.download, `Downloading ${v}`, p ? `${fileSize(p[0])} of ${fileSize(p[1])}` : "Starting",
      uBtn("cancel", "Cancel"), `<div class="u-bar" role="progressbar" aria-label="Download" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.round(share * 100)}"><i style="transform:scaleX(${share.toFixed(3)})"></i></div>`];
  }
  if (u.status === "verifying") return ["new", I.shield, "Checking the download is genuine" + info("updatesafe"), "Then ClarityNet installs it", "", ""];
  if (u.status === "installing") return ["new", I.download, `Installing ${v || "the update"}`, "ClarityNet starts again in a few seconds", "", ""];
  if (u.problem && (L || u.problem.kind === "check")) {
    const again = u.problem.kind === "check" || u.problem.kind === "unsafe" ? "check" : "install";
    return ["warn", I.alert, PROBLEM[u.problem.kind] || "Something went wrong", esc(u.problem.text),
      uBtn(again, "Try again", true) + (u.problem.details ? uBtn("details", "Copy details") : ""), ""];
  }
  if (L && !u.can) {
    if (u.command) return ["new", I.arrowUp, `Version ${v} is available` + levelChip(L.level), `Update with${info("updatecmd")}`, whatsNew, commandChip(u)];
    return ["new", I.arrowUp, `Version ${v} is available` + levelChip(L.level), released(L.published),
      (L.url ? `<a class="btn sm solid" href="${esc(L.url)}" target="_blank" rel="noopener">Download it${I.ext}</a>` : "") + whatsNew, ""];
  }
  if (L) {
    const reason = L.reason ? `<span class="u-reason">${esc(L.reason)}</span>` : "";
    if (u.auto && ready && !u.admin) return ["new", I.arrowUp, `${v} is ready` + levelChip(L.level), reason || "Installs by itself when you're not using ClarityNet",
      uBtn("install", "Install now", true) + laterMenu(L) + whatsNew, ""];
    if (u.limited && !ready) return ["new", I.gauge, `Version ${v} is available` + levelChip(L.level), reason || `You're on a limited connection${info("limiteddata")}`,
      uBtn(u.auto ? "download" : "install", `${u.auto ? "Download anyway" : "Update"} (${sized})`, true) + laterMenu(L) + whatsNew, ""];
    const note = [released(L.published), sized].filter(Boolean).join(" · ") + (u.admin ? " · Windows asks for administrator approval" : "");
    return ["new", I.arrowUp, `Version ${v} is available` + levelChip(L.level), reason || note,
      uBtn("install", "Update", true, u.admin ? I.shield : "") + laterMenu(L) + whatsNew, ""];
  }
  if (!u.checks) return ["off", I.belloff, "Update checks are turned off", "Turned off when ClarityNet was started", uBtn("check", "Check now"), ""];
  return ["ok", I.check, "You're using the latest version",
    `<span class="u-ver">${esc(S.version)}</span> · <span data-checked>${u.checked ? "Checked " + ago(u.checked) : "Checks once a day"}</span>`, uBtn("check", "Check now"), ""];
}

function updateSection() {
  const u = upd();
  if (!u) return "";
  let [cls, icon, title, small, acts, more] = updateView(u);
  if (updChecking) acts = `<button class="btn sm" type="button" disabled><span class="u-spin"></span>Checking</button>`;
  const L = u.latest, notes = updNotes && L && L.notes.length ? L.notes : null, many = notes && notes.length > 6;
  const card = `<div class="u-card is-${cls}"><span class="u-ico">${icon}</span><div class="u-txt"><b>${title}</b><small>${small}</small>${more}</div>`
    + (acts ? `<div class="u-acts">${acts}</div>` : "") + "</div>"
    + (notes ? `<div class="u-notes${updNotes === "all" ? " all" : ""}"><ul>${notes.map(n => `<li>${esc(noteLine(n))}</li>`).join("")}</ul>`
      + (many && updNotes !== "all" ? `<button class="btn sm" type="button" data-upd="all">Show all (${notes.length})</button>` : "")
      + (L.url ? `<a class="u-link" href="${esc(L.url)}" target="_blank" rel="noopener">Full notes on GitHub${I.ext}</a>` : "") + "</div>" : "");
  const self = ["installer-user", "installer-all", "pyz", "pip", "demo"].includes(u.how);
  const auto = self ? setRow("Automatic updates", "autoupdate",
    `<button class="switch" type="button" role="switch" data-upd="auto" aria-checked="${u.auto}" aria-label="Automatic updates"${u.locked ? " disabled" : ""}><span class="track"><span class="thumb"></span></span></button>`,
    u.locked ? "Set when ClarityNet was started" : u.auto ? (u.admin ? "Downloads by itself; installing needs administrator approval" : "Installs when you're not using it")
      : "Checks every day and asks you first") : "";
  return card + auto;
}

/* The one notice on the main page about updates, or null. */
function updateNotice() {
  const u = upd();
  if (!u || !u.notice) return null;
  const L = u.latest, v = esc(L ? L.version : u.updated), chipped = L ? levelChip(L.level) : "";
  const crit = L && L.level === "critical", reason = L && L.reason ? esc(L.reason) : "";
  const parts = {
    updated: ["is-ok", I.check, `ClarityNet updated to ${esc(u.updated)}`, "Your names, groups and history are all here",
              (u.notes.length ? uBtn("whatsnew", "What's new") : "") + `<button class="ghost wo-x" type="button" data-upd="seen" aria-label="Close" title="Close">${I.close}</button>`],
    countdown: ["", I.refresh, `Restarting to update in <b class="u-count" data-countdown>${Math.max(0, Math.round(u.countdown - Date.now() / 1000))}</b> s`,
                `ClarityNet ${v} · back in a few seconds`, uBtn("install", "Restart now", true) + (L ? laterMenu(L) : "")],
    available: ["", I.arrowUp, `ClarityNet ${v} is available` + chipped, reason || [released(L && L.published), L && L.size ? fileSize(L.size) : ""].filter(Boolean).join(" · "),
                (u.can ? uBtn("install", "Update", true, u.admin ? I.shield : "") : uBtn("how", "How to update", true)) + (L ? laterMenu(L) : "")],
    ready: ["", I.arrowUp, `ClarityNet ${v} is ready to install` + chipped, reason || (u.admin ? "Windows asks for administrator approval" : "It takes a few seconds"),
            uBtn("install", "Update", true, u.admin ? I.shield : "") + (L ? laterMenu(L) : "")],
    limited: ["", I.gauge, `ClarityNet ${v} is ready to download` + chipped, reason || "You're on a limited connection",
              uBtn("download", `Download (${L ? fileSize(L.size) : ""})`, true) + (L ? laterMenu(L) : "")],
    failed: ["is-warn", I.alert, "The update didn't finish", `ClarityNet ${esc(S.version)} still runs. Your data is safe.`,
             uBtn("install", "Try again", true) + (L ? laterMenu(L) : "")],
  }[u.notice];
  if (!parts) return null;
  const [cls, icon, title, small, acts] = parts;
  return {cls: cls || (crit ? "is-crit" : ""), html: `<span class="wo-icon">${icon}</span><div><b>${title}</b><small>${small}</small></div><div class="u-acts">${acts}</div>`};
}

async function checkNow() {
  if (updChecking) return;
  updChecking = true;
  renderSettings();
  const began = Date.now();
  let answer = null;
  try { answer = await api("/api/update", "POST", {action: "check"}); }
  catch (err) { toast(err.fromScanner ? err.message : "The scanner has stopped"); }
  await sleep(Math.max(0, 600 - (Date.now() - began)));      // a spinner that flashes for a moment looks broken
  updChecking = false;
  if (answer) { S = answer; render(true); bar(); }
  else renderSettings();
  const u = upd();
  if (answer && u && !u.latest && !u.problem && u.how !== "source") toast("You're using the latest version", I.check);
}

async function copyDetails() {
  const u = upd(), text = u && u.problem ? `${u.problem.text}\n${u.problem.details}` : "";
  try { await navigator.clipboard.writeText(text); toast("Details copied", I.check); } catch (err) { toast("Couldn't copy the details"); }
}

function updClick(event) {
  const later = event.target.closest("[data-later]"), button = event.target.closest("[data-upd]");
  const u = upd();
  if (later) {
    closeMenu();
    return change("/api/update", {action: "later", for: later.dataset.later}, LATER_DONE[later.dataset.later]());
  }
  if (!button || !u || button.disabled) return;
  const what = button.dataset.upd, L = u.latest;
  if (what === "later") {        // under the button, moved left just enough to stay on the screen
    const menu = button.nextElementSibling;
    toggleMenu(button);
    if (!menu.hidden) {           // offsetWidth: the real width, not scaled by the opening animation
      const left = button.getBoundingClientRect().left;
      menu.style.left = Math.max(8 - left, Math.min(0, innerWidth - 8 - left - menu.offsetWidth)) + "px";
    }
    return;
  }
  if (what === "notes") { updNotes = updNotes ? false : true; return renderSettings(); }
  if (what === "all") { updNotes = "all"; return renderSettings(); }
  if (what === "whatsnew") return openNotes(u.updated, u.notes, L && L.url);
  if (what === "seen") return change("/api/update", {action: "seen"});
  if (what === "details") return copyDetails();
  if (what === "check") return checkNow();
  if (what === "how") return openSettings();
  if (what === "auto") return change("/api/settings", {updates: !u.auto}, u.auto ? "Automatic updates off" : "Automatic updates on");
  if (what === "cancel") return change("/api/update", {action: "cancel"}, "Download stopped");
  if (what === "download") return change("/api/update", {action: "download"}, `Downloading ClarityNet ${L ? L.version : ""}`).then(poll);
  if (what === "install") {     // then poll quickly: the progress, the installing card, the new version
    installAsked = true;
    if (u.ready || u.notice === "countdown") return change("/api/update", {action: "install"}).then(poll);
    return change("/api/update", {action: "install"}, `Downloading ClarityNet ${L ? L.version : ""}`).then(poll);
  }
}
$("watch-offer").addEventListener("click", updClick);
$("set-body").addEventListener("click", updClick);

/* ---------- the installing card, and coming back on the new version ---------- */
function runHTML(version) {
  return `<h2 id="upd-run-title">Updating to ${esc(version)}</h2><ol class="u-steps">`
    + ["Saving your data", "Installing", "Starting again"].map((text, i) => `<li data-step="${i + 1}"><span class="u-dot">${I.check}</span>${text}</li>`).join("")
    + `</ol><p class="u-run-note">This page reconnects by itself.${info("updating")}</p>`;
}
function markRun(step) {
  runStep = step;
  $("upd-run").querySelectorAll("[data-step]").forEach(li => {
    const n = +li.dataset.step;
    li.classList.toggle("done", n < step);
    li.classList.toggle("now", n === step);
  });
}
function openRun(version) {
  updating = true;
  const box = $("upd-run");
  box.innerHTML = runHTML(version);
  if (!box.open) box.showModal();
  markRun(1);
  clearTimeout(runTimer);
  setTimeout(() => { if (updating && runStep < 2) markRun(2); }, 1500);
  const u = upd();             // Windows checks a new installer before it runs, which can take a minute
  runTimer = setTimeout(lostRun, u && u.how.startsWith("installer") ? 180000 : 120000);
}
/* Two minutes (three for an installer) and no answer: say how to start ClarityNet again. */
function lostRun() {
  const u = upd(), how = (u && START_AGAIN[u.how]) || "Start ClarityNet again.";
  $("upd-run").innerHTML = `<h2 id="upd-run-title">ClarityNet hasn't come back</h2><p class="u-run-note">${esc(how)} Your data is safe.</p>`
    + `<div class="u-acts">${uBtn("reload", "Try again", true)}${uBtn("close", "Close")}</div>`;
}
$("upd-run").addEventListener("click", event => {
  const button = event.target.closest("[data-upd]");
  if (button && button.dataset.upd === "reload") location.reload();
  else if (button && button.dataset.upd === "close") { updating = false; $("upd-run").close(); }
});
$("upd-run").addEventListener("cancel", event => { if (updating) event.preventDefault(); });   // Escape can't stop an update

/* Every new state: a new version answers (reload: its page is new too), or an install starts. */
function watchUpdate() {
  if (SNAPSHOT || !S) return;
  if (!pageVersion) pageVersion = S.version;
  else if (S.version !== pageVersion) {
    pageVersion = S.version;
    if ($("upd-run").open) markRun(4);
    try { sessionStorage.setItem("claritynet:updated", S.version); } catch (err) { /* private mode */ }
    setTimeout(() => location.reload(), calm ? 0 : 700);
    return;
  }
  const u = upd();
  if (u && u.status === "idle" && !updating) installAsked = false;        // it didn't go ahead (a problem, or cancelled)
  if (u && u.status === "installing" && !updating) openRun(u.latest ? u.latest.version : "");
}
/* The program stopped answering: during an update that is step 2. It may stop before the page saw "installing"
   (a quick switch): right after an Update click, or while it was checking or installing, that is an update too. */
function lostDuringUpdate() {
  const u = upd();
  if (!updating && u && (installAsked || ["verifying", "installing"].includes(u.status))) openRun(u.latest ? u.latest.version : "");
  if (updating && runStep < 2) markRun(2);
  return updating;
}

/* ---------- What's new ---------- */
function openNotes(version, notes, url) {
  const box = $("upd-notes");
  box.innerHTML = `<header><h2 id="upd-notes-title">What's new in ${esc(version)}</h2><button class="ghost" type="button" data-close aria-label="Close">${I.close}</button></header>`
    + `<ul>${(notes || []).map(n => `<li>${esc(noteLine(n))}</li>`).join("")}</ul>`
    + `<footer>${url ? `<a class="btn sm" href="${esc(url)}" target="_blank" rel="noopener">Full notes on GitHub${I.ext}</a>` : ""}<button class="btn sm solid" type="button" data-close>Close</button></footer>`;
  box.showModal();
}
$("upd-notes").addEventListener("click", event => {
  if (event.target === $("upd-notes") || event.target.closest("[data-close]")) $("upd-notes").close();
});

/* Once a second (with the bar): the countdown, and "Checked 2 min ago" while Settings is open. */
function tickUpdate() {
  const u = upd();
  if (!u) return;
  const count = document.querySelector("[data-countdown]");
  if (count && u.countdown) setText(count, String(Math.max(0, Math.round(u.countdown - Date.now() / 1000))));
  const checked = settingsOpen && document.querySelector("[data-checked]");
  if (checked && u.checked) setText(checked, "Checked " + ago(u.checked));
}
