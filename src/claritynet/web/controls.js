/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- actions ---------- */
rows.addEventListener("mouseover", event => {
  const row = event.target.closest("[data-key]");
  if (row && !row.classList.contains("hot")) setHot(row.dataset.key);
});
rows.addEventListener("mouseleave", () => setHot(null));
/* The table header sticks under the tabs and the tools; the tools wrap to two lines on narrow screens. */
if ("ResizeObserver" in window) new ResizeObserver(([entry]) => document.documentElement.style.setProperty("--tools-h", entry.target.offsetHeight + "px")).observe($("tools"));
rows.addEventListener("focusout", () => setTimeout(() => { if (deferred && !rows.contains(document.activeElement)) render(); }, 0));

rows.addEventListener("click", event => {
  if (event.target.closest(".fold-btn")) {
    awayOpen = !awayOpen;
    keep.set("away-open", awayOpen ? "yes" : "no");
    return renderList();
  }
  const row = event.target.closest("[data-key]");
  if (!row) return;
  const key = row.dataset.key, d = device(key);
  const copyBtn = event.target.closest("[data-copy]");
  if (copyBtn) return copy(copyBtn.dataset.copy);
  const act = event.target.closest("[data-act]");
  if (act && d) {
    const what = act.dataset.act;
    if (what === "save") change("/api/device", {key, label: row.querySelector(".nm").value}, "Name saved");
    else if (what === "known") change("/api/device", {key, known: !d.known}, d.known ? "Marked as unknown" : "Marked as known");
    else if (what === "wake") change("/api/wake", {key}, "Wake signal sent");
    else if (what === "ping") pingNow(key);
    else if (what === "services") {
      if (d.checking) return;                   // one check at a time; the line shows its progress
      const deep = !!act.dataset.deep;
      change("/api/services", deep ? {key, deep} : {key}, deep ? `Checking about 100 ports on ${d.name}, slowly` : `Checking ${d.name}, slowly`);
    }
    else if (what === "clear-device") {
      if (act.dataset.sure) change("/api/clear", {what: "device", key}, "History cleared for " + d.name);
      else sure(act, "Click again to clear its history");
    }
    else if (what === "watch") change("/api/device", {key, watch: !d.watch}, d.watch ? "Stopped watching " + d.name : `Watching ${d.name}` + alertHint("watch"));
    else if (what === "important") change("/api/device", {key, important: d.important ? 0 : 15}, d.important ? `${d.name} is no longer important` : `Alert if ${d.name} is offline for 15 min` + alertHint("important"));
    else if (what === "important-time") change("/api/device", {key, important: +act.dataset.min}, `Alert if ${d.name} is offline for ${act.dataset.min} min`);
    else if (what === "open-files" || what === "open-rdp") openOnComputer(key, what === "open-files" ? "files" : "rdp");
    else if (what === "forget") {
      if (act.dataset.sure) { open.delete(key); change("/api/forget", {key}, "Forgot " + d.name); }
      else { act.dataset.sure = "1"; act.innerHTML = `${I.trash} Click again to forget`; setTimeout(() => { if (act.isConnected) { delete act.dataset.sure; act.innerHTML = `${I.trash} Forget`; } }, 3500); }
    }
    return;
  }
  if (event.target.closest("a,button:not(.chev),input,select,textarea,label") || String(getSelection())) return;
  if (event.target.closest(".main")) toggle(row);
});
rows.addEventListener("change", event => {
  const select = event.target.closest('select[data-act="kind"]');
  if (select) change("/api/device", {key: select.closest("[data-key]").dataset.key, kind: select.value}, "Type saved");
  const link = event.target.closest('select[data-act="link"]');
  if (link) change("/api/device", {key: link.closest("[data-key]").dataset.key, link: link.value}, "Connection saved");
  const note = event.target.closest("textarea.note");
  if (note) change("/api/device", {key: note.closest("[data-key]").dataset.key, note: note.value}, "Note saved");
  const grp = event.target.closest("input.grp");
  if (grp) change("/api/device", {key: grp.closest("[data-key]").dataset.key, group: grp.value}, grp.value.trim() ? "Group saved" : "Group removed");
});
rows.addEventListener("keydown", event => {
  if (event.key === "Enter" && event.target.matches(".nm")) {
    event.preventDefault();
    change("/api/device", {key: event.target.closest("[data-key]").dataset.key, label: event.target.value}, "Name saved");
  }
});

$("q").addEventListener("input", event => { query = event.target.value.trim().toLowerCase(); renderList(); });
$("seg").addEventListener("click", event => {
  const button = event.target.closest("[data-filter]");
  if (!button) return;
  filter = button.dataset.filter;
  render(true);
});
$("sort").value = order;
$("sort").addEventListener("change", event => { order = event.target.value; keep.set("sort", order); renderList(); });
$("clear").addEventListener("click", () => { query = ""; $("q").value = ""; filter = "all"; render(true); });
$("later").addEventListener("click", () => {
  keep.set("later", toReview().filter(d => !d.away && !d.new).map(d => d.key).join(","));
  render(true);
});
$("known-all").addEventListener("click", () => {
  const keys = S.devices.filter(d => d.new).map(d => d.key);
  if (keys.length) change("/api/known", {keys}, keys.length === 1 ? "Marked as known" : `${keys.length} devices marked as known`);
});

$("scan").innerHTML = I.refresh;
$("ro-tag").innerHTML = `${I.eye}<span>Viewing only</span>${info("viewer")}`;
$("scan").addEventListener("click", scan);
/* A button that asks once more before doing something that can't be undone. */
function sure(button, text) {
  const was = button.innerHTML;
  button.dataset.sure = "1";
  button.textContent = text;
  setTimeout(() => { if (button.isConnected && button.dataset.sure) { delete button.dataset.sure; button.innerHTML = was; } }, 3500);
}
/* The theme changes with a circle that grows from the control that was used. */
function setTheme(next, from) {
  theme = next;
  keep.set("theme", theme);
  if (!document.startViewTransition || calm) return paintTheme();
  const r = from.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
  const radius = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
  document.documentElement.classList.add("vt");
  const move = document.startViewTransition(() => paintTheme());
  move.ready.then(() => document.documentElement.animate(
    {clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${radius}px at ${x}px ${y}px)`]},
    {duration: 700, easing: "cubic-bezier(.2,.7,.2,1)", pseudoElement: "::view-transition-new(root)"})).catch(() => {});
  move.finished.catch(() => {}).finally(() => document.documentElement.classList.remove("vt"));
}

async function openOnComputer(key, what) {
  try { await api("/api/open", "POST", {key, what}); toast(what === "files" ? "Opening shared files" : "Opening remote desktop"); }
  catch (err) { toast(err.fromScanner ? err.message : "The scanner has stopped"); }
}

/* Menus (export, networks, view options) open under their button; one at a time. */
function closeMenu() {
  document.querySelectorAll(".drop > .menu").forEach(menu => { menu.hidden = true; menu.previousElementSibling.setAttribute("aria-expanded", "false"); });
}
function toggleMenu(button, fill) {
  const menu = button.nextElementSibling, opening = menu.hidden;
  closeMenu();
  if (!opening) return;
  if (fill) fill();
  menu.hidden = false;
  button.setAttribute("aria-expanded", "true");
  const first = (finePointer && menu.querySelector("[data-autofocus]"))       // a search box: type at once (not on phones: no keyboard pop-up)
    || menu.querySelector("[role=menuitemradio][aria-checked=true]") || menu.querySelector("[role^=menuitem]:not([hidden]), select");
  if (first) first.focus();
}
$("export").innerHTML = I.down;
$("export").addEventListener("click", () => toggleMenu($("export")));
$("net").addEventListener("click", () => toggleMenu($("net"), networkMenu));
$("net-menu").addEventListener("click", event => {
  const t = event.target, pick = t.closest("[data-net]"), rename = t.closest("[data-rename]"), forget = t.closest("[data-forget]"), bell = t.closest("[data-bell]");
  if (t.closest(".nm-input, .nm-search")) return;
  if (bell) ringBell(bell.dataset.bell);
  else if (t.closest("[data-notify]")) alertsOn();
  else if (rename) renameInPlace(rename.dataset.rename, $("net-menu").querySelector(".nm-list"), networkMenu);
  else if (forget) forgetNetwork(forget);
  else if (t.closest("[data-manage]")) { const q = $("nm-q") ? $("nm-q").value : ""; closeMenu(); openSettings("networks", {query: q}); }
  else if (pick) { closeMenu(); if (pick.dataset.net !== S.viewing) showNetwork(pick.dataset.net); }
});
$("net-menu").addEventListener("input", event => { if (event.target.id === "nm-q") networkMenu(); });
$("net-menu").addEventListener("keydown", event => {           // Enter in the search box opens the first match
  const first = event.key === "Enter" && event.target.id === "nm-q" && $("net-menu").querySelector(".nm-list [data-net]");
  if (first) { event.preventDefault(); first.click(); }
});
$("net-on").addEventListener("click", () => change("/api/network", {id: S.viewing, alerts: true}, "Alerts on for this network"));
$("net-off").addEventListener("click", () => change("/api/network", {id: S.viewing, alerts: false}));
$("back-net").addEventListener("click", () => showNetwork(""));
$("export-menu").addEventListener("click", async event => {
  const item = event.target.closest("[data-export]");
  if (!item) return;
  closeMenu();
  let blob;
  if (item.dataset.export === "csv") {
    const iso = t => t ? new Date(t * 1000).toISOString() : "";
    blob = csv([["Name", "Type", "Group", "Status", "IP address", "Hardware address", "Maker", "Host name", "Answer ms", "Known", "First seen", "Last seen", "Note"]]
      .concat(S.devices.map(d => [d.name, kindName(d.kind), d.group, d.self ? "This computer" : d.away ? "Away" : d.responding ? "Online" : "Quiet",
        d.ip, d.mac, d.vendor, d.host, d.ms == null ? "" : d.ms, d.known ? "yes" : "no", iso(d.first_seen), iso(d.last_seen), d.note])));
  } else {
    try {
      const res = await fetch(BASE + "/api/export", {headers: Object.assign({"X-ClarityNet": "1"}, viewNet ? {"X-ClarityNet-Net": viewNet} : {}), cache: "no-store"});
      if (res.status === 401) return signedOut();
      if (!res.ok) throw new Error("export failed");
      blob = new Blob([await res.text()], {type: "text/html"});
    } catch (err) { halted(); return toast("The scanner has stopped"); }
  }
  saveFile(blob, "", item.dataset.export);
});

$("get-makers").addEventListener("click", async event => {
  const button = event.currentTarget;
  button.disabled = true;
  button.textContent = "Downloading";
  try {
    S = await api("/api/makers", "POST");
    render(true);
    toast("Maker names added", I.check);
  } catch (err) {
    toast(err.fromScanner ? err.message : "The scanner has stopped");
    button.disabled = false;
    button.textContent = "Get maker names";
  }
});

document.addEventListener("keydown", event => {
  if (locked) return;                                           // the sign-in card: keys are for its form
  const typing = event.target.matches("input, textarea, select");
  if (event.key === "Escape") {
    const tipShown = pop.classList.contains("show");
    hideTip();
    if (document.querySelector("dialog[open]")) return;          // the dialog closes itself; what is under it stays
    if (settingsOpen) {                                          // a tip, then a menu, then Settings' own steps (settings.js)
      if (tipShown) return;
      if (document.querySelector(".drop > .menu:not([hidden])")) return closeMenu();
      return settingsEscape(event);
    }
    closeMenu();
    closeSettings();
    closeWho();
    if (event.target === $("q") && $("q").value) { $("q").value = ""; query = ""; renderList(); }
    else if (typing) event.target.blur();
    return;
  }
  if (typing || event.ctrlKey || event.metaKey || event.altKey) return;
  if (settingsOpen && event.key !== ",") return;                // Settings is a dialog: the page's keys wait
  if (event.key === "/") { event.preventDefault(); $("q").focus(); }
  else if (event.key === "r" || event.key === "R") scan();
  else if (event.key === "," && !SNAPSHOT) settingsOpen ? closeAsked() : openSettings();
  else if ((event.key === "n" || event.key === "N") && !whoOpen) openWho("review");
  else if ((event.key === "f" || event.key === "F") && !whoOpen) openWho("find");
  else if (event.key >= "1" && event.key <= "3") showView(VIEWS[+event.key - 1]);
});

/* Once a second: count down. Every few seconds: pick up scans the scanner started on its own. */
if (!SNAPSHOT) setInterval(() => { if (!document.hidden) { bar(); tickUpdate(); } }, 1000);
/* Once stopped, look for the scanner every 12 seconds (every 3 during an update), so a restart brings the page back to life. */
let tick = 0;
if (!SNAPSHOT) setInterval(() => { if (!polling && !document.hidden && (!stopped || updating || ++tick % 4 === 0)) poll(); }, 3000);
/* Keep the "away 5 min ago" times fresh without disturbing anyone: once a minute, and when the tab is shown again. */
function freshAway() { if (S && !S.scanning && S.devices && S.devices.some(d => d.away)) render(); }
/* Back on the tab: catch up at once instead of at the next tick. */
if (!SNAPSHOT) document.addEventListener("visibilitychange", () => { if (!document.hidden) { bar(); freshAway(); if (!stopped) poll(); } });
if (!SNAPSHOT) setInterval(() => { if (!document.hidden) freshAway(); }, 60000);

fillInfo(document);
$("q").insertAdjacentHTML("afterend", I.search);
$("foot-meta").innerHTML = `<span>${SNAPSHOT ? "Saved report" : "Stays on this computer"}${info("about")}</span><span>Keyboard${info("keys")}</span>`;
$("year").textContent = new Date().getFullYear();
/* A saved report says which ClarityNet made it, in a light line under the footer. */
if (SNAPSHOT && SNAPSHOT.version) {
  $("made-with").textContent = `Made with ClarityNet ${SNAPSHOT.version}` + (SNAPSHOT.build ? ` (build ${SNAPSHOT.build})` : "");
  $("made-with").hidden = false;
}
$("group").addEventListener("change", event => { groupSel = event.target.value; renderList(); });
/* Compact rows fit about twice as many devices on screen. */
let compact = keep.get("density", "roomy") === "compact";
function paintDensity() {
  document.querySelector(".list").classList.toggle("compact", compact);
  $("density").setAttribute("aria-checked", String(compact));
}
$("density").addEventListener("click", () => { compact = !compact; keep.set("density", compact ? "compact" : "roomy"); paintDensity(); });
/* The View button: group, sort and row size. A group that filters the list also shows as a chip beside it. */
$("view-btn").innerHTML = `${I.sliders}<span>View</span>`;
$("view-btn").addEventListener("click", () => toggleMenu($("view-btn")));
$("chips").addEventListener("click", event => { if (event.target.closest("[data-chip]")) { groupSel = ""; $("group").value = ""; renderList(); } });
paintDensity();

/* Phones show a mini radar next to the count; a tap grows it to full size, another tap shrinks it. */
const phone = matchMedia("(max-width: 760px)");
$("dial").addEventListener("click", event => {
  if (!phone.matches) return;
  const hero = document.querySelector(".hero"), big = hero.classList.contains("big");
  if (!big) { event.stopPropagation(); event.preventDefault(); }       // the first tap only grows it
  else if (event.target.closest(".hit, .info, .inet")) return;        // when big, dots open their device
  const flip = () => { hero.classList.toggle("big", !big); setHot(null); };
  if (!document.startViewTransition || calm) return flip();
  const move = document.startViewTransition(flip);
  move.ready.catch(() => {});                 // the browser may skip the animation (for example, the page height changed)
  move.finished.catch(() => {});
}, true);
showView(view);
if (view === "insights") growCharts();
paintTheme();
$("gear").innerHTML = I.gear;
const THEMES = ["auto", "light", "dark"];
$("theme").hidden = !SNAPSHOT;
$("theme").addEventListener("click", event => setTheme(THEMES[(THEMES.indexOf(theme) + 1) % 3], event.currentTarget));
$("settings").inert = true;
if (!calm) startRadar();
if (SNAPSHOT) { S = SNAPSHOT; draw(SNAPSHOT); } else { bar(); poll(); }
/* The page reloaded itself on a new version (updates.js), or after setup (auth.js): say so once. */
try {
  const updated = sessionStorage.getItem("claritynet:updated");
  if (updated) { sessionStorage.removeItem("claritynet:updated"); toast(`Updated to ${updated}`, I.check); }
  if (sessionStorage.getItem("claritynet:welcome")) {
    sessionStorage.removeItem("claritynet:welcome");
    toast(homeTipWanted() ? "You're all set" : "Bookmark this page, or add it to your home screen.", I.star, 7000);   // phones get the home screen tip
  }
} catch (err) { /* private mode */ }
/* Server mode, back to this page after signing out: never show a stale copy. */
if (!SNAPSHOT) addEventListener("pageshow", event => { if (event.persisted) location.reload(); });
