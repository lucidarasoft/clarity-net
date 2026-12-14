/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- settings panel (the gear): a short list of categories, each one a page; every form is a page of its own ----------
   Narrow (under 1100 px): one page at a time, pushed in from the right. Wide: the list is a rail on the left and the
   page sits beside it. setStack holds the pages that are open, the list first: ["", "alerts", "alerts/channel"]. Each
   level is one history entry ({settings: stack, depth}), so Back (the button, Escape, the browser, a phone's gesture)
   goes up one level; popstate shows exactly the state it gets, so a resize or a reload never leaves Back out of step.
   Family view and saved reports have one short flat page (flat), with no list. */
let settingsOpen = false, beforeSettings = null;
let setStack = [""], setDepth = 0, lastCat = "", shownPath = null, shownLayer = null;
/* formDirty: something was typed in the form page that shows; leaveAsked: when "Press again" was said; byApp: the
   next popstate comes from Settings' own Back (it slides, a browser Back fades); railTo: a rail click waiting for the
   history to go back to the first level; pendingFocus: what gets the focus when the next page shows. */
let formDirty = false, leaveAsked = 0, byApp = false, railTo = "", pendingFocus = "";
const wideMQ = matchMedia("(min-width: 1100px)");
const flat = () => readOnly();
const wideOn = () => wideMQ.matches && !flat();

const CAT_ICONS = {
  general: `<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>`,
  scanning: `<circle cx="12" cy="12" r="8.5"/><path d="M12 12l5.2-5.2M12 7.5a4.5 4.5 0 1 0 4.5 4.5"/>`,
  alerts: `<path d="M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 1.5h-15zM10 20.5a2.2 2.2 0 0 0 4 0"/>`,
  networks: `<path d="M2.5 9.2a13.5 13.5 0 0 1 19 0M5.6 12.6a9 9 0 0 1 12.8 0M8.8 15.9a4.6 4.6 0 0 1 6.4 0"/><circle cx="12" cy="19.2" r="1.2" fill="currentColor" stroke="none"/>`,
  family: `<circle cx="9" cy="8.5" r="3"/><path d="M3.5 19.5a5.5 5.5 0 0 1 11 0M15.5 5.8a3 3 0 0 1 0 5.4M17.5 14.3a5.5 5.5 0 0 1 3 5.2"/>`,
  security: `<path d="M12 3.5l7 2.8v5.2c0 4.3-2.9 7.6-7 9-4.1-1.4-7-4.7-7-9V6.3z"/><path d="M9 12l2.2 2.2L15.5 10"/>`,
  apps: `<path d="M10 14l4-4M10.6 6.6l1.7-1.7a4 4 0 0 1 5.7 5.7l-1.7 1.7M13.4 17.4l-1.7 1.7a4 4 0 0 1-5.7-5.7l1.7-1.7"/>`,
  data: `<ellipse cx="12" cy="6" rx="7" ry="2.5"/><path d="M5 6v12c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5V6M5 12c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5"/>`,
  about: `<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5.5"/><circle cx="12" cy="7.9" r="1" fill="currentColor" stroke="none"/>`,
  quit: `<path d="M12 3.5v8M7 6.5a7 7 0 1 0 10 0"/>`,
};
const CATS = [["general", "General"], ["scanning", "Scanning"], ["alerts", "Alerts"], ["networks", "Networks"],
              ["family", "Family view"], ["security", "Security"], ["apps", "Integrations"], ["data", "Data and backup"], ["about", "About and updates"]];
const SERVER_CATS = ["family", "security", "apps"];
const catsShown = () => CATS.filter(([key]) => !SERVER_CATS.includes(key) || (S && S.server));
const catTitle = key => key === "about" && !S.update ? "About" : CATS.find(([k]) => k === key)[1];
/* The pages under a category. `form`: drawn once on entry, never by a poll, and asks before what was typed is lost.
   `ok`: the page still has what it shows (else Settings goes to its parent). */
const SUBS = {
  "general/server": {title: () => svGone ? "Server mode" : S.server || svOff(S.boot) ? "Turn off server mode?" : "Turn on server mode?", form: true,
                     ok: () => !!svGone || !!S.boot && (S.boot.state === "server" ? S.boot.by === "task" : S.boot.can !== "no")},
  "general/stop": {title: () => svGone ? "Stop ClarityNet" : "Stop ClarityNet?", form: true, ok: () => !!svGone || !!S.boot && S.boot.by === "task"},
  "alerts/add": {title: () => "Add a channel"},
  "alerts/channel": {title: () => channelForm.id ? "Edit channel" : "Add " + CHANNEL_KINDS[channelForm.kind].name, form: true,
                   ok: () => !!channelForm && (!channelForm.id || !!channelOf(channelForm.id))},
  "family/password": {title: () => famMade ? "Share with family" : famForm === "on" ? "Turn on family view" : "New family password", form: true, ok: () => !!(famForm || famMade)},
  "security/password": {title: () => noPassword() ? "Set password" : "Change password", form: true, ok: () => pwOpen},
  "security/two-step": {title: () => "Two-step verification", form: true, ok: () => !!(twoSetup || twoCodes || twoOff || twoAsk)},
  "security/devices": {title: () => "Signed in"},
  "security/log": {title: () => "Activity"},
  "apps/mqtt": {title: () => "Home Assistant (MQTT)", form: true, ok: () => mqForm && !!S.mqtt},
  "apps/token": {title: () => tokenMade ? "Your new token" : "New token", form: true, ok: () => tokenForm || !!(tokenMade && !tokenMade.metrics)},
  "apps/metrics-token": {title: () => "Token for Prometheus", form: true, ok: () => mxAsk || !!(tokenMade && tokenMade.metrics)},
};
const LINKABLE = ["security/devices", "security/log"];          // sub pages a #settings/... link can open (the rest need a click first)
const isForm = path => !!(SUBS[path] && SUBS[path].form);
const catOf = path => path.split("/")[0];

function pathOK(path) {
  if (!path) return true;
  if (!S || flat() || !catsShown().some(([key]) => key === catOf(path))) return false;
  const sub = SUBS[path];
  return path === catOf(path) || (!!sub && (!sub.ok || sub.ok()));
}
const trimStack = stack => { let n = 1; while (n < stack.length && pathOK(stack[n])) n++; return [""].concat(stack.slice(1, n)); };
/* The page on screen: the top of the stack; on a wide screen the list is a rail, so it shows the last category. */
function curPath() {
  const top = setStack[setStack.length - 1];
  if (top || !wideOn()) return top;
  return lastCat && pathOK(lastCat) ? lastCat : "general";
}
const fullStack = () => wideOn() && setStack.length < 2 ? ["", curPath()] : setStack;
function stackFor(path) {
  if (!path) return [""];
  const cat = catOf(path);
  return path === cat ? ["", cat] : ["", cat, path];
}
function hashFor(stack) {
  for (let i = stack.length - 1; i > 0; i--) if (!SUBS[stack[i]] || LINKABLE.includes(stack[i])) return "#settings/" + stack[i];
  return "#settings";
}
/* One history entry per level: pushed going down, replaced for a sibling (a rail click). Flat pages keep the address. */
function record(stack, push) {
  if (push) setDepth++;
  history[push ? "pushState" : "replaceState"]({settings: stack, depth: setDepth}, "", flat() ? undefined : location.pathname + location.search + hashFor(stack));
}
/* #settings/<path> in the address: the page it names, or "" for the list; null when it is not a Settings link. */
function settingsHash() {
  const m = /^#settings(?:\/([a-z/-]+))?$/.exec(location.hash);
  return m ? m[1] || "" : null;
}

/* ---------- opening, moving and closing ---------- */
/* `path`: open straight on that page ("" or none: the list, or on a wide screen the last category). opts: query and
   filter (Networks), flash (a row to light up: "internet"), focus (a selector). Already open: go there. */
function openSettings(path, opts) {
  opts = opts || {};
  if (!S) return;
  if (settingsOpen) return path ? goTo(path, opts) : null;
  openAt(stackFor(flat() ? "" : path || ""), 0, opts);
}

function openAt(stack, depth, opts) {
  settingsOpen = true;
  beforeSettings = document.activeElement;
  setDepth = depth;
  setStack = trimStack(stack);
  if (wideOn() && setStack.length < 2) setStack = ["", curPath()];      // a wide screen opens on a category
  if (!depth) record(setStack, true);
  else if (setStack.length !== stack.length) record(setStack, false);
  applyOpts(opts || {});
  const drawer = $("settings");
  document.querySelectorAll(".wrap > header, .wrap > main, .wrap > footer").forEach(el => { el.inert = true; });
  shownPath = shownLayer = null;
  for (const el of layers()) el.classList.remove("on", "left");
  if (!calm) {                             // the list rises in once, on opening; refreshes and Back don't replay it
    drawer.classList.add("anim");
    setTimeout(() => drawer.classList.remove("anim"), 1200);
  }
  drawer.inert = false;
  drawer.setAttribute("aria-hidden", "false");
  drawer.classList.add("open");
  $("scrim").classList.add("open");
  paint("instant", "", opts);
}

function applyOpts(opts) {
  if (opts.query != null || opts.filter) { netQuery = opts.query || ""; netFilter = opts.filter || "all"; netShow = NET_PAGE; }
  if (opts.focus) pendingFocus = opts.focus;
}

/* Go to a page from the one that shows. A category clicked in the wide rail is a sibling (replaces this level); the
   rest goes one level down. `replaceTop`: take the place of the page that shows (the kind list, once a kind is picked). */
function goTo(path, opts) {
  opts = opts || {};
  if (!pathOK(path)) return;
  const cur = curPath(), cat = !path.includes("/");
  if (path === cur && !opts.replaceTop) { applyOpts(opts); if (path === "networks") renderNets(); return flashRow(opts.flash); }
  if (wideOn() && cat && opts.rail) {
    if (askLeave()) return;
    applyOpts(opts);
    if (setDepth > 1) { railTo = path; history.go(-(setDepth - 1)); return; }        // popstate shows it
    return show(["", path], "switch", true);
  }
  applyOpts(opts);
  const base = opts.replaceTop ? fullStack().slice(0, -1) : fullStack();
  const stack = cat && !wideOn() && cur === "" ? ["", path] : base.concat(path);
  leaveGone(stack);
  setStack = stack;
  record(stack, !opts.replaceTop);
  paint("push", cur, opts);
}

/* Up one level: the in-app Back, Escape. At the top it closes. */
function backPage() {
  if (askLeave()) return;
  if (setDepth > 1) { byApp = true; return history.back(); }
  const stack = fullStack().slice(0, -1);
  if (flat() || !stack.length || (wideOn() && stack.length < 2)) return closeSettings();
  show(stack, "back", true);
}
/* After Save, Cancel or Done on a form page: back at once, with no question. */
function leaveForm(focus) {
  formDirty = false;
  leaveAsked = Date.now();
  if (focus) pendingFocus = focus;
  backPage();
}

/* A form page with something typed, or a secret shown once: the first try to leave says so, the second leaves. */
function askLeave() {
  const path = curPath(), secret = isForm(path) && !!(tokenMade || twoCodes || famMade);
  if (!settingsOpen || !isForm(path) || (!secret && !formDirty)) return false;
  if (Date.now() - leaveAsked < 4000) { leaveAsked = 0; return false; }
  leaveAsked = Date.now();
  toast(secret ? "Press again to leave. You will not see it again" : "Press again to discard what you typed");
  return true;
}

/* Show `stack` (from history or Back): pages that are no longer open forget their forms. `replace`: this history
   entry now holds it. */
function show(stack, how, replace) {
  const from = curPath(), next = trimStack(stack);
  leaveGone(next);
  setStack = next;
  if (replace || next.length !== stack.length) record(next, false);
  paint(how, from);
}
function leaveGone(next) {
  for (const path of fullStack()) if (!next.includes(path)) leavePage(path);
}
/* A form page closes: what was typed or shown in it is gone (the page draws it again from nothing next time). */
function leavePage(path) {
  if (isForm(path)) formDirty = false;
  if (path === "alerts/channel") channelForm = null;
  else if (path === "family/password") famForm = famMade = "";
  else if (path === "security/password") pwOpen = false;
  else if (path === "security/two-step") { twoSetup = twoCodes = null; twoOff = twoAsk = false; }
  else if (path === "apps/mqtt") mqForm = false;
  else if (path === "apps/token" || path === "apps/metrics-token") { tokenForm = mxAsk = false; tokenMade = null; }
  else if (path === "data") { restoreCard = null; restoreError = ""; }
  else if (path === "general/server" && !svOpen) svAsked = "";
  if (path === "general/server" || path === "general/stop") { svGone = svBusy = ""; svLost = false; }
}

function closeSettings(fromHistory) {
  if (!settingsOpen) return;
  settingsOpen = false;
  fullStack().forEach(leavePage);
  leavePage("data");
  formDirty = false;
  railTo = "";
  const drawer = $("settings");
  drawer.classList.remove("open");
  $("scrim").classList.remove("open");
  drawer.setAttribute("aria-hidden", "true");
  drawer.inert = true;
  document.querySelectorAll(".wrap > header, .wrap > main, .wrap > footer").forEach(el => { el.inert = false; });
  if (!fromHistory && setDepth > 0) history.go(-setDepth);    // the entries Settings added go, so Back on the page works as before
  setDepth = 0;
  setStack = [""];
  if (beforeSettings && beforeSettings.focus && beforeSettings.isConnected) beforeSettings.focus({preventScroll: true});
}
/* X, the scrim: close, unless a form asks first. */
function closeAsked() { if (!askLeave()) closeSettings(); }

addEventListener("popstate", event => {
  const state = event.state && event.state.settings ? event.state : null, app = byApp;
  byApp = false;
  if (railTo && state) {
    const to = railTo;
    railTo = "";
    setDepth = state.depth;
    return show(["", to], "switch", true);
  }
  if (!settingsOpen) { if (state && S && !locked) openAt(state.settings, state.depth, {}); return; }
  if (!app && askLeave()) return history.pushState({settings: setStack, depth: setDepth}, "", flat() ? undefined : location.pathname + location.search + hashFor(fullStack()));
  if (!state) return closeSettings(true);
  setDepth = state.depth;
  show(state.settings, app ? "back" : "fade");
});

/* ---------- drawing ---------- */
const layers = () => [$("set-root"), $("set-a"), $("set-b"), $("nets-body")];
/* Put the page of curPath() on screen. how: "instant" (opening), "push" / "back" (a slide), "fade" (a browser Back:
   the phone animates its own gesture), "switch" (wide rail: a short fade and rise). `from`: the page before. */
function paint(how, from, opts) {
  opts = opts || {};
  const drawer = $("settings"), path = curPath(), wideNow = wideOn();
  drawer.classList.toggle("wide", wideNow);
  if (path && !path.includes("/") && !flat()) lastCat = path;
  const root = $("set-root"), slots = [$("set-a"), $("set-b")];
  let layer;
  if (!path && !flat()) layer = root;
  else if (path === "networks") layer = $("nets-body");
  else if (shownPath === path && slots.includes(shownLayer)) layer = shownLayer;
  else layer = shownLayer === slots[0] ? slots[1] : slots[0];
  const old = shownLayer, fresh = layer !== old || shownPath !== path;
  shownLayer = layer;
  shownPath = path;
  if (wideNow || layer === root) renderRoot();
  if (layer === $("nets-body")) {
    if (fresh) { $("nets-q").value = netQuery; layer.scrollTop = 0; }
    renderNets();
  } else if (layer !== root) drawPage(layer, path, fresh);
  header(path);

  const mode = how === "instant" ? "instant" : calm || how === "fade" || how === "switch" ? "fade" : how;
  drawer.classList.toggle("still", mode === "instant");
  drawer.classList.toggle("fade", mode === "fade");
  drawer.classList.toggle("rise", how === "switch" && !calm);
  if (layer !== old) {
    if (mode === "push" || mode === "back") {          // start where it slides in from, without a transition
      layer.classList.add("jump");
      layer.classList.remove("on");
      layer.classList.toggle("left", mode === "back");
      void layer.offsetWidth;
      layer.classList.remove("jump");
    } else layer.classList.remove("left");
    layer.classList.add("on");
    if (old) { old.classList.remove("on"); old.classList.toggle("left", mode === "push"); }
  }
  for (const el of layers()) {
    el.inert = el !== layer && !(wideNow && el === root);
    if (el !== layer && el !== old) el.classList.remove("on");
  }
  if (mode === "instant") requestAnimationFrame(() => requestAnimationFrame(() => drawer.classList.remove("still")));
  if (fresh) pageOpened(path);
  placeFocus(how, from, layer);
  flashRow(opts.flash);
}

/* Focus: a pushed form page, its first box (not on touch screens: the keyboard would cover the page); another page, its
   title; Back, the row that opened the page; opening, the list's first row or the selected rail row. */
function placeFocus(how, from, layer) {
  const path = curPath(), want = pendingFocus;
  pendingFocus = "";
  let to = want && layer.querySelector(want);
  if (to && to.matches("input") && !finePointer) to = null;
  if (!to && (how === "back" || how === "fade") && from) to = layer.querySelector(`[data-opens="${from}"]`) || (wideOn() && $("set-root").querySelector(`[data-go="${catOf(from)}"]`));
  if (!to && how === "switch") return;
  if (!to && how === "instant") to = wideOn() ? $("set-root").querySelector('[aria-current="page"]') : !path || flat() ? null : $("set-title");
  if (!to && layer === $("set-root")) to = layer.querySelector(".sr-row");
  if (!to && layer === $("nets-body")) to = netsFocus();
  if (!to && isForm(path) && finePointer && how === "push") to = layer.querySelector("input:not(.sr):not([type=hidden])");
  if (!to) to = flat() ? $("set-close") : $("set-title");
  to.focus({preventScroll: true});
  if (how === "back" || how === "fade") requestAnimationFrame(() => { if (document.activeElement === document.body && to.isConnected) to.focus({preventScroll: true}); });   // the page shown again can lose it in its first frame
}

function header(path) {
  const title = !path ? "Settings" : SUBS[path] ? SUBS[path].title() : catTitle(path);
  setHTML($("set-title"), esc(title) + (path === "apps" ? info("apps") : ""));
  const stack = fullStack(), back = !flat() && (wideOn() ? stack.length > 2 : !!path);
  $("set-back").hidden = !back;
  if (back) {
    const parent = stack[stack.length - 2];
    $("set-back").setAttribute("aria-label", "Back to " + (!parent ? "Settings" : SUBS[parent] ? SUBS[parent].title() : catTitle(parent)));
  }
}

/* What a page needs from the server, asked when it opens (never for the list, and never by a poll). */
function pageOpened(path) {
  if (!S || !S.server || readOnly()) return;
  const cat = catOf(path);
  if (cat === "security") { loadSessions(); loadActivity(); }
  else if (cat === "family") loadSessions();
  else if (cat === "apps") loadTokens();
}

/* Draw or patch a page. A form page is drawn once (polls leave it as it is); the others are keyed groups. */
function drawPage(layer, path, fresh) {
  if (fresh || layer._page !== path) {
    layer._page = path;
    layer.textContent = "";
    layer._html = null;
    layer.scrollTop = 0;
    layer.classList.toggle("pg-form", isForm(path));
    if (isForm(path)) return fillForm(layer, path);
  }
  if (isForm(path)) return;
  patchList(layer, (flat() ? flatPage() : PAGES[path]()).filter(Boolean), true);
}
function fillForm(layer, path) {
  layer.innerHTML = `<div class="pg-in">${FORMS[path]()}</div>`;
  if ($("pw-new")) authLength($("pw-new"));
  if ($("fv-pass")) authLength($("fv-pass"));
  if (path === "alerts/channel") channelSubscribe();
  if (path === "general/server" || path === "general/stop") svPaint();
}
/* A form page moves on a step (QR code, then recovery codes; form, then the new token): drawn again, focus on `to`. */
function redrawForm(to) {
  const path = curPath();
  if (!isForm(path) || !shownLayer) return;
  formDirty = false;
  fillForm(shownLayer, path);
  header(path);
  const el = to && shownLayer.querySelector(to);
  if (el && (finePointer || !el.matches("input"))) el.focus({preventScroll: true});
  else $("set-title").focus({preventScroll: true});
  shownLayer.scrollTop = 0;
}

/* Called by every poll and change: the list's summaries (when the list shows) and the page, patched in place. */
function renderSettings() {
  if (!S || !settingsOpen) return;
  if (!byApp && !railTo && trimStack(fullStack()).length !== fullStack().length) {       // its thing is gone
    show(fullStack(), "fade", true);
    return toast("That was changed on another device");
  }
  const path = curPath();
  if (wideOn() || shownLayer === $("set-root")) renderRoot();
  if (path === "networks") renderNets();
  else if (shownLayer && shownLayer !== $("set-root")) drawPage(shownLayer, path, false);
  if (path === "general/server" || path === "general/stop") svPaint();
  header(path);
}

/* The list: icon, name, one live summary line (from S only: no fetch) and a chip when something needs a look. */
function renderRoot() {
  const path = wideOn() ? catOf(curPath()) : "";
  const rows = catsShown().map(([key], i) => ({key, html: rootRow(key, i, key === path)}));
  if (!S.server) rows.push({key: "quit", html: `<li class="sr-end" data-key="quit" style="--i:${rows.length}"><button class="sr-row sr-quit" type="button" data-set="quit">`
    + `<span class="sr-ico">${glyph(CAT_ICONS.quit, 18, 1.7)}</span><span class="sr-txt"><b>Quit ClarityNet</b><small>Stops scans and alerts</small></span></button></li>`});
  patchList($("sr-list"), rows, true);
}
function rootRow(key, i, selected) {
  const chip = rootChip(key);
  return `<li data-key="${key}" style="--i:${i}"><button class="sr-row" type="button" data-go="${key}" data-opens="${key}" data-rail="1" aria-labelledby="sr-${key}" aria-describedby="sr-${key}-s"${selected ? ' aria-current="page"' : ""}>`
    + `<span class="sr-ico">${glyph(CAT_ICONS[key], 18, 1.7)}</span><span class="sr-txt"><b id="sr-${key}"><span>${esc(catTitle(key))}</span>${chip}</b>`
    + `<small id="sr-${key}-s">${esc(rootSummary(key))}</small></span>${I.next}</button></li>`;
}
const THEME_NAME = {auto: "Auto theme", light: "Light theme", dark: "Dark theme"};
const dataSize = bytes => !bytes ? "" : bytes < 1048576 ? Math.max(1, Math.round(bytes / 1024)) + " KB" : (bytes / 1048576).toFixed(1) + " MB";
const count = (n, one, many) => `${n} ${plural(n, one, many)}`;
function rootSummary(key) {
  const c = cfg(), nets = S.networks || [], channels = (S.alerts || {}).channels || [];
  if (key === "general") return S.server ? ((S.addresses || [])[0] || "").replace(/^https?:\/\//, "").replace(/\/+$/, "") || "Running as a server"
    : [THEME_NAME[theme] || "Auto theme", S.startup ? "Starts at sign-in" : ""].filter(Boolean).join(" · ");
  if (key === "scanning") return [c.every ? `Every ${c.every / 60} min` : "Background scan off", c.internet ? "Internet check on" : "Internet check off"].join(" · ");
  if (key === "alerts") {
    const q = quietOf(c), where = channels.length ? count(channels.length, "channel", "channels") : c.notify && !S.server ? "This computer" : "";
    return !where ? "Not set up" : where + (q.on ? ` · Quiet ${hm(q.from)} to ${hm(q.to)}` : "");
  }
  if (key === "networks") return count(nets.length, "network", "networks") + (hasBells() ? ` · ${nets.filter(n => n.alerts).length} with alerts` : "");
  if (key === "family") return S.family ? "On" : "Off";
  if (key === "security") return noPassword() ? "Password not set" : (S.two_step || {}).on ? "Two-step on" : "Password only";
  if (key === "apps") return !(S.mqtt && S.mqtt.on) && !c.metrics ? "Home Assistant, Prometheus, API, webhooks"     // none on yet: what is here
    : [S.mqtt ? `Home Assistant ${S.mqtt.on ? "on" : "off"}` : "", `Prometheus ${c.metrics ? "on" : "off"}`].filter(Boolean).join(" · ");
  if (key === "data") return [dataSize((S.data || {}).bytes), count(nets.length, "network", "networks")].filter(Boolean).join(" · ");
  const u = upd();
  return [S.version, !u ? "" : u.how === "home-assistant" ? "Updated by Home Assistant" : u.latest ? "Update available"
    : u.problem ? "Update problem" : u.how === "source" ? "Built from source" : "Up to date"].filter(Boolean).join(" · ");
}
/* A chip says what needs a look, in words (never a colour alone). */
function rootChip(key) {
  const t = S.two_step || {}, u = upd(), m = S.mqtt;
  const failed = key === "alerts" ? ((S.alerts || {}).channels || []).filter(p => p.last && !p.last.ok).length : 0;
  if (failed) return `<em class="sr-chip bad">${failed} failed</em>`;
  if (key === "security" && t.on && t.left <= 2) return `<em class="sr-chip warn">${count(t.left, "code", "codes")} left</em>`;
  if (key === "apps" && m && m.on && (m.status || {}).state === "error") return `<em class="sr-chip bad">Error</em>`;
  if (key === "about" && u && u.latest && u.how !== "home-assistant") return `<em class="sr-chip gold${u.latest.level === "critical" ? " crit" : ""}">Update ${esc(u.latest.version)}</em>`;
  return "";
}

/* ---------- pieces of a page ---------- */
const choice = (name, options, current) => `<div class="seg" role="group">${options.map(([value, label]) =>
  `<button type="button" data-set="${name}" data-value="${value}" aria-pressed="${String(value) === String(current)}">${label}</button>`).join("")}</div>`;
const setRow = (label, tipKey, control, note, cls) => `<div class="set-row${cls ? " " + cls : ""}"><div><b>${label}${tipKey ? info(tipKey) : ""}</b>${note ? `<small>${note}</small>` : ""}</div>${control}</div>`;
const setSwitch = (name, on, label) => `<button class="switch" type="button" role="switch" data-set="${name}" aria-checked="${!!on}" aria-label="${label || name}"><span class="track"><span class="thumb"></span></span></button>`;
/* A group: a small heading (with its "i") over a rounded card of rows. `bare`: no card. */
const group = (key, title, body, tip, bare) => !body ? null : {key, html: `<section class="sg" data-key="${key}">`
  + (title ? `<h3>${title}${tip ? info(tip) : ""}</h3>` : "") + `<div class="${bare ? "sg-bare" : "sg-card"}">${body}</div></section>`};
/* A row that opens a page: one big button with a chevron. `attrs`: what the click does (data-go, or an action that
   gets the page ready); `opens`: the page, so Back puts the focus here again. */
const goRow = (attrs, opens, label, note, end) => `<button class="set-row set-go" type="button" ${attrs} data-opens="${opens}"><div><b>${label}</b>`
  + `${note ? `<small>${note}</small>` : ""}</div>${end || ""}${I.next}</button>`;
/* Nothing here yet: a title, one line, and the button that starts it. */
const emptyCard = (title, text, button) => `<div class="sg-empty"><b>${title}</b><small>${text}</small>${button || ""}</div>`;

const INTERNET = [["", "Off"], ["1.1.1.1", "Cloudflare"], ["8.8.8.8", "Google"]];      // another address comes from --internet
const internetChoices = target => INTERNET.some(([value]) => value === target) ? INTERNET : [...INTERNET, [target, target]];
function internetNote() {
  const net = S.internet || {};
  return !net.target ? "Off, nothing is sent" : net.ms != null ? `${took(net.ms)} to ${net.target}` : `Pings ${net.target} with each scan`;
}
const themeRow = () => setRow("Theme", "", choice("theme", [["auto", "Auto"], ["light", "Light"], ["dark", "Dark"]], theme));

/* ---------- the category pages ---------- */
const PAGES = {
  general() {
    const urls = S.addresses || [], start = (S.startup == null ? "" : setRow("Start at sign-in", "startup", setSwitch("startup", S.startup, "Start at sign-in"))) + serverRow();
    return [
      group("look", "", themeRow()),
      start && group("start", "Start", start),
      S.server && group("server", "Running as a server", `<p class="sg-note">Open it on other devices at home${info("addresses")}</p><ul class="ab-addrs">`
        + urls.map(url => `<li><span title="${esc(url)}">${esc(url)}</span><button class="copy" type="button" data-copy="${esc(url)}" aria-label="Copy ${esc(url)}" title="Copy address">${I.copy}</button></li>`).join("")
        + "</ul>", "server"),
      S.server && group("run", "", serverRows()),
    ];
  },
  scanning() {
    const c = cfg();
    return [group("scan", "",
      setRow("Background scan", "background", choice("every", [...(S.server ? [] : [[0, "Off"]]), [60, "1 min"], [300, "5 min"], [900, "15 min"]], c.every))   // a server always scans
      + setRow("Gone after", "gone", choice("gone", [[5, "5 min"], [10, "10 min"], [20, "20 min"], [30, "30 min"]], goneMin()), goneNote(c))
      + setRow("Internet check", "internet", choice("internet", internetChoices(c.internet || ""), c.internet || ""), internetNote())
      + setRow("Maker names", "makers", S.vendors ? `<span class="ok">${I.check}Installed</span>` : '<button class="btn sm" type="button" data-set="makers">Download</button>',
               S.vendors ? "" : "About 1.4 MB, one time"))];
  },
  alerts: () => alertsPage(),
  family: () => familyPage(),
  security: () => securityPage(),
  apps: () => appsPage(),
  data() {
    const data = S.data || {}, away = (S.devices || []).filter(d => d.away).length, size = dataSize(data.bytes);
    const clear = (what, label, danger) => `<button class="btn sm${danger ? " warn" : ""}" type="button" data-clear="${what}">${label}</button>`;
    return [
      group("backup", "Backup", backupRows()),
      group("history", "History",
        setRow("Answer times", "trend", clear("history", "Clear"), `${data.answers || 0} saved`)
        + setRow("Online history and activity", "presence", clear("sessions", "Clear"), `${count(data.stays || 0, "time", "times")} online, last ${Math.max(8, keepDays())} days`)
        + setRow("Keep away devices", "keep", choice("keep", [[1, "1 day"], [7, "7 days"], [30, "30 days"]], keepDays()))
        + setRow("Away devices", "away", clear("away", "Forget all"), count(away, "device", "devices"))),
      group("reset", "Reset", setRow("Everything", "reset", clear("all", "Reset", true), "Names, groups, notes and history")),
      group("where", "", (data.path ? `<div class="set-path"><span title="${esc(data.path)}">${esc(data.path)}</span>${size ? `<small>${size}</small>` : ""}
          <button class="copy" type="button" data-copy="${esc(data.path)}" aria-label="Copy file location" title="Copy">${I.copy}</button></div>` : "")
        + ((S.env || []).length ? `<p class="set-env">Settings from the environment: ${esc(S.env.join(", "))}${info("envvars")}</p>` : ""), "", true),
    ];
  },
  about: () => [group("about", "", aboutCard(), "", true), ...helpGroups()],
  "alerts/add": () => [group("kinds", "", addChoice(), "", true)],
  "security/devices": () => devicesPage(),
  "security/log": () => logPage(),
};
/* Form pages, drawn once each time they open. */
const FORMS = {
  "general/server": () => `<div id="sv-page">${svHTML()}</div>`,
  "general/stop": () => `<div id="sv-page">${svHTML()}</div>`,
  "alerts/channel": () => channelFormHTML(channelForm.id ? channelOf(channelForm.id) : null),
  "family/password": () => famMade ? familyShareHTML() : familyFormHTML(),
  "security/password": () => passwordForm(),
  "security/two-step": () => twoStepPage(),
  "apps/mqtt": () => mqttFormHTML(S.mqtt),
  "apps/token": () => tokenMade ? tokenMadeHTML() : tokenFormHTML(),
  "apps/metrics-token": () => tokenMade ? tokenMadeHTML() : metricsAskHTML(),
};
/* Family view and saved reports: the theme, who is looking, and the version. Nothing to change on the server. */
function flatPage() {
  return [
    group("look", "", themeRow()),
    viewer() && group("viewer", "", setRow("Viewing only", "viewer", '<button class="btn sm" type="button" data-end="me" data-me="1">Sign out</button>', "You can look, not change")),
    group("about", "", aboutCard(), "", true),
    ...helpGroups(),
  ];
}

/* One card: the version and build (what a bug report needs, one tap to copy), and under it the update status and the
   automatic updates switch (updates.js), like "About" in a browser. A source build says so once, in the version line:
   it has no updates to show. Family view and saved reports: the version only. */
const fullVersion = () => `ClarityNet ${S.version || ""}` + (S.build ? ` (build ${S.build})` : "");
function aboutCard() {
  const u = readOnly() ? null : upd(), rows = u ? updateBlock(u) : "";
  const built = S.build ? "Build " + esc(S.build) : u && u.how === "home-assistant" ? "Updated by Home Assistant"
    : "Built from source" + (u && u.how === "source" ? " · update with git pull" : "");
  const since = !readOnly() && S.started ? `<small>Running since ${when(S.started).replace("Today", "today")}</small>` : "";
  const notes = NOTES.length ? `<button class="ab-notes" type="button" data-upd="mine" aria-haspopup="dialog">What's new in this version</button>` : "";
  return `<div class="set-about"><div class="ab-top"><div class="ab-ver"><b>ClarityNet ${esc(S.version || "")}</b><small>${built}</small>${since}${notes}</div>`
    + `<button class="copy" type="button" data-copy="${esc(fullVersion())}" aria-label="Copy version" title="Copy version">${I.copy}</button></div>${rows}</div>`;
}

/* ---------- Help and feedback, under the version card (also in Family view) ----------
   Links only: nothing is sent until the person sends the form on GitHub. "Report a bug" opens the bug report form
   with the version, the install way and the system filled in, never anything from the scan. The star card is quiet:
   it never pops up, counts nothing and stays the same after a click (GitHub forbids stars given for a reward). */
const REPO = "https://github.com/lucidarasoft/clarity-net";
/* The bug report form's fields (.github/ISSUE_TEMPLATE/bug_report.yml): "How you installed it" by update way
   (update.how()), and the system by S.platform. A test keeps them in step with the form. */
const FORM_INSTALL = {"installer-user": "Windows installer", "installer-all": "Windows installer", pip: "pipx or pip", managed: "pipx or pip",
                      docker: "Docker", systemd: "Linux service", "home-assistant": "Home Assistant add-on", pyz: "Single file (.pyz)"};
const FORM_SYSTEM = {Windows: "Windows", Darwin: "macOS", Linux: "Linux"};
function bugURL() {
  const u = upd(), query = new URLSearchParams({template: "bug_report.yml", version: fullVersion()});
  if (FORM_SYSTEM[S.platform]) query.set("system", FORM_SYSTEM[S.platform]);
  if (u && FORM_INSTALL[u.how]) query.set("install", FORM_INSTALL[u.how]);
  return `${REPO}/issues/new?${query}`;
}
const NEW_TAB = '<span class="sr"> (opens in a new tab)</span>';
const extRow = (href, icon, label, note) => `<a class="set-row set-go" href="${esc(href)}" target="_blank" rel="noopener">`
  + `<span class="go-ico">${icon}</span><div><b>${label}</b><small>${note}</small></div>${I.ext}${NEW_TAB}</a>`;
function helpGroups() {
  return [
    group("help", "Help and feedback",
      extRow(`${REPO}/blob/main/docs/guide.md`, I.book, "User guide", "How to set up and use ClarityNet")
      + extRow(bugURL(), I.bug, "Report a bug", "Opens a form on GitHub with your version filled in")
      + extRow(`${REPO}/issues/new?template=feature_request.yml`, I.bulb, "Suggest a feature", "Share an idea on GitHub"), "feedback"),
    group("private", "", `<p class="ab-sec">Found a security problem? <a href="${REPO}/blob/main/SECURITY.md" target="_blank" rel="noopener">Report it in private</a>.</p>`, "", true),
    group("star", "", `<div class="ab-star"><span class="ab-star-ico">${I.starO}</span><div><b>Do you like ClarityNet?</b><small>A star on GitHub helps other people find it.</small></div>`
      + `<a class="btn sm" href="${REPO}" target="_blank" rel="noopener">Star on GitHub${I.ext}${NEW_TAB}</a></div>`, "", true),
    group("by", "", `<p class="ab-by">by <a class="brandlink" href="https://lucidarasoft.com" target="_blank" rel="noopener">${I.star}LucidaraSoft</a> · `
      + `<a class="lic" href="https://www.apache.org/licenses/LICENSE-2.0" target="_blank" rel="noopener">Apache 2.0</a></p>`, "", true),
  ];
}

/* ---------- Settings > General > Server mode (S.boot, actions.ServerSwitch) ----------
   One row next to Start at sign-in (one or the other), and a page that asks first. Not a switch: turning it on closes
   this app, and the server is turned off on its own computer. Windows: this page does it and the Windows approval
   prompt is the real consent; then it opens the server. macOS and Linux: the command to copy. svAsked: "on" or "off"
   once Turn on or Turn off was clicked here; svOpen: set while this page waits for the new server ({late} after 30 s
   with no answer); svWatching: the loop that follows S.boot runs. */
const SERVER_GUIDE = REPO + "/blob/main/docs/server.md";
const SERVER_ICON = `<rect x="4" y="4.5" width="16" height="6.5" rx="1.6"/><rect x="4" y="13" width="16" height="6.5" rx="1.6"/><circle cx="8" cy="7.75" r="1" fill="currentColor" stroke="none"/><circle cx="8" cy="16.25" r="1" fill="currentColor" stroke="none"/>`;
let svAsked = "", svOpen = null, svWatching = false;
let svBusy = "", svGone = "", svLost = false;     // a server: "off" or "stop" while it is asked, then once it stopped; svLost: no answer came
const svMoving = b => !!b && ["wait", "busy", "on"].includes(b.state);
/* The page turns it off (it is set up), or on; while a step runs or after it failed, the way that step went. */
const svOff = b => !!b && (svAsked ? svAsked === "off" : svMoving(b) || b.state === "failed" ? b.turning === "off" : !!b.set);
const cmdBox = cmd => `<div class="set-path sv-cmd"><code>${esc(cmd)}</code><button class="copy" type="button" data-copy="${esc(cmd)}" aria-label="Copy command" title="Copy">${I.copy}</button></div>`;
const svBusyText = b => b.state === "wait" ? "Waiting for approval" : b.turning === "off" ? "Turning off" : "Starting";

function serverRow() {
  const b = S.boot;
  if (!b || b.state === "server") return "";
  if (b.can === "no") return `<a class="set-row set-go" href="${SERVER_GUIDE}" target="_blank" rel="noopener"><div><b>Server mode</b><small>Not available on this computer</small></div>${I.ext}</a>`;
  const moving = svMoving(b), shield = moving ? '<span class="u-spin" aria-hidden="true"></span>' : b.can === "click" ? I.shield : "";
  const label = moving ? svBusyText(b) : b.set ? "Turn off" : "Turn on";
  return setRow("Server mode", "servermode", `<button class="btn sm sv-go${moving ? " busy" : ""}" type="button" data-go="general/server" data-opens="general/server">${shield}${label}</button>`,
                b.set ? "Set up, not running" : "Off · Runs only while you are signed in");
}
/* A server: how it runs and how to stop it, by how it was started (S.boot.by). The Windows task: Turn off server
   mode, the icon at sign-in and Stop ClarityNet, each a real action here (a server has no screen for the Windows
   approval prompt, so Turn off needs none: actions.ServerSwitch.turn_off_here). The macOS daemon and the Linux service:
   the command, and where to run it. Docker, Home Assistant and a start by hand: what to do there. */
const STOP_HOW = {
  docker: "Run this command on the computer that runs Docker.",
  "home-assistant": "In Home Assistant, open Settings > Add-ons > ClarityNet, then select Stop.",
  terminal: "Press Ctrl+C in the terminal window that started ClarityNet.",
};
function serverRows() {
  const b = S.boot || {};
  if (b.by === "task") {
    const tray = cfg().tray !== false, label = "Show the ClarityNet icon in the notification area";
    return setRow("Server mode", "servermode", '<button class="btn sm" type="button" data-go="general/server" data-opens="general/server">Turn off</button>', "On · Starts when Windows starts")
      + setRow(label, "trayicon", setSwitch("tray", tray, label), tray ? "Shows while you are signed in to Windows" : "Hidden")
      + setRow("Stop ClarityNet", "serverstop", '<button class="btn sm" type="button" data-go="general/stop" data-opens="general/stop">Stop</button>', "It starts again when Windows restarts");
  }
  if (b.by === "daemon" || b.by === "systemd") {
    return setRow("Server mode", "servermode", "", "On · Starts when the computer starts")
      + `<p class="sv-small">To turn it off, run this command in a terminal on the server computer.</p>` + (b.command || []).map(cmdBox).join("");
  }
  return setRow("Stop ClarityNet", "", "", STOP_HOW[b.by] || STOP_HOW.terminal) + (b.command || []).map(cmdBox).join("");
}

/* The page: what changes, then the action and how it goes (redrawn in place by svPaint, never by a poll alone). */
function svHTML() {
  if (S.server) return svServerHTML();
  const b = S.boot || {}, off = svOff(b), win = b.can === "click";
  if (svOpen || b.state === "on") {
    return svOpen && svOpen.late
      ? `<div class="sv-done"><span class="sv-hero warn">${I.alert}</span><h3 id="sv-focus" tabindex="-1">ClarityNet did not answer in server mode</h3>`
        + `<p>Restart the computer, or see Troubleshooting.</p><a class="btn sm" href="${SERVER_GUIDE}#troubleshooting" target="_blank" rel="noopener">Troubleshooting${I.ext}</a></div>`
      : `<div class="sv-done" role="status"><span class="sv-spin" aria-hidden="true"></span><h3 id="sv-focus" tabindex="-1">Server mode is on. ClarityNet opens here in a moment.</h3>`
        + `<p>When you open ClarityNet for the first time, create a password.</p></div>`;
  }
  const lines = off ? ["ClarityNet will no longer start when the computer starts.", "It runs only while you are signed in, like other apps. Your data is kept."]
    : ["ClarityNet starts with the computer and runs 24/7, even when no one is signed in.", "Open it from your phone or any device at home, with a password.",
       ...(win ? ["The ClarityNet icon stays in the notification area while you are signed in.",
                  "The desktop app will close, and ClarityNet will start again in server mode. This page then opens ClarityNet in server mode."] : [])];
  let how;
  if (win) how = `<p class="sv-ask">${I.shield}Windows may ask for approval.</p>${svLive(b, off)}`;
  else {
    how = `<p class="sv-sub">Run this command in Terminal on this computer:</p>${(b.command || []).map(cmdBox).join("")}`;
    if (!off && S.platform === "Linux") how += `<p class="sv-small">Before you run it, quit this app: Settings > Quit ClarityNet.</p>`
      + `<div class="sv-backup"><p>The service keeps its own data. To keep your names, download a backup first, then restore it on the server.</p>`
      + `<button class="btn sm" type="button" data-bk="download">${I.download}Download backup</button></div>`;
    else if (!off) how += `<p class="sv-small">The desktop app will close, and ClarityNet will start again in server mode.</p>`;
    how += `<div class="pw-acts sv-acts"><button class="btn sm" type="button" data-sv="done">Done</button></div>`;
  }
  return `<div class="sv-intro"><span class="sv-hero">${glyph(SERVER_ICON, 22, 1.7)}</span>${lines.map(line => `<p>${line}</p>`).join("")}</div>${how}`
    + `<a class="sv-guide" href="${SERVER_GUIDE}" target="_blank" rel="noopener">Server guide${I.ext}</a>`;
}
/* A server the Windows task started: Turn off server mode (general/server) or Stop ClarityNet (general/stop), each
   after this page says what happens. While it is asked, the button says so. Then the server stops: what happened, and
   how to use ClarityNet again. svLost: the connection ended before an answer (it most likely stopped). */
const SV_SERVER = {
  off: {lines: ["ClarityNet stops now and will no longer start when Windows starts.", "Other devices cannot open it. Your data is kept.",
                "To use ClarityNet again, open it from the Start menu on the server computer."],
        button: "Turn off", busy: "Turning off", title: "Server mode is off",
        done: ["ClarityNet has stopped, and it will not start when Windows starts. Your data is kept.",
               "To use ClarityNet again, open it from the Start menu on the server computer."]},
  stop: {lines: ["Other devices cannot open ClarityNet until it starts again.", "It starts again when Windows restarts."],
         button: "Stop", busy: "Stopping", title: "ClarityNet has stopped",
         done: ["Your data is saved. Other devices cannot open ClarityNet now.",
                "It starts again when Windows restarts on the server computer."]},
};
function svServerHTML() {
  const what = curPath() === "general/stop" ? "stop" : "off", page = SV_SERVER[what];
  if (svGone) {
    const lines = svLost ? ["The connection to ClarityNet ended before it answered. It has most likely stopped.", page.done[page.done.length - 1]] : page.done;
    return `<div class="sv-done sv-off" role="status"><span class="sv-hero${svLost ? " warn" : ""}">${svLost ? I.alert : glyph(CAT_ICONS.quit, 22, 1.7)}</span>`
      + `<h3 id="sv-focus" tabindex="-1">${svLost ? "ClarityNet stopped answering" : page.title}</h3>${lines.map(line => `<p>${line}</p>`).join("")}`
      + '<div class="pw-acts sv-acts"><button class="btn sm" type="button" data-sv="check">Check again</button>'
      + '<button class="btn sm solid" type="button" data-sv="close">Close</button></div></div>';
  }
  const main = svBusy ? `<button class="btn sm solid warn busy" type="button" disabled aria-busy="true"><span class="u-spin" aria-hidden="true"></span>${page.busy}</button>`
    : `<button class="btn sm solid warn" type="button" data-sv="${what}" id="sv-focus">${page.button}</button><button class="btn sm" type="button" data-sv="cancel">Cancel</button>`;
  return `<div class="sv-intro"><span class="sv-hero warn">${glyph(CAT_ICONS.quit, 22, 1.7)}</span>${page.lines.map(line => `<p>${line}</p>`).join("")}</div>`
    + `<div class="pw-acts sv-acts" role="status">${main}</div>`;
}
/* Windows: the buttons, and how the step goes: waiting for approval, starting, or why it did not work. */
function svLive(b, off) {
  const what = off ? "off" : "on", moving = svMoving(b), failed = !moving && b.state === "failed";
  let note = "";
  if (b.state === "wait") note = `<p class="sv-note" role="status">If Windows asks for approval, look for its prompt. It may be waiting in the taskbar.</p>`;
  else if (failed && b.why === "refused") note = `<p class="a-err" role="alert">Not turned ${what}. Windows approval was not given.</p>`;
  else if (failed && b.why === "timeout") note = `<p class="a-err" role="alert">No approval was given.</p>`;
  else if (failed) note = `<div class="a-err sv-err" role="alert"><b>Could not turn ${what} server mode.</b> ${esc(b.error || "")} `
    + `<a href="${SERVER_GUIDE}#troubleshooting" target="_blank" rel="noopener">Troubleshooting</a></div>`;
  const main = moving ? `<button class="btn sm solid busy" type="button" disabled aria-busy="true"><span class="u-spin" aria-hidden="true"></span>${svBusyText(b)}</button>`
    : `<button class="btn sm solid" type="button" data-sv="go" id="sv-focus">${failed ? "Try again" : off ? "Turn off" : "Turn on"}</button>`;
  return note + `<div class="pw-acts sv-acts">${main}${moving ? "" : '<button class="btn sm" type="button" data-sv="cancel">Cancel</button>'}</div>`;
}
/* Called with every new state while Settings is open: the row's page follows S.boot. */
function svPaint() {
  const page = $("sv-page");
  if (!page) return;
  if (svGone && !stopped) { svGone = svBusy = ""; return leaveForm(); }     // it runs again: back to General
  const had = page.contains(document.activeElement);
  setHTML(page, svHTML());
  if (had && !page.contains(document.activeElement)) {
    const to = $("sv-focus") || page.querySelector("button:not(:disabled), a");
    if (to) to.focus({preventScroll: true});
  }
  const b = S.boot || {};
  if (svMoving(b) && !svWatching) serverWatch();
  if (b.state === "on" && b.turning === "on") serverOpen(b.port);
  if (svAsked === "off" && b.state === "off") { svAsked = ""; toast("Server mode is off"); leaveForm(); }
}

async function serverAction(button) {
  const what = button.dataset.sv;
  if (what === "cancel" || what === "done") return leaveForm();
  if (what === "close") return closeSettings();
  if (what === "check") return svCheck(button);
  if (what === "off" || what === "stop") return serverStop(what);
  const on = !svOff(S.boot);
  button.disabled = true;
  try {
    await api("/api/service", "POST", {on});
    svAsked = on ? "on" : "off";
    serverWatch();
  } catch (err) {
    button.disabled = false;
    toast(err.fromScanner ? err.message : "ClarityNet doesn't answer");
  }
}
/* A server the Windows task started: Turn off or Stop. The button says so at once; the answer comes before it stops.
   No answer in 15 s, or the connection ends: if ClarityNet still answers, nothing changed (say why, try again);
   if not, it stopped, and the page says the connection ended. */
async function serverStop(what) {
  svBusy = what;
  svPaint();
  let error = "";
  try {
    await Promise.race([what === "off" ? api("/api/service", "POST", {on: false}) : api("/api/quit", "POST", {}),
                        sleep(15000).then(() => { throw new Error("late"); })]);
  } catch (err) {
    if (err.fromScanner) error = err.message;
    else if (await sleep(1500).then(svAnswer)) error = "ClarityNet did not answer in time. Try again.";
    else svLost = true;
  }
  svBusy = "";
  if (error) { svPaint(); return toast(error); }
  svGone = what;
  halted();                                                     // it stops now: the page shows it stopped, polls slow down
  svPaint();
  header(curPath());
}
/* Check again on the result page: ClarityNet runs again (started on the server computer), so the page comes back. */
async function svCheck(button) {
  button.disabled = true;
  const now = await svAnswer();
  button.disabled = false;
  if (now) return location.reload();
  toast("ClarityNet still does not answer");
}
/* Does ClarityNet answer on this page's address? "app" (the desktop app), "server", or "" (no answer in 5 s). */
const svAnswer = () => fetch(BASE + "/api/state", {headers: {"X-ClarityNet": "1"}, cache: "no-store", signal: AbortSignal.timeout(5000)})
  .then(async res => res.status === 200 && !(await res.json()).server ? "app" : "server", () => "");

/* Follow the step once a second while it runs. Turning on, this app closes on its own: then the server opens here. */
async function serverWatch() {
  if (svWatching) return;
  svWatching = true;
  let gone = false;
  try {
    do {
      await sleep(1000);
      const next = await api("/api/state");
      if (next) draw(next);
    } while (svMoving(S.boot) && S.boot.state !== "on");
  } catch (err) { gone = true; }
  svWatching = false;
  const b = S.boot || {};
  if (b.turning === "on" && (gone || b.state === "on")) serverOpen(b.port);
  else if (gone) halted();
}
/* This app has closed (or is closing): wait for the server at boot, then load it here (its setup page the first time:
   no code is needed on this computer). The page may ask only its own address (connect-src 'self'): on another port it
   opens the server after a short wait. */
async function serverOpen(port) {
  if (svOpen) return;
  svOpen = {late: false};
  svPaint();
  const url = `http://127.0.0.1:${port}/`, here = +(location.port || 80) === +port, end = Date.now() + 40000;
  let now = await svAnswer();
  while (now !== "server" && (here || now === "app") && Date.now() < end) {     // "app": this app is still closing
    await sleep(now === "app" ? 500 : 1000);
    now = await svAnswer();
  }
  if (!here) await sleep(6000);
  if (!here || now === "server") return location.assign(url);
  svOpen.late = true;
  svPaint();
}

/* What "Gone after" waits for in fact: two missed scans when the scans are further apart than the choice. */
function goneNote(c) {
  return c.every * 2 > goneMin() * 60 ? `Waits ${c.every / 30} min: two scans` : "";
}

/* A row a link led to (the internet chip, the rule that needs the check): a soft glow that comes and goes once. */
function flashRow(what) {
  if (what !== "internet" || !shownLayer) return;
  const on = shownLayer.querySelector('[data-set="internet"][aria-pressed="true"]');
  if (!on) return;
  const row = on.closest(".set-row");
  row.scrollIntoView({block: "nearest"});
  row.classList.remove("flash");
  row.getBoundingClientRect();                               // so a second click plays it again
  row.classList.add("flash");
  row.addEventListener("animationend", () => row.classList.remove("flash"), {once: true});
  setTimeout(() => on.focus({preventScroll: true}), 80);
}

/* ---------- backup and restore (Settings > Data and backup): move names, groups, notes and history to another ClarityNet ----------
   Choosing a file shows what is in it first (the server checks it and changes nothing), then the owner picks how.
   restoreCard: {name, file, preview} while that card shows (the rows stay as they are, so a choice made in the card
   stays); restoreError: why the last file was refused, under the row until the next try. */
const BACKUP_MOST = 5 * 1024 * 1024;
const RESTORE_HINT = {add: "Names, groups and notes from the backup fill in only empty ones. The history is joined.",
                      replace: "The backup's networks and devices take the place of the ones here."};
let restoreCard = null, restoreError = "";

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
  renderSettings();
  const to = curPath() === "data" && shownLayer.querySelector(card ? '.bk-card [data-pick="add"]' : '[data-bk="choose"]');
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
  } catch (err) { restoreOpen(null, err.fromScanner ? err.message : "ClarityNet doesn't answer. Check that it is still running, then try again."); }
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
    $("bk-err").textContent = err.fromScanner ? err.message : "ClarityNet doesn't answer. Check that it is still running, then try again.";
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

/* ---------- events (one listener each, on the whole drawer) ---------- */
$("settings").addEventListener("submit", event => {
  const id = event.target.id;
  const send = {"pw-form": savePassword, "pl-form": saveChannel, "mq-form": saveMqtt, "tk-form": makeToken, "fv-form": saveFamily, "ts-form": confirmTwoStep, "ts-off": turnOffTwoStep,
                "ts-ask": form => beginTwoStep(form.querySelector(".ts-go")), "mx-ask": form => makeMetricsToken(form.querySelector(".mx-go"))}[id];
  if (!send) return;
  event.preventDefault();
  send(event.target);
});
$("settings").addEventListener("input", event => {
  const id = event.target.id;
  if (isForm(curPath()) && event.target.closest("form")) formDirty = true;
  if (id.startsWith("pl-") && id !== "pl-link") {
    authSay(event.target, "");
    if (id === "pl-server" || id === "pl-topic") channelSubscribe();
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
authClicks($("settings"));                 // Show / Hide on the password boxes
/* The drawer is a dialog: Tab goes round inside it (the page under it is inert too). */
$("settings").addEventListener("keydown", event => {
  if (event.key !== "Tab") return;
  const items = [...$("settings").querySelectorAll("button, input, a[href], [tabindex='0']")].filter(el => !el.disabled && !el.closest("[inert]") && el.getClientRects().length && getComputedStyle(el).visibility !== "hidden");
  const first = items[0], last = items[items.length - 1];
  if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
  else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
});
/* Escape (controls.js): clear the network search, else up one level (a form with changes asks first), else close. */
function settingsEscape(event) {
  if (event.target.id === "nets-q" && event.target.value) { event.target.value = netQuery = ""; return renderNets(); }
  backPage();
}

const NEW_NET_DONE = {ask: "New networks will ask about alerts", on: "New networks will send alerts", off: "New networks will stay quiet"};
const CLEARED = {history: "Answer times cleared", sessions: "Online history and activity cleared",
                 away: "Away devices forgotten", all: "Everything reset"};
/* A row button that asks twice: its name says it, the rest of the row stays. */
function sureRow(button, text) {
  const b = button.querySelector("b"), was = b.textContent;
  button.dataset.sure = "1";
  b.textContent = text;
  setTimeout(() => { if (button.isConnected && button.dataset.sure) { delete button.dataset.sure; b.textContent = was; } }, 3500);
}
$("settings").addEventListener("click", event => {
  const copyBtn = event.target.closest("[data-copy]");
  if (copyBtn) return copy(copyBtn.dataset.copy, copyBtn.dataset.said);
  const go = event.target.closest("[data-go]");
  if (go) return goTo(go.dataset.go, {rail: !!go.dataset.rail, flash: go.dataset.flash, filter: go.dataset.filter});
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
    if (name === "notify") return change("/api/settings", {notify: !cfg().notify}, cfg().notify ? "Desktop notifications off" : "Desktop notifications on");
    if (name === "tray") {
      const on = cfg().tray === false;
      return change("/api/settings", {tray: on}, on ? "The icon shows the next time you sign in to Windows" : "The icon is hidden");
    }
    if (name === "metrics") return change("/api/settings", {metrics: !cfg().metrics}, cfg().metrics ? "Prometheus metrics off" : "Prometheus metrics on");
    if (name === "quiet" || name === "quietbreak" || name === "summary") return calmSwitch(name);
    if (name === "theme") { setTheme(value, set); return renderSettings(); }
    if (name === "startup") return change("/api/startup", {on: !S.startup}, S.startup ? "ClarityNet won't start at sign-in" : "ClarityNet will start at sign-in");
    if (name === "quit") {
      if (!set.dataset.sure) return sureRow(set, "Click again to quit");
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
    if (isForm(curPath())) formDirty = true;
    if (seg.dataset.field === "security" && before !== prio.dataset.pick) channelSecurity(before, prio.dataset.pick);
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
  const sv = event.target.closest("[data-sv]");
  if (sv) return serverAction(sv);
  const pl = event.target.closest("[data-pl]");
  if (pl) return channelAction(pl);
  const sec = event.target.closest("[data-sec]"), end = event.target.closest("[data-end]");
  if (sec) return securityAction(sec);
  if (end) return endSession(end);
  const button = event.target.closest("[data-clear]");
  if (button) {
    if (button.dataset.sure) change("/api/clear", {what: button.dataset.clear}, CLEARED[button.dataset.clear]);
    else sure(button, "Click again");
  }
});
$("gear").addEventListener("click", () => settingsOpen ? closeAsked() : openSettings());
$("inet").addEventListener("click", () => openSettings("scanning", {flash: "internet"}));
$("set-close").addEventListener("click", closeAsked);
$("set-back").addEventListener("click", backPage);
$("scrim").addEventListener("click", closeAsked);
$("set-close").innerHTML = I.close;
$("set-back").innerHTML = I.back;
$("set-title").tabIndex = -1;
/* Crossing 1100 px: the same page, now in one column or beside the rail. */
wideMQ.addEventListener("change", () => { if (settingsOpen) paint("instant", curPath()); });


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

/* ---------- Settings > Networks: every network this computer joined, for hundreds of them ----------
   Search (past 8), All / Alerts on / Past, 50 rows at a time, and two clean-ups. Rows are keyed and patched
   in place; one listener on the page handles every row. Opening a network closes Settings and shows it. */
const NET_PAGE = 50, OLD_DAYS = 30;
let netQuery = "", netFilter = "all", netShow = NET_PAGE;
const quietable = () => (S.networks || []).filter(n => !n.connected && n.alerts);
const oldNetworks = () => (S.networks || []).filter(n => !n.connected && Date.now() / 1000 - (n.last_seen || 0) > OLD_DAYS * DAY);
const netsFocus = () => !$("nets-find").hidden && finePointer ? $("nets-q") : $("set-title");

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
