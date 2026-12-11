/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- views: Devices, Insights, Activity (sticky tabs) ---------- */
const VIEWS = ["devices", "insights", "activity"];
let view = VIEWS.includes(location.hash.slice(1)) ? location.hash.slice(1) : keep.get("view", "devices");
/* An alert's link, /#device=<key>, opens that device once the first scan is drawn (after sign-in, where that is needed).
   Read before showView() puts the view in the address. A link opened while the page is open opens it at once. */
const deviceHash = () => { try { const m = /^#device=(.+)$/.exec(location.hash); return m ? decodeURIComponent(m[1]) : ""; } catch (err) { return ""; } };
let linkedDevice = SNAPSHOT ? "" : deviceHash();
/* An alert about several new devices links to /#filter=new: the list opens on New, where "Mark all known" is. */
const newHash = () => location.hash === "#filter=new";
if (!SNAPSHOT && newHash()) { filter = "new"; view = "devices"; }
/* /#settings/<page> opens Settings on that page once the first state is in (after sign-in, where that is needed). The
   address first becomes the plain page, so Back from Settings never leaves ClarityNet. */
let linkedSettings = SNAPSHOT ? null : settingsHash();
if (linkedSettings !== null) history.replaceState(null, "", location.pathname + location.search);
if (!SNAPSHOT) addEventListener("hashchange", () => {
  const page = settingsHash();
  if (page !== null) {                 // Settings' own history entries are shown by popstate (settings.js); a typed link opens it
    if (history.state && history.state.settings) return;
    history.replaceState(null, "", location.pathname + location.search);
    return S ? openSettings(page) : (linkedSettings = page);
  }
  const key = deviceHash();
  if (key && shownAt !== null) openDevice(key); else if (key) linkedDevice = key;
  else if (newHash()) { filter = "new"; showView("devices"); render(true); history.replaceState(null, "", location.pathname); }
});

function showView(next, focus) {
  if (!VIEWS.includes(next)) return;
  const changed = next !== view;
  view = next;
  keep.set("view", view);
  if (!SNAPSHOT && !settingsOpen) history.replaceState(null, "", view === "devices" ? location.pathname : "#" + view);
  for (const name of VIEWS) {
    const tab = document.querySelector(`[data-view="${name}"]`), panel = $("view-" + name);
    tab.setAttribute("aria-selected", String(name === view));
    tab.tabIndex = name === view ? 0 : -1;
    panel.hidden = name !== view;
    if (name === view && changed && !calm) { panel.classList.remove("enter"); void panel.offsetWidth; panel.classList.add("enter"); }
  }
  if (changed) renderView();
  if (view === "insights" && changed) growCharts();
  moveInk();
  if (focus) document.querySelector(`[data-view="${view}"]`).focus();
  if (changed && $("views").classList.contains("stuck")) scrollTo({top: $("views-anchor").offsetTop, behavior: "instant"});
}

/* Insights and Activity are drawn only while shown: no work for charts nobody sees. */
function renderView() {
  if (!S || shownAt === null || S.error) return;
  if (view === "insights") renderInsights();
  else if (view === "activity") renderActivity();
}

/* The highlight slides under the chosen tab. */
function moveInk() {
  const tab = document.querySelector(`[data-view="${view}"]`), ink = $("tab-ink");
  if (!tab || !tab.offsetWidth) return;
  ink.style.width = tab.offsetWidth + "px";
  ink.style.transform = `translateX(${tab.offsetLeft}px)`;
}

/* Charts grow in when Insights opens; later updates just move smoothly. */
function growCharts() {
  if (calm) return;
  const box = $("view-insights");
  box.classList.remove("anim");
  void box.offsetWidth;
  box.classList.add("anim");
  clearTimeout(growCharts.timer);
  growCharts.timer = setTimeout(() => box.classList.remove("anim"), 1800);
}

/* ---------- insights ---------- */
const KIND_ORDER = ["phone", "computer", "tv", "speaker", "plug", "printer", "console", "router", "unknown"];
/* Seen on 3 or more days, or marked as known: a regular. The rest are visitors (same rule as the store's pruning). */
const regular = d => d.known || new Set((d.sessions || []).map(([a]) => new Date(a * 1000).toDateString())).size >= 3;

/* Only the shown network counts, and only while this computer was on it (S.watched): time away is not "offline". */
function renderInsights() {
  const now = nowS(), devs = S.devices.filter(d => !d.self), watched = S.watched || [], past = viewingPast();
  const weekFrom = now - 7 * DAY, today = midnight(), shown = shownNetwork();

  const seen = covered(watched, weekFrom, now);
  const last = watched.length ? watched[watched.length - 1] : null;
  setHTML($("ins-watched"), !shown ? "" : past && last
    ? `Last on ${esc(shown.name)}: ${esc(dayLabel(last[0]).replace(/^(Today|Yesterday)$/, w => w.toLowerCase()))}, ${esc(clock(last[0]))} to ${esc(clock(last[1]))}${info("watched")}`
    : `Watched ${esc(dur(seen))} of the last 7 days on ${esc(shown.name)}${info("watched")}`);

  const hour = new Date(); hour.setMinutes(0, 0, 0);           // local hours (time zones like +5:30 are not whole hours)
  const start = hour.getTime() / 1000 - 23 * HOUR;
  const hours = [...Array(24)].map((_, i) => [start + i * HOUR, Math.min(start + (i + 1) * HOUR, now)]);
  const looked = hours.map(([a, b]) => covered(watched, a, b));
  const counts = hours.map(([a, b]) => devs.filter(d => covered(d.sessions, a, b) > 0).length);
  const top = Math.max(...counts), peak = counts.lastIndexOf(top);
  const hourly = $("hourly");
  if (hourly.children.length !== 24) hourly.innerHTML = counts.map((_, i) => `<div class="hbar" style="--i:${i}"><b></b><small></small></div>`).join("");
  [...hourly.children].forEach((bar, i) => {
    const c = counts[i], at = hours[i][0], off = !looked[i] && !c;
    bar.className = "hbar" + (off ? " off" : c ? "" : " zero") + (i === 23 && !past ? " now" : "");
    bar.style.setProperty("--h", off ? "1" : (c / Math.max(1, top)).toFixed(3));
    bar.title = off ? `${hourLabel(at)}: not on this network` : `${hourLabel(at)}: ${c} ${plural(c, "device", "devices")}`;
    bar.lastElementChild.textContent = i === 23 ? "Now" : i % 6 === 0 ? hourLabel(at) : "";
  });
  $("peak").textContent = top ? `Peak ${hourLabel(hours[peak][0])} · ${top} ${plural(top, "device", "devices")}` : "";

  const days = [...Array(7)].map((_, i) => today - (6 - i) * DAY);
  const load = days.map(a => {
    const w = covered(watched, a, Math.min(a + DAY, now));
    return w ? devs.reduce((sum, d) => sum + covered(d.sessions, a, Math.min(a + DAY, now)), 0) / w : 0;
  });
  const busiest = Math.max(...load);
  const week = devs.filter(d => (d.sessions || []).some(stay => stay[1] >= weekFrom));
  const regulars = week.filter(regular).length;
  const tiles = [
    ["Devices seen", week.length],
    ["Regulars", regulars],
    ["Visitors", week.length - regulars],
    ["Busiest day", busiest ? weekday(days[load.indexOf(busiest)], "long") : seen ? "None" : "Not watched"],
  ];
  const fresh = devs.filter(d => d.new).length;
  $("ins-new").hidden = !fresh || past;
  setText($("ins-new"), `${fresh} new ${plural(fresh, "device", "devices")} to check`);
  const box = $("week-tiles");
  if (box.children.length !== tiles.length) box.innerHTML = tiles.map(([label]) => `<div class="tile"><small>${label}</small><b>0</b></div>`).join("");
  tiles.forEach(([, value], i) => {
    const b = box.children[i].lastElementChild;
    if (typeof value === "number") number(b, value); else if (b.textContent !== value) b.textContent = value;
  });

  /* Things that never leave (router, plugs, TVs) would fill this list, so they are only counted. */
  const span = Math.min(7 * DAY, now - Math.min(...devs.map(d => (d.sessions || [[now]])[0][0]), now));
  const timed = devs.filter(d => d.kind !== "router" && (regular(d) || !visitor(d))).map(d => ({d, t: covered(d.sessions, weekFrom, now)})).filter(x => x.t > 0);
  const always = timed.filter(x => span > 6 * HOUR && x.t >= span * .95);
  const ranked = timed.filter(x => !always.includes(x)).sort((a, b) => b.t - a.t).slice(0, 6);
  $("always").textContent = always.length ? `${always.length} always on` : "";
  $("always").title = always.map(x => x.d.name).join(", ");
  if (ranked.length) {
    patchList($("top"), ranked.map((x, i) => ({key: x.d.key, html: `<li data-key="${esc(x.d.key)}" style="--i:${i}" title="Open ${esc(x.d.name)}">
      <span class="ti">${kindIcon(x.d.kind)}</span><span class="tn"><span>${esc(x.d.name)}</span><i style="--w:${(x.t / ranked[0].t).toFixed(3)}"></i></span><em>${dur(x.t)}</em></li>`})));
  } else setHTML($("top"), `<li class="muted">${always.length ? "Everything here stayed connected all the time." : "Fills in as scans run."}</li>`);

  /* Important devices: each one's last 7 days as a bar, lowest uptime first (no data last). */
  const imp = devs.filter(d => d.important).sort((a, b) => upOf(a) - upOf(b) || a.name.localeCompare(b.name));
  $("ins-up").hidden = !imp.length && (readOnly() || past);
  setText($("up-note"), imp.length ? "Last 7 days" : "");
  if (imp.length) {
    patchList($("up-list"), imp.map((d, i) => ({key: d.key, html: `<li data-key="${esc(d.key)}" style="--i:${i}" title="Open ${esc(d.name)}">
      <span class="ti">${kindIcon(d.kind)}</span><span class="tn"><span>${esc(d.name)}</span>${d.uptime && d.uptime.week != null ? uptimeBar(d)
        : '<div class="ubar"><i class="nodata" style="left:0;width:100%"></i></div>'}</span><em>${d.uptime && d.uptime.week != null ? upPct(d.uptime.week) : "No data"}</em></li>`})));
  } else setHTML($("up-list"), '<li class="muted">Turn on Important for a device to see its uptime here.</li>');

  /* What is connected right now, by type. */
  const here = devs.filter(d => !d.away);
  const mix = KIND_ORDER.map(kind => [kind, here.filter(d => d.kind === kind).length]).filter(([, n]) => n).sort((a, b) => b[1] - a[1]);
  $("mix-note").textContent = here.length ? `${here.length} now` : "";
  /* Each type's share of what is here, as labelled bars: the names carry identity, so no colour key is needed. */
  setHTML($("mix"), mix.length ? `<ol class="top plain">${mix.map(([kind, n], i) => `<li style="--i:${i}">
      <span class="ti">${kindIcon(kind)}</span><span class="tn"><span>${esc(kindName(kind))}</span><i style="--w:${(n / here.length).toFixed(3)}"></i></span><em>${n}</em></li>`).join("")}</ol>`
    : `<p class="muted">${past ? "This computer is not on this network now." : "Nothing connected right now."}</p>`);
}

const upOf = d => d.uptime && d.uptime.week != null ? d.uptime.week : 101;   // for sorting: no data after 100%

/* ---------- activity ---------- */
/* Built from what the state already holds: each device's stays (sessions) and when this computer was on
   the shown network (S.watched). So it covers every kept day, and saved reports have it too. */
const EVENT_TEXT = {joined: "joined for the first time", back: "came online", left: "went away", offline: "went offline", online: "is back online"};
/* Events the program logs about the network itself (no device): the internet check and the scans. */
const SYS_TEXT = {internet_down: "Internet stopped answering", internet_back: "Internet is back", scans_failing: "Scans keep failing", scans_ok: "Scans work again"};
const EVENT_FILTERS = [["all", "All"], ["joined", "Joined"], ["back", "Came online"], ["left", "Went away"], ["offline", "Offline"],
                       ["online", "Back online"], ["internet", "Internet"], ["scans", "Scans"]];
const evKind = e => e.what.startsWith("internet") ? "internet" : e.what.startsWith("scans") ? "scans" : e.what;   // its filter
const SAME_SCAN = 90;                       // seconds: a device stay that starts or ends with this computer's own
const FOLD_GAP = 30 * 60, FOLD_MIN = 3;     // visitors coming and going closer than this fold together, 3 or more
const visitor = d => !d.known && !d.label && !d.group && !d.note && !d.watch;
let actFilter = "all", actQuery = "", actWho = "all", actGroup = "", actSpan = 0, actHour = null, actDays = 2;
let actFrom = 0, actTo = 0;                 // a custom range (actSpan -1), in seconds, both ends included
const actOpen = new Set();                  // folded rows someone opened

/* Every event, newest first: {t, what, key} for devices; {t, what: "arrive" | "depart", keys, first} for this
   computer joining or leaving the network. Device stays that begin or end with this computer's own visit are
   folded into that line, so leaving home is one line, not one per device. Cached per state. */
let actOf = null, actAll = [];
function activityEvents() {
  if (actOf === S) return actAll;
  actOf = S;
  const now = nowS(), watched = (S.watched || []).slice().sort((a, b) => a[0] - b[0]);
  const connected = !viewingPast(), net = [];
  watched.forEach(([a, b], i) => {
    net.push({t: a, what: "arrive", keys: [], first: i === 0});
    if (!(connected && i === watched.length - 1)) net.push({t: b, what: "depart", keys: []});
  });
  const near = (what, t) => net.find(n => n.what === what && Math.abs(n.t - t) <= SAME_SCAN);
  const out = [];
  for (const d of S.devices || []) {
    if (d.self) continue;
    const stays = (d.sessions || []).slice().sort((a, b) => a[0] - b[0]);
    stays.forEach(([a, b], i) => {
      const first = i === 0 && d.first_seen && Math.abs(a - d.first_seen) <= SAME_SCAN;
      const arrive = near("arrive", a);
      if (arrive) arrive.keys.push(d.key); else out.push({t: a, what: first ? "joined" : "back", key: d.key});
      if (i === stays.length - 1 && !d.away) return;        // still here
      const depart = near("depart", b);
      if (depart) depart.keys.push(d.key); else out.push({t: b, what: "left", key: d.key, stay: Math.max(60, b - a)});
    });
  }
  for (const e of S.events || []) {         // logged, not built from presence: important devices, the internet, the scans
    if (EVENT_TEXT[e.what] && (e.what === "offline" || e.what === "online")) out.push({t: e.t, what: e.what, key: e.key});
    else if (SYS_TEXT[e.what]) out.push({t: e.t, what: e.what, sys: true});
  }
  actAll = out.concat(net).filter(e => e.t <= now + 60).sort((a, b) => b.t - a.t);
  return actAll;
}

/* The count on the Activity tab: device events today. Kept fresh even while another view is shown. */
function activityBadge() {
  const since = midnight(), today = activityEvents().filter(e => e.t >= since && e.key).length;
  setText($("t-activity"), today ? short(today) : "");
  $("t-activity").title = today ? `${today} today` : "";
}

function dayLabel(at) {
  const day = new Date(at * 1000); day.setHours(0, 0, 0, 0);
  const diff = Math.round((midnight() - day.getTime() / 1000) / DAY);
  return diff === 0 ? "Today" : diff === 1 ? "Yesterday" : new Date(at * 1000).toLocaleDateString([], {weekday: "long", day: "numeric", month: "short"});
}
const dayStart = at => { const d = new Date(at * 1000); d.setHours(0, 0, 0, 0); return d.getTime() / 1000; };

/* The events the filters let through (all but the type filter, so its counts stay useful). */
function actMatches(e) {
  if (actSpan > 0 && e.t < midnight() - (actSpan - 1) * DAY) return false;
  if (actSpan < 0 && (e.t < actFrom || e.t > actTo)) return false;
  if (actHour && (e.t < actHour || e.t >= actHour + HOUR)) return false;
  if (!e.key) return !actQuery && actWho === "all" && !actGroup;          // this computer's own lines
  const d = device(e.key);
  if (!d) return false;
  if (actWho === "known" ? visitor(d) : actWho === "visitors" ? !visitor(d) : false) return false;
  if (actGroup && d.group !== actGroup) return false;
  return !actQuery || hay(d).includes(actQuery);
}
const hayOf = new WeakMap();                // search text per device object (a new state brings new objects)
const hay = d => { let text = hayOf.get(d); if (text === undefined) hayOf.set(d, text = haystack(d)); return text; };

/* One day's rows: visitors coming and going close together fold into one row. */
function foldDay(items) {
  const rows = [];
  let run = [];
  const flush = () => {
    if (new Set(run.map(e => e.key)).size >= FOLD_MIN) rows.push({fold: run});
    else rows.push(...run);
    run = [];
  };
  for (const e of items) {
    const d = e.key && device(e.key), loose = d && visitor(d);
    if (loose && (!run.length || run[run.length - 1].t - e.t <= FOLD_GAP)) { run.push(e); continue; }
    if (run.length) flush();
    if (loose) run.push(e); else rows.push(e);
  }
  if (run.length) flush();
  return rows;
}

function eventRow(e, i, sub) {
  const d = device(e.key), stay = e.what === "left" && e.stay ? ` <span class="ev-stay">after ${dur(e.stay)}</span>` : "";
  return `<li class="${sub ? "ev-sub" : ""}" style="--i:${Math.min(i, 12)}"><i class="ev ${esc(e.what)}"></i><span class="ev-ico">${kindIcon(d ? d.kind : "unknown")}</span>
    <span><button class="evname" type="button" data-key="${esc(e.key)}">${esc(d ? d.name : e.key)}</button> ${esc(EVENT_TEXT[e.what])}${stay}</span>
    <time data-at="${e.t}" tabindex="0">${nowS() - e.t < 3 * HOUR ? ago(e.t) : esc(clock(e.t))}</time></li>`;
}

function sysRow(e, i) {
  return `<li class="ev-sys" style="--i:${Math.min(i, 12)}"><i class="ev ${esc(e.what)}"></i><span class="ev-ico">${I.globe}</span>
    <span><b>${esc(SYS_TEXT[e.what])}</b></span><time data-at="${e.t}" tabindex="0">${nowS() - e.t < 3 * HOUR ? ago(e.t) : esc(clock(e.t))}</time></li>`;
}

function netRow(e, i) {
  const name = (shownNetwork() || {}).name || "this network", id = "n" + e.t, opened = actOpen.has(id), n = e.keys.length;
  const text = e.what === "depart" ? `This computer left ${esc(name)}` : `This computer ${e.first ? "joined" : "is back on"} ${esc(name)}`;
  const many = n ? `<button class="ev-more" type="button" data-open="${id}" aria-expanded="${opened}">${n} ${plural(n, "device", "devices")} ${e.what === "depart" ? "were here" : "here"}${I.chev}</button>` : "";
  const list = opened ? `<div class="ev-names">${e.keys.map(key => { const d = device(key); return d ? `<button class="evname" type="button" data-key="${esc(key)}">${esc(d.name)}</button>` : ""; }).join("")}</div>` : "";
  return `<li class="ev-net${opened ? " open" : ""}" style="--i:${Math.min(i, 12)}"><i class="ev net"></i><span class="ev-ico">${kindIcon("router")}</span>
    <span><b>${text}</b>${many}${list}</span><time data-at="${e.t}" tabindex="0">${esc(clock(e.t))}</time></li>`;
}

function foldRow(run, i) {
  const id = "f" + run[0].t + run[0].key, opened = actOpen.has(id), n = new Set(run.map(e => e.key)).size;
  const kinds = [...new Set(run.map(e => (device(e.key) || {}).kind || "unknown"))].slice(0, 3);
  const rows = opened ? run.map((e, k) => eventRow(e, k, true)).join("") : "";
  return `<li class="ev-fold${opened ? " open" : ""}" style="--i:${Math.min(i, 12)}"><i class="ev fold"></i><span class="ev-ico stack">${kinds.map(kindIcon).join("")}</span>
    <span class="ev-fold-txt"><button class="ev-more" type="button" data-open="${id}" aria-expanded="${opened}"><b>${n} visitors came and went</b>${I.chev}</button>${info("fold")}</span>
    <time><span data-at="${run[run.length - 1].t}" tabindex="0">${esc(clock(run[run.length - 1].t))}</span> to <span data-at="${run[0].t}" tabindex="0">${esc(clock(run[0].t))}</span></time></li>${rows}`;
}

/* 24 small bars: that day's device events per hour. A click shows only that hour. */
function dayStrip(day, items) {
  const per = Array(24).fill(0);
  for (const e of items) if (e.key) per[new Date(e.t * 1000).getHours()]++;
  const top = Math.max(1, ...per);
  return `<span class="day-hours" role="group" aria-label="Events per hour">${per.map((n, h) => {
    const at = day + h * HOUR, on = actHour === at;
    return `<button type="button" class="${n ? "" : "zero"}${on ? " on" : ""}" data-hour="${at}" style="--h:${(n / top).toFixed(2)}" title="${esc(hourLabel(at))}: ${n} ${plural(n, "event", "events")}" aria-label="${esc(hourLabel(at))}, ${n} ${plural(n, "event", "events")}" aria-pressed="${on}"></button>`;
  }).join("")}</span>`;
}

function daySummary(items) {
  const n = what => items.filter(e => e.what === what).length;
  return [[n("joined"), "joined"], [n("back"), "came online"], [n("left"), "went away"], [n("offline"), "went offline"]]
    .filter(([k]) => k).map(([k, text]) => `${k} ${text}`).join(" · ");
}

function renderActivity() {
  const all = activityEvents().filter(actMatches);
  const n = what => all.filter(e => what === "all" || evKind(e) === what).length;
  if (actFilter !== "all" && !n(actFilter)) actFilter = "all";
  setHTML($("act-seg"), EVENT_FILTERS.filter(([key]) => key === "all" || n(key))
    .map(([key, label]) => `<button type="button" data-act-filter="${key}" aria-pressed="${key === actFilter}">${label}<i>${short(key === "all" ? all.filter(e => e.key).length : n(key))}</i></button>`).join(""));
  const who = {known: "Known only", visitors: "Visitors only"}[actWho];
  const span = actSpan < 0 ? `${whenS(actFrom)} to ${whenS(actTo)}` : {1: "Today", 7: "Last 7 days"}[actSpan];
  $("act-range").hidden = actSpan >= 0;
  setHTML($("act-chips"), (actHour ? chip(`${dayLabel(actHour)}, ${hourLabel(actHour)} to ${hourLabel(actHour + HOUR)}`, "hour") : "")
    + (who ? chip(who, "who") : "") + (actGroup ? chip(`Group: ${actGroup}`, "group") : "") + (span ? chip(span, "days") : ""));
  const groups = [...new Set((S.devices || []).map(d => d.group).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  if (actGroup && !groups.includes(actGroup)) actGroup = "";
  $("act-group-wrap").hidden = !groups.length;
  setHTML($("act-group"), `<option value="">All</option>` + groups.map(g => `<option${g === actGroup ? " selected" : ""}>${esc(g)}</option>`).join(""));

  const list = all.filter(e => actFilter === "all" || evKind(e) === actFilter);
  const days = [];
  for (const e of list) {
    const day = dayStart(e.t);
    if (!days.length || days[days.length - 1][0] !== day) days.push([day, []]);
    days[days.length - 1][1].push(e);
  }
  const shown = days.slice(0, actDays);
  setHTML($("act-list"), shown.length ? shown.map(([day, items]) => {
    let i = 0;
    const rows = foldDay(items).map(row => row.fold ? foldRow(row.fold, i++) : row.key ? eventRow(row, i++) : row.sys ? sysRow(row, i++) : netRow(row, i++)).join("");
    return `<section class="day"><h4><span class="day-name">${esc(dayLabel(day))}</span><span class="h4note">${esc(daySummary(items))}</span>${dayStrip(day, items)}</h4><ol class="events">${rows}</ol></section>`;
  }).join("")
    : activityEvents().length ? '<div class="act-empty"><p class="muted">No events match.</p><button class="btn sm" id="act-clear" type="button">Clear filters</button></div>'
    : '<p class="muted act-empty">Nothing yet. Devices joining, coming back and going away show here.</p>');
  const next = days[actDays];
  $("act-more").hidden = !next;
  if (next) setText($("act-more"), `Show ${dayLabel(next[0])}`);
  $("act-end").hidden = !!next || !shown.length || actSpan !== 0 || !!actHour;
  setText($("act-end"), `That's everything kept (${Math.max(8, keepDays())} days).`);
}

/* The events shown (folded rows opened up), as a spreadsheet. */
function exportActivity() {
  const name = (shownNetwork() || {}).name || "";
  const two = n => String(n).padStart(2, "0");
  const local = t => { const d = new Date(t * 1000); return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`; };
  const lines = [["Local time", "UTC time", "Device", "IP address", "Hardware address", "Event", "Stay (minutes)", "Network"]].concat(
    activityEvents().filter(actMatches).filter(e => actFilter === "all" || evKind(e) === actFilter).map(e => {
      const d = e.key ? device(e.key) || {} : {};
      const what = e.key ? EVENT_TEXT[e.what] : e.sys ? SYS_TEXT[e.what] : e.what === "depart" ? "this computer left" : "this computer joined";
      return [local(e.t), new Date(e.t * 1000).toISOString().replace(".000", ""), e.key ? d.name : "", d.ip, d.mac, what, e.stay ? Math.round(e.stay / 60) : "", name];
    }));
  saveFile(csv(lines), "activity", "csv");
}

/* ---------- wiring ---------- */
$("views").addEventListener("click", event => { const tab = event.target.closest("[data-view]"); if (tab) showView(tab.dataset.view); });
$("views").addEventListener("keydown", event => {
  if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key) || !event.target.closest("[data-view]")) return;
  event.preventDefault();
  const at = VIEWS.indexOf(view);
  showView(VIEWS[event.key === "Home" ? 0 : event.key === "End" ? VIEWS.length - 1 : (at + (event.key === "ArrowRight" ? 1 : VIEWS.length - 1)) % VIEWS.length], true);
});
$("ins-new").addEventListener("click", () => { filter = "new"; showView("devices"); render(true); });
$("act-seg").addEventListener("click", event => {
  const button = event.target.closest("[data-act-filter]");
  if (!button) return;
  actFilter = button.dataset.actFilter;
  renderActivity();
});
$("act-more").addEventListener("click", () => { actDays++; renderActivity(); });
$("act-list").addEventListener("click", event => {
  const name = event.target.closest(".evname"), more = event.target.closest("[data-open]"), hour = event.target.closest("[data-hour]");
  if (event.target.closest(".info")) return;
  if (name) openDevice(name.dataset.key);
  else if (more) { const id = more.dataset.open; actOpen.has(id) ? actOpen.delete(id) : actOpen.add(id); renderActivity(); }
  else if (hour) { const at = +hour.dataset.hour; actHour = actHour === at ? null : at; actDays = Math.max(actDays, 2); renderActivity(); }
  else if (event.target.closest("#act-clear")) clearActivityFilters();
});
function clearActivityFilters() {
  actFilter = "all"; actQuery = ""; actWho = "all"; actGroup = ""; actSpan = 0; actHour = null; actFrom = actTo = 0;
  $("act-q").value = ""; $("act-who").value = "all"; $("act-days").value = "0";
  renderActivity();
}
$("act-chips").addEventListener("click", event => {
  const button = event.target.closest("[data-chip]");
  if (!button) return;
  const key = button.dataset.chip;
  if (key === "hour") actHour = null;
  else if (key === "who") { actWho = "all"; $("act-who").value = "all"; }
  else if (key === "group") actGroup = "";
  else { actSpan = 0; actFrom = actTo = 0; $("act-days").value = "0"; }
  renderActivity();
});
/* A custom range: From and To to the second. They start as the last 7 days; From after To swaps them. */
const toInput = at => { const d = new Date(at * 1000), two = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}T${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`; };
const fromInput = value => { const t = new Date(value).getTime() / 1000; return isNaN(t) ? null : Math.round(t); };
function readRange() {
  const from = fromInput($("act-from").value), to = fromInput($("act-to").value);
  if (from == null || to == null) return;
  [actFrom, actTo] = from <= to ? [from, to] : [to, from];
  actSpan = -1;
  actDays = 2;
  renderActivity();
}
$("act-from").addEventListener("change", readRange);
$("act-to").addEventListener("change", readRange);
$("act-q").addEventListener("input", event => { actQuery = event.target.value.trim().toLowerCase(); actDays = 2; renderActivity(); });
$("act-who").addEventListener("change", event => { actWho = event.target.value; renderActivity(); });
$("act-group").addEventListener("change", event => { actGroup = event.target.value; renderActivity(); });
$("act-days").addEventListener("change", event => {
  if (event.target.value !== "custom") { actSpan = +event.target.value; renderActivity(); return; }
  if (!actFrom) { actTo = Math.round(nowS()); actFrom = midnight() - 6 * DAY; }
  $("act-from").value = toInput(actFrom);
  $("act-to").value = toInput(actTo);
  readRange();
});
$("act-view-btn").innerHTML = `${I.sliders}<span>View</span>`;
$("act-export").innerHTML = I.down;
$("act-view-btn").addEventListener("click", () => toggleMenu($("act-view-btn")));
$("act-export").addEventListener("click", exportActivity);
$("act-q").insertAdjacentHTML("afterend", I.search);
$("top").addEventListener("click", event => { const item = event.target.closest("[data-key]"); if (item) openDevice(item.dataset.key); });
$("up-list").addEventListener("click", event => { const item = event.target.closest("[data-key]"); if (item) openDevice(item.dataset.key); });
addEventListener("resize", moveInk);
if (document.fonts) document.fonts.ready.then(moveInk);
if ("IntersectionObserver" in window) {
  new IntersectionObserver(([entry]) => $("views").classList.toggle("stuck", !entry.isIntersecting)).observe($("views-anchor"));
}
