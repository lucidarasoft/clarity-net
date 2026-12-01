/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- views: Devices, Insights, Activity (sticky tabs) ---------- */
const VIEWS = ["devices", "insights", "activity"];
let view = VIEWS.includes(location.hash.slice(1)) ? location.hash.slice(1) : keep.get("view", "devices");

function showView(next, focus) {
  if (!VIEWS.includes(next)) return;
  const changed = next !== view;
  view = next;
  keep.set("view", view);
  if (!SNAPSHOT) history.replaceState(null, "", view === "devices" ? location.pathname : "#" + view);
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
function renderInsights() {
  const now = nowS(), devs = S.devices.filter(d => !d.self);

  const start = Math.floor(now / HOUR) * HOUR - 23 * HOUR;
  const counts = [...Array(24)].map((_, i) => devs.filter(d => covered(d.sessions, start + i * HOUR, Math.min(start + (i + 1) * HOUR, now)) > 0).length);
  const top = Math.max(...counts), peak = counts.lastIndexOf(top);
  const hourly = $("hourly");
  if (hourly.children.length !== 24) hourly.innerHTML = counts.map((_, i) => `<div class="hbar" style="--i:${i}"><b></b><small></small></div>`).join("");
  [...hourly.children].forEach((bar, i) => {
    const c = counts[i], at = start + i * HOUR;
    bar.className = "hbar" + (c ? "" : " zero") + (i === 23 ? " now" : "");
    bar.style.setProperty("--h", (c / Math.max(1, top)).toFixed(3));
    bar.title = `${hourLabel(at)}: ${c} ${plural(c, "device", "devices")}`;
    bar.lastElementChild.textContent = i === 23 ? "Now" : i % 6 === 0 ? hourLabel(at) : "";
  });
  $("peak").textContent = top ? `Peak ${hourLabel(start + peak * HOUR)} · ${top} ${plural(top, "device", "devices")}` : "";

  const weekFrom = now - 7 * DAY, today = midnight();
  const days = [...Array(7)].map((_, i) => today - (6 - i) * DAY);
  const load = days.map(a => devs.reduce((sum, d) => sum + covered(d.sessions, a, Math.min(a + DAY, now)), 0));
  const busiest = Math.max(...load);
  const tiles = [
    ["Devices seen", devs.filter(d => (d.sessions || []).some(stay => stay[1] >= weekFrom)).length],
    ["New", devs.filter(d => d.first_seen && d.first_seen >= weekFrom).length],
    ["Average online", (counts.reduce((a, b) => a + b, 0) / 24).toFixed(1)],
    ["Busiest day", busiest ? weekday(days[load.indexOf(busiest)], "long") : "None"],
  ];
  const box = $("week-tiles");
  if (box.children.length !== tiles.length) box.innerHTML = tiles.map(([label]) => `<div class="tile"><small>${label}</small><b>0</b></div>`).join("");
  tiles.forEach(([, value], i) => {
    const b = box.children[i].lastElementChild;
    if (typeof value === "number") number(b, value); else if (b.textContent !== value) b.textContent = value;
  });

  /* Things that never leave (router, plugs, TVs) would fill this list, so they are only counted. */
  const span = Math.min(7 * DAY, now - Math.min(...devs.map(d => (d.sessions || [[now]])[0][0]), now));
  const timed = devs.filter(d => !d.gateway).map(d => ({d, t: covered(d.sessions, weekFrom, now)})).filter(x => x.t > 0);
  const always = timed.filter(x => span > 6 * HOUR && x.t >= span * .95);
  const ranked = timed.filter(x => !always.includes(x)).sort((a, b) => b.t - a.t).slice(0, 6);
  $("always").textContent = always.length ? `${always.length} always on` : "";
  $("always").title = always.map(x => x.d.name).join(", ");
  if (ranked.length) {
    patchList($("top"), ranked.map((x, i) => ({key: x.d.key, html: `<li data-key="${esc(x.d.key)}" style="--i:${i}" title="Open ${esc(x.d.name)}">
      <span class="ti">${kindIcon(x.d.kind)}</span><span class="tn"><span>${esc(x.d.name)}</span><i style="--w:${(x.t / ranked[0].t).toFixed(3)}"></i></span><em>${dur(x.t)}</em></li>`})));
  } else setHTML($("top"), `<li class="muted">${always.length ? "Everything here stayed connected all the time." : "Fills in as scans run."}</li>`);

  /* What is connected right now, by type. */
  const here = devs.filter(d => !d.away);
  const mix = KIND_ORDER.map(kind => [kind, here.filter(d => d.kind === kind).length]).filter(([, n]) => n).sort((a, b) => b[1] - a[1]);
  $("mix-note").textContent = here.length ? `${here.length} now` : "";
  /* Each type's share of what is here, as labelled bars: the names carry identity, so no colour key is needed. */
  setHTML($("mix"), mix.length ? `<ol class="top plain">${mix.map(([kind, n], i) => `<li style="--i:${i}">
      <span class="ti">${kindIcon(kind)}</span><span class="tn"><span>${esc(kindName(kind))}</span><i style="--w:${(n / here.length).toFixed(3)}"></i></span><em>${n}</em></li>`).join("")}</ol>`
    : '<p class="muted">Nothing connected right now.</p>');
}

/* ---------- activity ---------- */
/* The count on the Activity tab: events today. Kept fresh even while another view is shown. */
function activityBadge() {
  const since = midnight(), today = (S.events || []).filter(e => e.t >= since).length;
  setText($("t-activity"), today ? String(today) : "");
  $("t-activity").title = today ? `${today} today` : "";
}

const EVENT_TEXT = {joined: "joined for the first time", back: "came online", left: "went away"};
const EVENT_FILTERS = [["all", "All"], ["joined", "Joined"], ["back", "Came online"], ["left", "Went away"]];
let actFilter = "all", actShown = 50;

function dayLabel(at) {
  const day = new Date(at * 1000); day.setHours(0, 0, 0, 0);
  const diff = Math.round((midnight() - day.getTime() / 1000) / DAY);
  return diff === 0 ? "Today" : diff === 1 ? "Yesterday" : new Date(at * 1000).toLocaleDateString([], {weekday: "long", day: "numeric", month: "short"});
}

function renderActivity() {
  const all = S.events || [];
  const n = what => all.filter(e => what === "all" || e.what === what).length;
  if (actFilter !== "all" && !n(actFilter)) actFilter = "all";
  setHTML($("act-seg"), EVENT_FILTERS.filter(([key]) => key === "all" || n(key))
    .map(([key, label]) => `<button type="button" data-act-filter="${key}" aria-pressed="${key === actFilter}">${label}<i>${n(key)}</i></button>`).join(""));

  const list = all.filter(e => actFilter === "all" || e.what === actFilter);
  const shown = list.slice(0, actShown), groups = [];
  for (const e of shown) {
    const label = dayLabel(e.t);
    if (!groups.length || groups[groups.length - 1][0] !== label) groups.push([label, []]);
    groups[groups.length - 1][1].push(e);
  }
  setHTML($("act-list"), groups.length ? groups.map(([label, items]) => `<section class="day"><h4>${esc(label)}<span class="h4note">${items.length} ${plural(items.length, "event", "events")}</span></h4>
    <ol class="events">${items.map((e, i) => {
      const d = device(e.key);
      return `<li style="--i:${Math.min(i, 12)}"><i class="ev ${esc(e.what)}"></i><span class="ev-ico">${kindIcon(d ? d.kind : "unknown")}</span>
        <span><button class="evname" type="button" data-key="${esc(e.key)}">${esc(d ? d.name : e.name)}</button> ${esc(EVENT_TEXT[e.what] || e.what)}</span>
        <time title="${esc(when(e.t))}">${nowS() - e.t < 3 * HOUR ? ago(e.t) : esc(clock(e.t))}</time></li>`;
    }).join("")}</ol></section>`).join("")
    : '<p class="muted act-empty">Nothing yet. Devices joining, coming back and leaving show here.</p>');
  $("act-more").hidden = list.length <= actShown;
  $("act-more").textContent = `Show ${Math.min(50, list.length - actShown)} more`;
}

/* ---------- wiring ---------- */
$("views").addEventListener("click", event => { const tab = event.target.closest("[data-view]"); if (tab) showView(tab.dataset.view); });
$("views").addEventListener("keydown", event => {
  if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key) || !event.target.closest("[data-view]")) return;
  event.preventDefault();
  const at = VIEWS.indexOf(view);
  showView(VIEWS[event.key === "Home" ? 0 : event.key === "End" ? VIEWS.length - 1 : (at + (event.key === "ArrowRight" ? 1 : VIEWS.length - 1)) % VIEWS.length], true);
});
$("act-seg").addEventListener("click", event => {
  const button = event.target.closest("[data-act-filter]");
  if (!button) return;
  actFilter = button.dataset.actFilter;
  actShown = 50;
  renderActivity();
});
$("act-more").addEventListener("click", () => { actShown += 50; renderActivity(); });
$("act-list").addEventListener("click", event => { const button = event.target.closest(".evname"); if (button) openDevice(button.dataset.key); });
$("top").addEventListener("click", event => { const item = event.target.closest("[data-key]"); if (item) openDevice(item.dataset.key); });
addEventListener("resize", moveInk);
if (document.fonts) document.fonts.ready.then(moveInk);
if ("IntersectionObserver" in window) {
  new IntersectionObserver(([entry]) => $("views").classList.toggle("stuck", !entry.isIntersecting)).observe($("views-anchor"));
}
