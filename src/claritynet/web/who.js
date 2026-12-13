/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- "Who's this?": name devices one card at a time; "Find it": spot a device by turning it off and on ---------- */
let whoOpen = false, whoMode = "", whoQueue = [], whoAt = 0, whoNamed = 0, whoKind = "", whoFound = false, whoBefore = null;
let findScanned = false;
const KIND_SHORT = {computer: "Computer", phone: "Phone", tv: "TV", speaker: "Speaker", printer: "Printer", console: "Console", plug: "Smart home", unknown: "Other"};
const KIND_WORD = {computer: "computer", phone: "phone", tv: "TV", speaker: "speaker", printer: "printer", console: "console", plug: "device", unknown: "device"};

/* Devices worth a look: new ones and ones with no name at all, here now first. */
const toReview = () => (S && S.devices || []).filter(d => !d.self && !d.gateway && (d.new || !d.named))
  .sort((a, b) => a.away - b.away || b.new - a.new || ipNum(a.ip) - ipNum(b.ip));

/* 'Galaxy-A54.lan' -> 'Galaxy A54'; a name a person typed (with spaces) stays as it is. */
const prettyName = host => /\s/.test(host) ? host.trim() : host.split(".")[0].replace(/[-_]+/g, " ").trim();

function suggestions(d) {
  const out = [];
  const add = v => { v = (v || "").trim(); if (v && v !== d.label && !out.some(o => o.toLowerCase() === v.toLowerCase())) out.push(v); };
  if (d.host) add(prettyName(d.host));
  if (d.model) add(d.model);
  const maker = (d.vendor || "").split(/[\s,]+/)[0];
  if (maker) add(`${maker} ${KIND_WORD[d.kind] || "device"}`);
  return out.slice(0, 3);
}

/* The hours of the day this device was here on at least 3 of the last 7 days: "6 AM to 9 AM, 5 PM to 11 PM". */
function usualHours(sessions) {
  const start = midnight() - 7 * DAY, here = [];
  for (let h = 0; h < 24; h++) {
    let days = 0;
    for (let day = 0; day < 7; day++) if (covered(sessions, start + day * DAY + h * HOUR, start + day * DAY + (h + 1) * HOUR) >= 900) days++;
    here.push(days >= 3);
  }
  if (here.every(Boolean)) return "All day";
  const from = here.indexOf(false), spans = [];
  for (let i = 1, run = -1; i <= 24; i++) {             // walk once round the clock, starting after an empty hour
    const h = (from + i) % 24;
    if (here[h] && run < 0) run = h;
    if (!here[h] && run >= 0) { spans.push([run, h]); run = -1; }
  }
  const label = h => hourLabel(midnight() + h * HOUR);
  return spans.slice(0, 3).map(([a, b]) => `${label(a)} to ${label(b)}`).join(", ");
}

function clues(d) {
  const status = d.away ? `Away, last seen ${ago(d.last_seen)}` : d.responding ? "Online" + (d.ms == null ? "" : " · " + took(d.ms)) : "Connected, quiet";
  const usual = usualHours(d.sessions);
  return [
    ["Maker", d.vendor ? esc(d.vendor) : d.private ? "Hidden" + info("private") : "Not known"],
    d.host && [d.system_said ? "Name it gave" : "Name found", esc(d.host)],
    d.system && ["System", esc(d.system) + (d.system_said ? "" : " <small>(a guess)</small>")],
    d.model && ["Model", esc(d.model)],
    d.services && d.services.length && ["Services", esc(d.services.map(s => s.label).join(", "))],
    usual && ["Usually here", esc(usual)],
    ["First seen", esc(d.first_seen ? ago(d.first_seen) : "Unknown")],
    ["Now", esc(status)],
  ].filter(Boolean);
}

/* ---------- open, close, move ---------- */
function openWho(mode) {
  if (readOnly() || !S || shownAt === null || viewingPast()) return;
  closeSettings();
  if (!whoOpen) whoBefore = document.activeElement;
  whoOpen = true;
  $("who").inert = false;
  $("who").setAttribute("aria-hidden", "false");
  $("who").classList.add("open");
  $("scrim").classList.add("open");
  if (mode === "find") return startFind();
  whoMode = "review";
  whoQueue = toReview().map(d => d.key);
  whoAt = 0; whoNamed = 0; whoFound = false;
  showCard(0);
}

function closeWho() {
  if (!whoOpen) return;
  if (whoMode === "find") api("/api/find", "POST", {on: false}).catch(() => {});
  whoOpen = false;
  whoMode = "";
  $("who").classList.remove("open");
  $("scrim").classList.remove("open");
  $("who").setAttribute("aria-hidden", "true");
  $("who").inert = true;
  if (whoBefore && whoBefore.isConnected && whoBefore.focus) whoBefore.focus();
}

/* Swap the body: the old content slides out one way and the new one in from the other side. */
function swapWho(html, foot, dir, focus) {
  const body = $("who-body");
  const put = () => {
    body.innerHTML = html;
    body._html = html;
    setHTML($("who-foot"), foot);
    body.scrollTop = 0;
    const target = focus && $(focus);
    if (target) { target.focus({preventScroll: true}); target.select(); }
  };
  if (calm || !dir || !body.firstChild) return put();
  body.animate([{opacity: 1, transform: "none"}, {opacity: 0, transform: `translateX(${-28 * dir}px)`}], {duration: 150, easing: "ease-in"})
    .onfinish = () => {
      put();
      body.animate([{opacity: 0, transform: `translateX(${28 * dir}px)`}, {opacity: 1, transform: "none"}], {duration: 320, easing: "cubic-bezier(.2,.7,.2,1)"});
    };
}

function setHead(title, count, progress) {
  setText($("who-head"), title);
  setText($("who-count"), count);
  $("who-progress").style.transform = `scaleX(${progress})`;
}

/* ---------- "Who's this?" cards ---------- */
function showCard(dir) {
  const d = whoAt < whoQueue.length ? device(whoQueue[whoAt]) : null;
  if (!d) return whoAt < whoQueue.length ? (whoAt++, showCard(dir)) : showDone(dir);
  whoKind = d.kind_user || d.kind_auto;
  const total = whoQueue.length, sugg = suggestions(d), value = d.label || sugg[0] || "", chips = sugg.filter(s => s !== value);
  setHead(whoFound ? "Found it" : "Who's this?", whoFound ? "" : `${whoAt + 1} of ${total}`, whoFound ? 1 : whoAt / total);
  const status = d.away ? "away" : d.responding ? "on" : "";
  const html = `<div class="who-hero">
      <div class="who-plate${whoFound ? " found" : ""}" id="who-plate">${kindIcon(whoKind)}</div>
      <div class="who-id">
        ${whoFound ? `<span class="who-badge">${I.check}Found it</span>` : d.new ? '<span class="who-badge new">New</span>' : ""}
        <h3>${d.named ? esc(d.name) : '<span class="who-none">No name yet</span>'}</h3>
        <p><i class="dot ${status}"></i>${esc(d.ip)}<span>·</span>${esc(d.mac || "No hardware address")}</p>
      </div>
    </div>
    <dl class="who-clues">${clues(d).map(([k, v], i) => `<div style="--i:${i}"><dt>${k}</dt><dd>${v}</dd></div>`).join("")}</dl>
    <label class="who-field" for="who-name"><span>Name${info("name")}</span></label>
    <input class="who-input" id="who-name" maxlength="60" autocomplete="off" spellcheck="false" value="${esc(value)}" placeholder="For example: Living room TV">
    ${chips.length ? `<div class="who-sugg" aria-label="Suggestions">${chips.map(s => `<button type="button" class="who-chip" data-sugg="${esc(s)}">${I.star}${esc(s)}</button>`).join("")}</div>` : ""}
    <div class="who-field"><span>Type</span><b id="who-kind">${KIND_SHORT[whoKind] || "Other"}</b></div>
    <div class="who-kinds" role="radiogroup" aria-label="Type">${Object.keys(KIND_SHORT).map(k =>
      `<button type="button" role="radio" aria-checked="${k === whoKind}" data-kind="${k}" aria-label="${KIND_SHORT[k]}" title="${KIND_SHORT[k]}">${kindIcon(k)}</button>`).join("")}</div>`;
  const findIcon = d.named || calm ? I.find : `<span class="find-hint">${I.find}</span>`;
  const foot = `${whoFound ? "" : `<button class="link" type="button" data-who="find">${findIcon}Find a device</button>`}<span class="grow"></span>
    <span class="who-hint"><kbd>Enter</kbd> saves</span>
    ${whoFound ? "" : '<button class="btn" type="button" data-who="skip">Skip</button>'}
    <button class="btn solid" type="button" data-who="save">${I.check}Save</button>`;
  swapWho(html, foot, dir, finePointer ? "who-name" : "");
}

async function saveCard() {
  const d = device(whoQueue[whoAt]);
  if (!d) return nextCard();
  const label = $("who-name").value.trim(), now = d.kind_user || d.kind_auto;
  const body = {key: d.key, known: true, seen: true};
  if (label) body.label = label;
  if (whoKind !== now) body.kind = whoKind === d.kind_auto ? "" : whoKind;
  try {
    S = await api("/api/device", "POST", body);
  } catch (err) {
    return toast(err.fromScanner ? err.message : "The scanner has stopped");
  }
  render(true);
  whoNamed++;
  const plate = $("who-plate");
  if (plate && !calm) {                   // a short "done" beat on the icon before the next card
    plate.innerHTML = I.check;
    plate.classList.add("saved");
    await sleep(380);
  }
  if (whoOpen) nextCard();
}

function nextCard() {
  whoAt++;
  if (whoFound) return showDone(1);
  showCard(1);
}

function showDone(dir) {
  const none = !whoQueue.length;
  setHead(whoFound ? "Found it" : "Who's this?", "", 1);
  const left = toReview().filter(d => !d.away && !d.named).length;
  const html = `<div class="who-done">
      <div class="who-burst" aria-hidden="true">${I.star}${"<i></i>".repeat(8)}</div>
      <h3>${none ? "Every device has a name" : whoNamed ? "Nicely done" : "That's all for now"}</h3>
      <p>${none ? "Nothing new to look at. When a new device joins, it shows up here."
        : `${whoNamed} ${plural(whoNamed, "device", "devices")} named` + (left ? `, ${left} still without a name.` : ".")}</p>
      <p class="who-tip">Not sure which device is which? Use <b>Find a device</b>: turn a device off and on, and ClarityNet shows which one it is.</p>
    </div>`;
  const foot = `<button class="link" type="button" data-who="find">${I.find}Find a device</button><span class="grow"></span>
    <button class="btn solid" type="button" data-who="close">Close</button>`;
  swapWho(html, foot, dir);
  whoFound = false;
}

/* ---------- "Find it" ---------- */
async function startFind() {
  whoMode = "find";
  findScanned = false;
  setHead("Find a device", "", 0);
  swapWho(findHTML(), findFoot(), whoAt ? 1 : 0);
  try {
    S = await api("/api/find", "POST", {on: true});
  } catch (err) {
    toast(err.fromScanner ? err.message : "The scanner has stopped");
    return closeWho();
  }
  findLoop();
}

async function findLoop() {
  while (whoOpen && whoMode === "find") {
    if (!document.hidden) {
      try { const next = await api("/api/state"); if (next) draw(next); } catch (err) { halted(); }   // keep trying: a busy moment passes
      if (whoOpen && whoMode === "find") renderFind();
    }
    await sleep(1000);
  }
}

/* Which device it was: one that said its name while joining is certain; otherwise one that went and came back. */
function findResult(f) {
  const heard = f.heard.filter(k => device(k));
  return heard.length ? heard : f.back.filter(k => device(k) && !f.heard.length);
}

function renderFind() {
  const f = S.find;
  if (!f) return;
  const found = findResult(f);
  if (f.heard.some(k => !device(k)) && !found.length && !findScanned) { findScanned = true; scan(); }   // a device no scan had found
  if (found.length === 1) {
    api("/api/find", "POST", {on: false}).then(draw).catch(() => {});
    whoMode = "review"; whoFound = true; whoQueue = found; whoAt = 0; whoNamed = 0;
    return showCard(1);
  }
  const left = Math.max(0, f.until - Math.round(nowS()));
  setHTML($("who-body"), findHTML(f, found));
  setHTML($("who-foot"), findFoot(f));
  const time = $("find-left");
  if (time) setText(time, `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")} left`);
  setHead("Find a device", "", f.over ? 1 : found.length ? .9 : f.gone.length || f.heard.length ? .55 : .15);
}

function findHTML(f, found) {
  f = f || {gone: [], back: [], heard: [], watching: 0, over: false};
  found = found || [];
  const off = f.gone.length || f.heard.length, phase = f.over ? "over" : found.length ? "pick" : off ? "on" : "off";
  if (phase === "pick") {
    return `<div class="find"><p class="find-lead">More than one device went away and came back. Which one is it?</p>
      <div class="find-pick">${found.map(k => { const d = device(k); return `<button type="button" data-pick="${esc(k)}">${kindIcon(d.kind)}<b>${esc(d.name)}</b><small>${esc(d.ip)}</small></button>`; }).join("")}</div></div>`;
  }
  const step = (n, state, title, text) => `<li class="${state}"><i>${state === "done" ? I.check : n}</i><div><b>${title}</b><small>${text}</small></div></li>`;
  return `<div class="find ${phase}">
      <div class="find-scope" aria-hidden="true"><span class="find-sweep"></span><span class="find-ring"></span><span class="find-ring two"></span>
        <div class="find-core">${I.find}</div></div>
      ${phase === "over" ? `<div class="find-over"><h3>Nothing changed</h3>
          <p>No device went away and came back. Some phones keep Wi-Fi on in the background: try flight mode instead.
          Wired devices: unplug the network cable for 10 seconds.</p></div>`
        : `<ol class="find-steps">
          ${step(1, off ? "done" : "now", "Turn off its Wi-Fi", "Or switch on flight mode, or unplug its cable.")}
          ${step(2, off ? "now" : "", "Wait 5 seconds, then turn it back on", "ClarityNet points to it when it comes back.")}
        </ol>
        <p class="find-status" aria-live="polite"><span class="find-live"></span>${S && S.hearing ? "Listening and watching" : "Watching"}
          ${f.watching} ${plural(f.watching, "device", "devices")}<span>·</span><span id="find-left">2:00 left</span></p>`}
    </div>`;
}

function findFoot(f) {
  return (f && f.over ? '<button class="btn" type="button" data-who="find">Try again</button>' : "")
    + `<span class="grow"></span><button class="btn${f && f.over ? " solid" : ""}" type="button" data-who="close">${f && f.over ? "Close" : "Cancel"}</button>`;
}

/* ---------- events ---------- */
$("who").addEventListener("click", event => {
  const act = event.target.closest("[data-who]");
  if (act) {
    const what = act.dataset.who;
    if (what === "close") return closeWho();
    if (what === "skip") return nextCard();
    if (what === "save") return saveCard();
    if (what === "find") return startFind();
  }
  const chip = event.target.closest("[data-sugg]");
  if (chip) {
    const input = $("who-name");
    input.value = chip.dataset.sugg;
    input.focus();
    if (!calm) input.animate([{boxShadow: "0 0 0 4px color-mix(in srgb, var(--navy) 25%, transparent)"}, {boxShadow: "0 0 0 0 transparent"}], {duration: 600});
    return;
  }
  const kind = event.target.closest("[data-kind]");
  if (kind) {
    whoKind = kind.dataset.kind;
    $("who").querySelectorAll("[data-kind]").forEach(b => b.setAttribute("aria-checked", String(b === kind)));
    setText($("who-kind"), KIND_SHORT[whoKind]);
    const plate = $("who-plate");
    if (plate) {
      plate.innerHTML = kindIcon(whoKind);
      if (!calm) plate.animate([{transform: "scale(.82)"}, {transform: "scale(1.06)"}, {transform: "none"}], {duration: 380, easing: "cubic-bezier(.2,.7,.2,1)"});
    }
    return;
  }
  const pick = event.target.closest("[data-pick]");
  if (pick) {
    api("/api/find", "POST", {on: false}).then(draw).catch(() => {});
    whoMode = "review"; whoFound = true; whoQueue = [pick.dataset.pick]; whoAt = 0; whoNamed = 0;
    showCard(1);
  }
});
$("who").addEventListener("keydown", event => {
  if (event.key === "Enter" && event.target.id === "who-name") { event.preventDefault(); saveCard(); }
  else if (event.key === "Tab") {                       // keep the focus inside the dialog
    const items = [...$("who").querySelectorAll("button, input")].filter(el => !el.disabled && el.offsetParent);
    const first = items[0], last = items[items.length - 1];
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
    else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
  }
});
$("who-close").innerHTML = I.close;
$("find-btn").innerHTML = `${I.find}Find a device`;
$("who-close").addEventListener("click", closeWho);
$("scrim").addEventListener("click", closeWho);
$("find-btn").addEventListener("click", () => openWho("find"));
$("review").addEventListener("click", () => openWho("review"));
