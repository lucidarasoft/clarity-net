/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- the radar: the router in the middle (this computer when there is none), every device placed by how fast it answered ---------- */
const TOP = 34, SPLIT = 9;           // degrees kept clear at the top (the way to the internet), and between Wi-Fi and cable
const reachOf = ms => Math.max(46, Math.min(222, 84 + 56 * Math.log10(Math.max(ms, .01))));
const MARKS = ["1 ms", "10 ms", "100 ms"];
let radarHub = "";                   // who is in the middle: "router", "self" or "" (for the radar's "i")

function svg(tag, attrs, parent) {
  const el = document.createElementNS(NS, tag);
  for (const name in attrs) el.setAttribute(name, attrs[name]);
  if (parent) parent.appendChild(el);
  return el;
}

/* A dot on the dial. With a kind it becomes a bigger dot carrying that kind's icon, kept upright
   (the returned group, or null). Hover and click are handled once for the whole dial, below. */
function makeNode(key, parent, size, kind) {
  const g = svg("g", {class: kind ? "pop-in iconic" : "pop-in"}, parent);
  svg("circle", {class: "halo", r: size + 7}, g);
  svg("circle", {class: "core", r: size}, g);
  let upright = null;
  if (kind) {
    upright = svg("g", {class: "upright"}, g);
    svg("g", {class: "glyph", transform: `scale(${size / 16}) translate(-12 -12)`}, upright).innerHTML = KINDS[kind][1];
  }
  svg("circle", {class: "hit", r: size + 13, "data-key": key}, g);
  return upright;
}
const dial = $("arms").ownerSVGElement;
const marks = [...dial.querySelectorAll(".marks text")].slice(0, MARKS.length);
dial.addEventListener("mouseover", event => { const hit = event.target.closest(".hit"); if (hit) setHot(hit.dataset.key); });
dial.addEventListener("mouseout", event => { if (event.target.closest(".hit")) setHot(null); });
dial.addEventListener("click", event => { const hit = event.target.closest(".hit"); if (hit) openDevice(hit.dataset.key); });

function plot(devs) {
  const router = devs.find(d => d.gateway) || null, middle = router || devs.find(d => d.self) || null;
  radarHub = router ? "router" : middle ? "self" : "";
  const base = router && router.ms != null ? router.ms : 0;   // with the router in the middle, count only the time after it
  const reach = d => d.self ? reachOf(base) : !d.responding ? 252 : d.ms == null ? 222 : reachOf(d.ms - base);
  const orbiting = devs.filter(d => d !== middle);
  const split = !!router && mixedLinks;                        // Wi-Fi on one side, cable on the other
  const groups = split ? ["wifi", "", "cable"].map(link => orbiting.filter(d => d.link === link)).filter(g => g.length) : [orbiting];
  const step = (360 - TOP - (groups.length - 1) * SPLIT) / Math.max(1, orbiting.length);
  const dot = orbiting.length > 30 ? 4.5 : orbiting.length > 18 ? 5.5 : 6.5;      // busy networks get smaller dots
  const seen = new Set(), wedges = [];
  let fresh = 0, at = -90 + TOP / 2;
  const place = (d, want) => {
    const r = reach(d), icon = d.gateway ? "router" : d.self ? "computer" : "";
    let arm = arms.get(d.key);
    if (arm && arm.icon !== icon) { arm.el.remove(); if (arm.ring) arm.ring.remove(); arms.delete(d.key); arm = null; }
    if (!arm) {
      const el = svg("g", {class: "arm enter"});
      el.style.setProperty("--i", fresh++);
      const spoke = svg("line", {class: "spoke", x1: 0, y1: 0, x2: 1, y2: 0}, el);
      const node = svg("g", {class: "node"}, el);
      const size = icon ? 12 : dot;
      arm = {el, spoke, node, angle: want, icon, size, ring: null, upright: makeNode(d.key, node, size, icon)};
      arms.set(d.key, arm);
      $("arms").appendChild(el);
    } else {
      arm.el.classList.remove("enter");
      arm.angle += ((want - arm.angle) % 360 + 540) % 360 - 180;       // swing the short way round
    }
    arm.r = r;
    arm.on = d.responding;
    arm.el.classList.toggle("quiet", !d.responding);
    arm.el.classList.toggle("gw", !!d.gateway);
    arm.el.classList.toggle("fresh", !!d.new);
    arm.el.classList.toggle("you", !!d.self);
    arm.el.style.transform = `rotate(${arm.angle}deg)`;
    arm.spoke.style.transform = `scaleX(${r})`;
    arm.node.style.transform = `translateX(${r}px)`;
    if (arm.upright) arm.upright.style.transform = `rotate(${-arm.angle}deg)`;
    seen.add(d.key);
  };
  for (const group of groups) {                                 // clockwise from the top, clear of the way to the internet
    const from = at;
    for (const d of group) { place(d, at + step / 2); at += step; }
    if (split && group[0].link) wedges.push(sector(from, at, group[0].link));
    at += SPLIT;
  }
  setHTML($("sectors"), wedges.join(""));
  arms.forEach((arm, key) => {
    if (seen.has(key)) return;
    arms.delete(key);
    arm.el.classList.add("leave");
    if (arm.ring) arm.ring.remove();
    setTimeout(() => arm.el.remove(), 450);
  });
  const kind = middle && (middle.gateway ? "router" : "computer");
  if ((hub && hub.key + " " + hub.kind) !== (middle && middle.key + " " + kind)) {
    $("hub").replaceChildren();
    hub = null;
    if (middle) {
      const el = svg("g", {class: `hub ${kind} enter`}, $("hub"));
      makeNode(middle.key, el, 14, kind);
      hub = {key: middle.key, kind, el};
    }
  }
  marks.forEach((mark, i) => setText(mark, (router ? "+" : "") + MARKS[i]));
  const shown = new Set(visible().map(d => d.key));
  arms.forEach((arm, key) => arm.el.classList.toggle("dim", !shown.has(key)));
}

/* A faint wedge behind the Wi-Fi or the cable devices, with that icon near the rim. */
function sector(from, to, link) {
  const p = (r, deg) => `${(r * Math.cos(deg * Math.PI / 180)).toFixed(1)} ${(r * Math.sin(deg * Math.PI / 180)).toFixed(1)}`;
  const big = to - from > 180 ? 1 : 0;
  return `<path class="sector ${link}" d="M${p(262, from)}A262 262 0 ${big} 1 ${p(262, to)}L${p(30, to)}A30 30 0 ${big} 0 ${p(30, from)}Z"/>`
    + `<g class="sector-ico ${link}" transform="translate(${p(238, (from + to) / 2)})"><title>${linkName(link)}</title><circle r="11"/>`
    + `<g transform="translate(-7 -7)">${I[link]}</g></g>`;
}

/* The way to the internet: the line up from the middle and the chip at its end. Online or Offline is the
   system's own check; a time shows only when the person turned on the internet check (Settings). */
function plotInternet() {
  const net = viewingPast() ? null : S.internet, chip = $("inet");
  chip.hidden = !net;
  if (!net) return;
  const timed = !!net.target && net.ms != null, off = net.online === false && !timed;
  const state = off ? " bad" : timed || net.online ? " on" : "";
  chip.className = "inet" + state;
  $("uplink").setAttribute("class", "uplink" + state);
  chip.disabled = readOnly();                    // it opens Settings > Internet
  chip.title = net.target ? `Ping to ${net.target}` + (timed ? "" : ": no answer") : readOnly() ? "" : "Measure how fast the internet answers";
  setHTML(chip, I.globe + `<span>${timed ? took(net.ms) : off ? "Offline" : net.online ? "Online" : net.target ? "No answer" : "Internet"}</span>`);
}

function setHot(key) {
  document.querySelectorAll(".hot").forEach(el => el.classList.remove("hot"));
  $("arms").classList.remove("focus");
  const d = key && device(key);
  if (!d || d.away) { tip.classList.remove("show"); return; }
  const row = rows.querySelector(`[data-key="${CSS.escape(key)}"]`);
  const arm = arms.get(key);
  if (row) row.classList.add("hot");
  if (arm) arm.el.classList.add("hot"); else if (hub && hub.key === key) hub.el.classList.add("hot");
  $("arms").classList.add("focus");
  const turn = arm ? arm.angle * Math.PI / 180 : 0, r = arm ? arm.r : 0;
  const x = 50 + r * Math.cos(turn) / 6, y = 50 + r * Math.sin(turn) / 6;       // percent of the 600-unit dial
  tip.style.left = x + "%";
  tip.style.top = y + "%";
  tip.style.setProperty("--shift", x < 24 ? "-14%" : x > 76 ? "-86%" : "-50%");
  const title = document.createElement("b");
  title.textContent = d.name;
  tip.replaceChildren(title, d.ip + (d.self ? " · this computer" : !d.responding ? " · quiet" : d.ms == null ? "" : " · " + took(d.ms)));
  tip.classList.add("show");
}

/* The sweep turns slowly at rest and quickly during a scan; a device blips as the sweep passes it.
   When the scanner has stopped, the sweep slows to a halt, so it never looks like scanning.
   The turning is a Web Animation, so the compositor draws it with no script per frame. A light timer,
   four times a second, eases the speed and plans the blips of the next beat; it rests while the radar
   is off screen, under a panel or a dialog, or the tab is hidden. */
const REST = 18, BUSY = 170, TURN = 360 / REST * 1000, BEAT = 250;   // degrees a second; ms per turn at rest
let spin = null, rate = 0, planned = -Infinity, onScreen = true;

/* Where the sweep points, in degrees, counted on without wrapping. */
const heading = () => -90 + spin.currentTime / TURN * 360;

function radarBeat() {
  const want = stopped ? 0 : S && S.scanning ? BUSY / REST : 1;
  rate = Math.abs(want - rate) < .01 ? want : rate + (want - rate) * .55;
  const run = rate > 0 && onScreen && !document.hidden && !panelOpen();
  if (!run) { if (spin.playState === "running") spin.pause(); return; }
  spin.updatePlaybackRate(rate);
  if (spin.playState !== "running") spin.play();
  if (stopped) return;
  const now = heading(), speed = REST * rate / 1000;            // degrees a millisecond
  const from = Math.max(planned, now), to = Math.min(now + speed * BEAT, from + 360);
  planned = to;
  arms.forEach(arm => {
    if (!arm.on || arm.el.classList.contains("dim")) return;
    const ahead = ((arm.angle - from) % 360 + 360) % 360;
    if (ahead < to - from) blip(arm, (from + ahead - now) / speed);
  });
}

/* One ring that grows and fades where the device sits; transform and opacity only, so no repaint. */
function blip(arm, delay) {
  if (!arm.ring) {
    arm.ring = document.createElement("i");
    arm.ring.style.setProperty("--d", (arm.size + 1) / 3 + "%");    // diameter: 2 * (size + 1) of 600 units
    $("blips").appendChild(arm.ring);
  }
  const turn = arm.angle * Math.PI / 180;
  arm.ring.style.left = 50 + arm.r * Math.cos(turn) / 6 + "%";
  arm.ring.style.top = 50 + arm.r * Math.sin(turn) / 6 + "%";
  arm.ring.animate([{opacity: .55, transform: "translate(-50%, -50%) scale(1)"},
                    {opacity: 0, transform: "translate(-50%, -50%) scale(3.6)"}],
                   {duration: 1600, delay: Math.max(0, delay), easing: "cubic-bezier(.2,.7,.2,1)"});
}

function startRadar() {
  spin = sweep.animate([{transform: "rotate(-90deg)"}, {transform: "rotate(270deg)"}], {duration: TURN, iterations: Infinity});
  spin.pause();
  setInterval(radarBeat, BEAT);
  if ("IntersectionObserver" in window) new IntersectionObserver(([entry]) => { onScreen = entry.isIntersecting; }).observe(scope);
}
