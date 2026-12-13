/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* Everything else about one device, in cards, plus the things you can change or do. */
const pings = new Map();               // key -> {busy: true} or {results, at} from "Ping now"
function detailHTML(d) {
  const ro = readOnly() || viewingPast(), canPing = !SNAPSHOT && !viewingPast();     // family view: look and ping
  let n = 0;
  const at = () => `style="--i:${n++}"`;
  const maker = d.vendor || (d.private ? "Hidden" : !d.mac ? "Unknown" : S.vendors ? "Not listed" : "Not looked up");
  const copyBtn = (v, what) => v ? `<button class="copy" type="button" data-copy="${esc(v)}" aria-label="Copy ${what}" title="Copy">${I.copy}</button>` : "";
  const kv = list => `<dl class="kv">${list.filter(Boolean).map(([k, v, tipKey]) => `<dt>${k}${tipKey ? info(tipKey) : ""}</dt><dd>${v}</dd>`).join("")}</dl>`;
  const toggleRow = (label, act, on, tipKey) => `<div class="toggle-row"><span>${label}${info(tipKey)}</span><button class="switch" type="button" role="switch" data-act="${act}" aria-checked="${on}" aria-label="${label}"><span class="track"><span class="thumb"></span></span></button></div>`;
  const status = d.self ? '<i class="dot me"></i>This computer' : d.away ? `<i class="dot away"></i>Away${d.last_seen ? " · " + ago(d.last_seen) : ""}`
    : d.responding ? `<i class="dot on"></i>Online${d.ms == null ? "" : " · " + took(d.ms)}`
    : '<i class="dot"></i>Quiet' + (d.missing && d.last_seen ? " · not seen " + dur(nowS() - d.last_seen) : "");
  const pills = [
    `<span class="pill">${status}</span>`,
    `<span class="pill">${esc(kindName(d.kind))}</span>`,
    d.group ? `<span class="pill">${esc(d.group)}</span>` : "",
    d.self || d.gateway ? "" : `<span class="pill${d.known ? "" : " warn"}">${d.known ? I.check + "Known" : "Unknown"}</span>`,
    d.watch ? `<span class="pill">${I.bellSm}Watching</span>` : "",
    d.important ? `<span class="pill">${I.flag}Important</span>` : "",
  ].join("");
  const p = pings.get(d.key);
  const ports = new Set(d.self || d.away ? [] : (d.services || []).map(svc => svc.port));   // what a scan found it listening on
  const acts = [
    canPing && !d.self && d.ip && !d.away ? `<button class="btn sm" type="button" data-act="ping"${p && p.busy ? " disabled" : ""}>${I.pulse} Ping now</button>` : "",
    d.web && !d.away ? `<a class="btn sm" href="${esc(d.web)}" target="_blank" rel="noopener noreferrer">${I.ext} Web page</a>` : "",
    !ro && !S.server && ports.has(445) ? `<button class="btn sm" type="button" data-act="open-files">${I.ext} Files</button>` : "",   // a server's own screen
    !ro && !S.server && ports.has(3389) && S.platform === "Windows" ? `<button class="btn sm" type="button" data-act="open-rdp">${I.ext} Remote desktop</button>` : "",
    !ro && d.mac && !d.self && !d.gateway && !d.private ? `<button class="btn sm" type="button" data-act="wake" title="Wake-on-LAN: works for wired computers that have it turned on">${I.power} Wake</button>` : "",
    !ro && d.away ? `<button class="btn sm warn" type="button" data-act="forget">${I.trash} Forget</button>` : "",
  ].join("");

  let live = "";
  if (p && p.busy) live = `<div class="live c12" ${at()}><span class="spin"></span>Checking ${esc(d.ip)}, three tries…</div>`;
  else if (p) {
    const got = p.results.filter(r => r.ms != null), avgPing = got.length ? got.reduce((a, r) => a + r.ms, 0) / got.length : null;
    const width = ms => Math.max(.08, Math.min(1, Math.log10(Math.max(ms, .3) / .3) / Math.log10(1000 / .3))).toFixed(3);
    live = `<div class="live c12" ${at()}><div class="live-sum"><b>Live check${info("ping")}</b>
        <span>${got.length} of ${p.results.length} answered${avgPing == null ? "" : " · average " + took(avgPing)}</span></div>
      <div class="tries">${p.results.map((r, i) => `<div class="try${r.ms == null ? " off" : ""}" style="--i:${i};--w:${r.ms == null ? 0 : width(r.ms)}">
        <small>Try ${i + 1}</small><b>${r.ms == null ? "No answer" : took(r.ms)}</b>${r.how === "port" ? "<em>port</em>" : ""}<i></i></div>`).join("")}</div>
      <span class="live-time">${clock(p.at)}</span></div>`;
  }

  const hist = d.history || [];
  const pts = hist.filter(x => x[1] != null).map(x => x[1]);
  const rate = hist.length ? Math.round(100 * pts.length / hist.length) + "%" : "None";
  const listed = d.self || d.away ? [] : d.services || [], plain = listed.filter(svc => svc.port !== 22);   // SSH has its own line
  const services = (plain.length ? plain : listed).map(svc => svc.url
    ? `<a class="tag web" href="${esc(svc.url)}" target="_blank" rel="noopener noreferrer" title="Open port ${esc(svc.port)}">${esc(svc.label)}</a>`
    : `<span class="tag" title="Port ${esc(svc.port)}">${esc(svc.label)}</span>`);
  const identity = kv([
    ["IP address", `<span>${esc(d.ip || "Unknown")}</span>${copyBtn(d.ip, "IP address")}`],
    ["Hardware", `<span>${esc(d.mac || "Unknown")}</span>${copyBtn(d.mac, "hardware address")}`],
    !d.gateway && ["Connection", `<span>${esc(d.link ? linkTitle(d) : "Unknown")}</span>`, "link"],
    ["Host name", `<span>${esc(d.host || "None")}</span>`],
    ["Maker", `<span>${esc(maker)}</span>` + (d.private && !d.vendor ? info("private") : "")],
    d.model && ["Model", `<span title="${esc(d.model)}">${esc(d.model)}</span>`],
    !d.self && ["System", `<span>${d.system ? esc(d.system) : "Unknown"}</span>`, d.system ? (d.system_said ? "system_said" : "system") : ""],
    ports.has(22) && ["Remote login", `<span>ssh ${esc(d.ip)}</span>${copyBtn("ssh " + d.ip, "login command")}`, "ssh"],
    !d.self && !d.away ? ["Services", servicesLine(d, services, ro || d.missing), "services"] : ro && services.length && ["Services", `<span class="tags">${services.join("")}</span>`],
  ]);
  const answer = d.away ? "None" : d.via === "ping" ? "Ping" : d.via === "tcp" ? "Port" : d.via === "mdns" ? "Name" : "None";
  const activity = kv([
    !d.self && ["Answer", esc(answer) + (d.ms != null && !d.away ? " · " + took(d.ms) : ""), "answer"],
    ["First seen", esc(whenS(d.first_seen))],
    ["Last seen", d.away || d.missing ? esc(whenS(d.last_seen)) : "Now"],
    !d.self && hist.length > 1 && ["Answered", `${rate} of ${hist.length} scans`],
  ]);

  let settings = "";
  if (!ro) {
    const kinds = (S.kinds || Object.keys(KINDS)).filter(k => k !== "router" || d.gateway);
    settings = `<section class="card c4 settings${d.self ? "" : " tall"}" ${at()}><h4>Your settings</h4>
      <label class="fld"><span>Name${info("name")}</span><span class="inline">
        <input class="nm" maxlength="60" autocomplete="off" spellcheck="false" value="${esc(d.label)}" placeholder="${esc(d.host ? d.host.split(".")[0] : "Give it a name")}">
        <button class="btn sm" type="button" data-act="save">Save</button></span></label>
      <label class="fld"><span>Type</span><select data-act="kind">
        <option value="">Automatic (${esc(kindName(d.kind_auto))})</option>
        ${kinds.map(k => `<option value="${k}"${d.kind_user === k ? " selected" : ""}>${esc(kindName(k))}</option>`).join("")}
      </select></label>
      ${d.self || d.gateway ? "" : `<label class="fld"><span>Connection${info("link")}</span><select data-act="link">
        <option value="">Automatic (${d.link_auto ? linkName(d.link_auto) : "unknown"})</option>
        <option value="wifi"${d.link_user === "wifi" ? " selected" : ""}>Wi-Fi</option><option value="cable"${d.link_user === "cable" ? " selected" : ""}>Cable</option>
      </select></label>`}
      <label class="fld"><span>Group${info("group")}</span><input class="grp" list="groups" maxlength="30" autocomplete="off" value="${esc(d.group)}" placeholder="For example: Living room"></label>
      <label class="fld"><span>Note${info("note")}</span><textarea class="note" maxlength="500" rows="2" placeholder="For example: Dad's work laptop">${esc(d.note)}</textarea></label>
      <div class="toggles">${d.self || d.gateway ? "" : toggleRow("Known", "known", d.known, "known")}${d.self ? "" : toggleRow("Alert when it joins or leaves", "watch", d.watch, "watch")
        + toggleRow("Important", "important", !!d.important, "important") + (d.important ? importantTime(d) : "")}</div>
      ${d.self ? "" : `<button class="link danger" type="button" data-act="clear-device">Clear this device's history</button>`}
    </section>`;
  } else if (d.note) {
    settings = `<section class="card c4" ${at()}><h4>Note</h4><p class="note-ro">${esc(d.note)}</p></section>`;
  }
  const side = !!settings;
  const pair = side ? "c4" : "c6";
  const presence = d.self ? "" : presenceHTML(d, side ? "c8" : "c12", at);
  const up = d.self || !d.important ? "" : uptimeHTML(d, at);
  const trend = d.self ? "" : `<section class="card c12" ${at()}><h4>Answer time${info("trend")}</h4>${spark(hist, true)}
    <div class="tiles">${[["Average", pts.length ? took(pts.reduce((a, b) => a + b, 0) / pts.length) : "None"], ["Fastest", pts.length ? took(Math.min(...pts)) : "None"],
      ["Slowest", pts.length ? took(Math.max(...pts)) : "None"], ["Answered", rate]].map(([k, v]) => `<div class="tile"><small>${k}</small><b>${v}</b></div>`).join("")}</div></section>`;
  return `<div class="detail"><div class="dhead c12" ${at()}><div class="pills">${pills}</div>${acts ? `<div class="acts">${acts}</div>` : ""}</div>${live}
    <section class="card ${pair}" ${at()}><h4>Identity</h4>${identity}</section>
    <section class="card ${pair}" ${at()}><h4>Activity</h4>${activity}</section>
    ${settings}${presence}${up}${trend}</div>`;
}

/* An important device: how long it may be offline before an alert (5, 15 or 60 minutes). */
function importantTime(d) {
  return `<div class="imp-time"><span>Alert if offline for</span><div class="seg" role="group" aria-label="Alert if offline for">${[5, 15, 60].map(m =>
    `<button type="button" data-act="important-time" data-min="${m}" aria-pressed="${d.important === m}">${m} min</button>`).join("")}</div></div>`;
}

/* When the device was connected: the last 24 hours as a strip, and the last 7 days as bars. */
function presenceHTML(d, cls, at) {
  const now = nowS(), from = now - DAY;
  const stays = (d.sessions || []).map(([a, b]) => [Math.max(a, from), Math.min(Math.max(b, a + 60), now)]).filter(([a, b]) => b > a);
  const bars = stays.map(([a, b]) => `<i class="${!d.away && now - b < 120 ? "now" : ""}" style="left:${((a - from) / DAY * 100).toFixed(2)}%;width:${((b - a) / DAY * 100).toFixed(2)}%" title="${esc(clock(a))} to ${esc(clock(b))}"></i>`).join("");
  const ticks = [24, 18, 12, 6, 0].map(h => `<span style="left:${100 - h / 24 * 100}%">${h ? esc(hourLabel(now - h * HOUR)) : "Now"}</span>`).join("");
  const today = midnight();
  const days = [...Array(7)].map((_, i) => { const a = today - (6 - i) * DAY, t = covered(d.sessions, a, Math.min(a + DAY, now)); return {a, t}; });
  const week = days.map(({a, t}, i) => `<div class="wd${i === 6 ? " today" : ""}" title="${esc(weekday(a, "long"))}: ${t ? dur(t) : "not seen"}"><b style="--h:${t ? Math.max(.05, t / DAY).toFixed(3) : 0};--i:${i}"></b><small>${esc(weekday(a))}</small></div>`).join("");
  return `<section class="card ${cls}" ${at()}><h4>Online history${info("presence")}<span class="h4note">${dur(covered(d.sessions, from, now))} in the last 24 h</span></h4>
    <div class="strip"><div class="strip-bars">${bars}</div><div class="strip-ticks">${ticks}</div></div>
    <div class="week">${week}</div></section>`;
}

/* An important device: how much of the watched time it answered (24 hours, 7 days), the week as a bar, and the
   last 5 outages. Time ClarityNet was not watching is "No data" (grey), not an outage. */
function uptimeHTML(d, at) {
  const u = d.uptime;
  if (!u || u.week == null) return `<section class="card c12 uptime" ${at()}><h4>Uptime${info("uptime")}</h4><p class="muted up-none">No data yet. It fills in as scans run.</p></section>`;
  const tile = (label, v) => `<div class="tile"><small>${label}</small><b>${v == null ? "No data" : upPct(v)}</b></div>`;
  const outs = u.outages.slice(0, 5).map(([a, b]) => `<li><span>${esc(weekday(a))} ${esc(clock(a))}</span><em>${esc(dur(b - a))}${b >= u.at ? " so far" : ""}</em></li>`).join("");
  const key = [["on", "Online"], ["out", "Offline"], ["nodata", "No data"]].map(([cls, label]) => `<span><i class="${cls}"></i>${label}</span>`).join("");
  return `<section class="card c12 uptime" ${at()}><h4>Uptime${info("uptime")}</h4>
    <div class="up-grid"><div class="up-main"><div class="tiles up-tiles">${tile("Last 24 hours", u.day)}${tile("Last 7 days", u.week)}</div>${uptimeBar(d)}
      <div class="ukey">${key}</div></div>
    <div class="up-outs"><small>Last outages</small>${outs ? `<ol>${outs}</ol>` : '<p class="muted">None in the last 7 days.</p>'}</div></div></section>`;
}
const upPct = v => `${+v.toFixed(1)}%`;

/* The last 7 days of an important device as one bar: online (green), outages (red), no data (grey: ClarityNet was
   not watching, or the device was not known yet). Built from the state alone, so saved reports have it too. */
function uptimeBar(d) {
  const u = d.uptime, to = u.at, from = to - 7 * DAY, span = 7 * DAY;
  const left = a => ((a - from) / span * 100).toFixed(2), width = (a, b) => ((b - a) / span * 100).toFixed(2);
  const gaps = [];
  let at = from;
  for (const [a, b] of S.watched || []) {
    if (b <= from) continue;
    if (a > at) gaps.push([at, Math.min(a, to)]);
    at = Math.max(at, b);
  }
  if (at < to) gaps.push([at, to]);
  if (d.first_seen > from) gaps.push([from, Math.min(d.first_seen, to)]);
  const seg = (cls, [a, b], title) => `<i class="${cls}" style="left:${left(a)}%;width:${width(a, b)}%" title="${esc(title)}"></i>`;
  return `<div class="ubar" role="img" aria-label="Online ${u.week == null ? "no data" : upPct(u.week)} in the last 7 days">${gaps.filter(([a, b]) => b > a).map(g => seg("nodata", g, "No data")).join("")}${
    u.outages.map(o => seg("out", o, `Offline ${weekday(o[0])} ${clock(o[0])}, ${dur(o[1] - o[0])}`)).join("")}</div>`;
}

/* "Ping now": check one device a few times, right now. */
async function pingNow(key) {
  pings.set(key, {busy: true});
  refreshDetail(key);
  try {
    const res = await api("/api/ping", "POST", {key});
    pings.set(key, {results: res.results, at: Date.now() / 1000});
    const ok = res.results.filter(r => r.ms != null).length;
    toast(ok ? `${ok} of ${res.results.length} replies` : "No reply");
  } catch (err) {
    pings.delete(key);
    toast(err.fromScanner ? err.message : "The scanner has stopped");
  }
  refreshDetail(key);
}

function refreshDetail(key) {
  const row = rows.querySelector(`[data-key="${CSS.escape(key)}"]`);
  const d = device(key);
  if (row && d && row.classList.contains("open")) row.querySelector(".inner").innerHTML = detailHTML(d);
}

function toggle(row, want) {
  const show = want === undefined ? !row.classList.contains("open") : want;
  const d = device(row.dataset.key);
  if (show && d && !row.querySelector(".detail")) row.querySelector(".inner").innerHTML = detailHTML(d);
  row.classList.toggle("open", show);
  row.querySelector(".chev").setAttribute("aria-expanded", String(show));
  const detail = show && !calm && row.querySelector(".detail");
  if (detail) { detail.classList.add("anim"); setTimeout(() => detail.classList.remove("anim"), 1600); }
  if (show) open.add(row.dataset.key); else open.delete(row.dataset.key);
  /* Opening a new device counts as having seen it: it leaves the "new" notice but stays unknown. */
  if (show && d && d.new && !readOnly() && !viewingPast()) change("/api/device", {key: d.key, seen: true});
}

/* A toast for devices that just joined (the program itself sends the desktop alerts). */
function announce() {
  if (SNAPSHOT || !S.devices) return;
  const joined = S.devices.filter(d => d.joined && !announced.has(d.key));
  joined.forEach(d => announced.add(d.key));
  if (!joined.length) return;
  const names = joined.map(d => d.name).join(", ");
  toast(joined.length === 1 ? "New device: " + names : `${joined.length} new devices`);
}

/* Services: what a port check found, and when; the check running (with its progress); or not checked yet,
   with a button to check this one device now (slowly, in the background), and a quieter "Check more ports"
   (about 100 ports, about 2 minutes). */
function servicesLine(d, tags, ro) {
  if (d.checking) {
    const [done, of] = d.checking;
    return `<div class="svc"><span class="svc-busy"><i class="spin"></i>Checking · ${done} of ${of}</span>
      <i class="svc-bar"><b style="transform:scaleX(${(done / of).toFixed(3)})"></b></i></div>`;
  }
  const more = `<small class="svc-more"><button class="link" type="button" data-act="services" data-deep="1">Check more ports</button>${info("moreports")}</small>`;
  if (!d.checked) return ro ? "<span>Not checked</span>"
    : `<div class="svc"><div class="svc-ask"><span class="svc-none">Not checked</span><button class="btn sm" type="button" data-act="services">Check services</button></div>${more}</div>`;
  return `<div class="svc">${tags.length ? `<span class="tags">${tags.join("")}</span>` : "<span>None found</span>"}
    <small class="svc-meta">Checked ${esc(ago(d.checked))}${ro ? "" : ' · <button class="link" type="button" data-act="services">Check again</button>'}</small>${ro ? "" : more}</div>`;
}
