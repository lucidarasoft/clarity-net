/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- top bar ---------- */
function bar() {
  if (SNAPSHOT) {
    for (const id of ["scan", "export-html", "gear"]) $(id).hidden = true;
    $("export").disabled = false;
    setText($("status"), "Saved " + when(S.finished));
    return;
  }
  const busy = S ? !!S.scanning : !stopped;      // before the first answer arrives, a scan is under way
  const every = cfg().every, auto = every > 0;
  $("scan").disabled = busy || stopped;
  $("scan").classList.toggle("busy", busy && !stopped);
  $("export").disabled = shownAt === null || !S || !!S.error;
  let text = "";
  if (stopped) text = "Scanner stopped";
  else if (busy) text = S ? `Scanning ${Math.round(S.progress * 100)}%` : "Scanning";
  else if (S && S.finished && auto) {
    const left = Math.ceil(S.finished + every - nowS());
    text = left > 0 ? `Next scan in ${left > 90 ? Math.ceil(left / 60) + " min" : left + " s"}` : "Scanning";
  } else if (S && S.finished) text = "Scanned " + clock(S.finished);
  setText($("status"), text);
  setText($("m-status"), text);              // phones show the status in the summary, not the bar
  $("status").classList.toggle("stopped", stopped);
  $("m-status").classList.toggle("stopped", stopped);
  const title = stopped ? "Start ClarityNet again to scan" : busy && S ? S.phase : auto ? "Background scan is on (Settings)" : "";
  if ($("status").title !== title) $("status").title = title;
}

/* ---------- the network chip ---------- */
/* Which network the page shows, once there are two or more. Its menu lists every network this computer was on:
   open one, rename it, choose its alerts, or forget a past one. */
const shownNetwork = () => ((S && S.networks) || []).find(n => n.id === S.viewing) || null;
const connectedNetwork = () => ((S && S.networks) || []).find(n => n.connected) || null;
function viewingPast() { const n = shownNetwork(); return !!n && !n.connected; }

function networkChip() {
  const shown = shownNetwork();
  $("net-drop").hidden = !shown || S.networks.length < 2;    // one network: nothing to choose (its range and router are in the "i")
  if ($("net-drop").hidden) return;
  setHTML($("net"), `<span class="nc-name">${esc(shown.name)}</span>${SNAPSHOT ? "" : I.chev}`);
  $("net").disabled = !!SNAPSHOT;
  $("net").classList.toggle("past", !shown.connected);
  const title = shown.connected ? `${shown.name} · ${shown.cidr}` : `Viewing ${shown.name}`;
  if ($("net").title !== title) $("net").title = title;
  const editing = $("net-menu").contains(document.activeElement) && document.activeElement.matches("input");
  if (!$("net-menu").hidden && !editing) networkMenu();
}

function networkMenu() {
  const shown = shownNetwork();
  const rows = (S.networks || []).map(n => `<button class="nm-row" type="button" role="menuitemradio" aria-checked="${n.id === S.viewing}" data-net="${esc(n.id)}">
    <span class="nm-ico">${kindIcon("router")}</span><span class="nm-txt"><b>${esc(n.name)}</b>
    <small>${n.connected ? '<i class="dot on"></i>Connected' : "Last seen " + esc(ago(n.last_seen))} · ${n.devices} ${plural(n.devices, "device", "devices")}</small></span>
    <span class="nm-tick">${n.id === S.viewing ? I.check : ""}</span></button>`).join("");
  const foot = shown ? `<div class="nm-foot">
    <div class="nm-name"><input id="nm-name" type="text" maxlength="60" value="${esc(shown.name)}" aria-label="Name of ${esc(shown.name)}" spellcheck="false" autocomplete="off"><button class="btn sm" type="button" id="nm-save">Rename</button></div>
    <div class="nm-line"><span>Desktop alerts${info("netalerts")}</span><button class="switch" type="button" role="switch" id="nm-alerts" aria-checked="${shown.alerts}" aria-label="Desktop alerts for ${esc(shown.name)}"><span class="track"><span class="thumb"></span></span></button></div>
    ${shown.connected ? "" : `<button class="btn sm nm-forget" type="button" id="nm-forget">${I.trash}<span>Forget this network</span></button>`}</div>` : "";
  setHTML($("net-menu"), `<p class="nm-head">Networks${info("networks")}</p>${rows}${foot}`);
}

/* Show another network (or, with its id or "", the one this computer is on). */
async function showNetwork(id) {
  const here = connectedNetwork();
  viewNet = here && id === here.id ? "" : id;
  stateTag = "";
  open.clear();
  try { const next = await api("/api/state"); if (next) { draw(next); render(true); } } catch (err) { halted(); }
}

function paintTheme() {
  if (theme === "auto") delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = theme;
  const name = {auto: "Auto", light: "Light", dark: "Dark"}[theme];
  $("theme").innerHTML = I[theme === "auto" ? "auto" : theme === "light" ? "sun" : "moon"];
  $("theme").title = $("theme").ariaLabel = `Theme: ${name}. Click to change`;
}
