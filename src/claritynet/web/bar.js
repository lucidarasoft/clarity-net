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
   open one, rename it in place (the pencil), or forget a past one. Alerts per network are in Settings. */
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
  const rows = (S.networks || []).map(n => `<div class="nm-row${n.id === S.viewing ? " on" : ""}" data-row="${esc(n.id)}">
    <button class="nm-pick" type="button" role="menuitemradio" aria-checked="${n.id === S.viewing}" data-net="${esc(n.id)}">
      <span class="nm-ico">${kindIcon("router")}</span><span class="nm-txt"><b>${esc(n.name)}</b>
      <small>${n.connected ? '<i class="dot on"></i>Connected' : "Last seen " + esc(ago(n.last_seen))} · ${n.devices} ${plural(n.devices, "device", "devices")}</small></span></button>
    <button class="nm-act" type="button" data-rename="${esc(n.id)}" aria-label="Rename ${esc(n.name)}" title="Rename">${I.edit}</button>
    ${n.connected ? "" : `<button class="nm-act nm-forget" type="button" data-forget="${esc(n.id)}" aria-label="Forget ${esc(n.name)}" title="Forget this network">${I.trash}</button>`}</div>`).join("");
  setHTML($("net-menu"), `<p class="nm-head">Networks${info("networks")}</p>${rows}`);
}

/* Rename in place: the name becomes a field. Enter or leaving it saves; Esc puts the name back. */
function renameInPlace(id) {
  const row = $("net-menu").querySelector(`[data-row="${CSS.escape(id)}"]`), n = (S.networks || []).find(x => x.id === id);
  if (!row || !n) return;
  $("net-menu")._html = null;          // edited by hand: the next networkMenu() must redraw it
  row.querySelector(".nm-pick").outerHTML = `<div class="nm-pick"><span class="nm-ico">${kindIcon("router")}</span><span class="nm-txt">
    <input class="nm-input" type="text" maxlength="60" value="${esc(n.name)}" aria-label="New name for ${esc(n.name)}" spellcheck="false" autocomplete="off">
    <small>Enter to save, Esc to cancel</small></span></div>`;
  const field = row.querySelector(".nm-input");
  row.classList.add("editing");
  field.focus();
  field.select();
  let done = false;
  const finish = save => {
    if (done) return;
    done = true;
    const value = field.value.trim();
    if (save && value && value !== n.name) change("/api/network", {id, name: value}, "Network renamed");
    else networkMenu();
    const again = $("net-menu").querySelector(`[data-rename="${CSS.escape(id)}"]`);
    if (again) again.focus();
  };
  field.addEventListener("keydown", event => {
    if (event.key === "Enter") { event.preventDefault(); finish(true); }
    else if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); finish(false); }
  });
  field.addEventListener("blur", () => finish(true));
  field.addEventListener("click", event => event.stopPropagation());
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
