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

function paintTheme() {
  if (theme === "auto") delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = theme;
  const name = {auto: "Auto", light: "Light", dark: "Dark"}[theme];
  $("theme").innerHTML = I[theme === "auto" ? "auto" : theme === "light" ? "sun" : "moon"];
  $("theme").title = $("theme").ariaLabel = `Theme: ${name}. Click to change`;
}
