/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- Settings (server mode): Family view, Security and Integrations, and their form pages ----------
   Sessions, tokens and the activity log are fetched when their page opens. pwOpen: the password page is open;
   tokenForm: the "New token" page; tokenMade: {name, token} just made, shown once; tokensAll: every token shown. */
let sessionRows = null, pwOpen = false;
let tokenRows = null, tokenForm = false, tokenMade = null, tokensAll = false, activity = null, activityMore = false;
/* Family view and two-step verification: famForm: the family password page is open ("on" or "change");
   famMade: the password just set, shown once to share; twoSetup: {secret, uri} while the QR code shows; twoCodes: the
   recovery codes, shown once; twoOff: the "Turn off" form (it asks for the password); twoAsk: the password before the QR code. */
let famForm = "", famMade = "", twoSetup = null, twoCodes = null, twoOff = false, twoAsk = false;
const SESSIONS_SHOWN = 5, TOKENS_SHOWN = 10, LOG_SHOWN = 5;

/* Home Assistant's panel signs the owner in by itself: the password, for ClarityNet's own address, may not be set yet. */
const noPassword = () => !!S.ingress && S.password === false;
/* A change that lets someone in (a new token, a family password, two-step on) asks for the owner's password again, so
   nobody can do it on a device left signed in. In that panel with no password yet there is none to ask (nor does the server). */
const againHTML = id => noPassword() ? "" : authPassword(id, `Your password${info("again")}`, "current-password");
const againSent = id => $(id) ? {current: $(id).value} : {};
function againMissing(id) {
  const field = $(id);
  if (!field || field.value) return false;
  authSay(field, "Type your password.");
  field.focus();
  return true;
}
/* A refused change: about the password (or a wait after wrong ones) under its box, anything else under `other`. */
function againSay(answer, id, other, go) {
  const field = (answer.field === "current" || answer.wait) && $(id) ? $(id) : other;
  if (answer.wait) return authWait(field, go, answer.wait, "throttle");
  authSay(field, answer.error);
  field.focus();
}
/* Security: the password and two-step verification (each a page), the newest signed-in devices and the newest activity
   (each with "See all": a page of its own). */
const looking = '<p class="sg-wait">Looking</p>';
function securityPage() {
  const t = S.two_step || {on: false, left: 0}, unset = noPassword(), rows = sessionRows || [], log = activity || [];
  const left = t.left <= 2 ? `<b class="ts-low">${count(t.left, "recovery code", "recovery codes")} left</b>` : `${t.left} recovery codes left`;
  return [
    group("sign", "", goRow('data-sec="change"', "security/password", "Password",
                            unset ? "Not set. Needed only outside Home Assistant" : "Changing it signs out other devices", unset ? '<span class="go-val">Set</span>' : "")
      + goRow(`data-two="${t.on ? "off" : "begin"}"`, "security/two-step", "Two-step verification (2FA)", t.on ? `On · ${left}` : "Off. A code from an app after your password"), "security"),
    group("signed", "Signed in", !sessionRows ? looking
      : `<ul class="ss-list">${rows.slice(0, SESSIONS_SHOWN).map(sessionRow).join("")}</ul>`
        + goRow('data-go="security/devices"', "security/devices", `All signed-in devices (${rows.length})`, "Sign out the ones you don't know"), "sessions"),
    group("log", "Activity", !activity ? looking : !log.length ? '<p class="sg-wait">Nothing yet</p>'
      : `<ul class="ss-list sl-list">${log.slice(0, LOG_SHOWN).map(activityRow).join("")}</ul>` + goRow('data-go="security/log"', "security/log", "All activity", "The last 90 days"), "securitylog"),
  ];
}
function devicesPage() {
  const rows = sessionRows || [];
  return [group("all", "", !sessionRows ? looking : `<ul class="ss-list">${rows.map(sessionRow).join("")}</ul>`
    + (rows.length > 1 ? '<div class="ss-acts"><button class="btn sm" type="button" data-sec="others">Sign out everywhere else</button></div>' : "")),
    group("about", "", `<p class="sg-note">${count(rows.length, "device", "devices")} signed in${info("sessions")}</p>`, "", true)];
}
function logPage() {
  const rows = activity || [];
  return [group("all", "", !activity ? looking : !rows.length ? '<p class="sg-wait">Nothing yet</p>'
    : `<ul class="ss-list sl-list">${rows.map(activityRow).join("")}</ul>`
      + (activityMore ? '<button class="btn sm ss-more" type="button" data-sec="older">Show more</button>' : ""), "securitylog")];
}

/* ---------- access tokens: other programs read ClarityNet without the password ---------- */
const RIGHTS = [["read", "Read only"], ["change", "Read and change"]];
const TOKEN_DAYS = [[30, "30 days"], [90, "90 days"], [365, "1 year"], [0, "Never"]];
const fullDay = at => new Date(at * 1000).toLocaleDateString([], {day: "numeric", month: "short", year: "numeric"});

/* Integrations: Home Assistant, Prometheus, access tokens (10, then "Show all") and a way to webhooks (in Alerts). */
function appsPage() {
  const m = S.mqtt, rows = tokenRows || [], shown = tokensAll ? rows : rows.slice(0, TOKENS_SHOWN);
  const hooks = ((S.alerts || {}).channels || []).filter(p => p.kind === "webhook").length;
  const tokens = !tokenRows ? looking : !rows.length
    ? emptyCard("No tokens yet", "Make one to use the API from your own scripts or apps.", '<button class="btn sm solid" type="button" data-tok="new" data-opens="apps/token">New token</button>')
    : `<ul class="ss-list">${shown.map(tokenRow).join("")}</ul>`
      + (rows.length > shown.length ? `<button class="btn sm ss-more" type="button" data-tok="all">Show all ${rows.length}</button>` : "")
      + goRow('data-tok="new"', "apps/token", "New token", "For a script or app that uses the API", `<span class="go-ico">${PLUS}</span>`);
  return [
    m && group("ha", "Home Assistant", goRow('data-mq="open"', "apps/mqtt", "Home Assistant (MQTT)", mqttNote(m), m.on ? "" : '<span class="go-val">Set up</span>'), "mqtt"),
    group("prom", "Prometheus and Grafana", metricsRows(), "metrics"),
    group("tokens", "API access tokens", tokens, "tokens"),
    group("hooks", "Webhooks", goRow('data-go="alerts"', "alerts", "Send alerts to a webhook", hooks ? `${count(hooks, "webhook", "webhooks")} set up` : "Add one in Settings > Alerts"), "webhooks"),
  ];
}

function tokenRow(t) {
  const ended = t.ends && t.ends <= nowS(), rights = RIGHTS.find(([v]) => v === t.rights)[1];
  const ends = !t.ends ? "Never ends" : (ended ? "Ended " : "Ends ") + fullDay(t.ends);
  return `<li class="ss-row tk-row${ended ? " ended" : ""}"><span class="ss-ico">${I.code}</span>
    <div><b><span>${esc(t.name)}</span></b><small>${rights} · ${ends} · ${t.used ? "Used " + ago(t.used) : "Not used yet"}</small></div>
    <button class="btn sm" type="button" data-tok="remove" data-id="${esc(t.id)}" aria-label="Remove ${esc(t.name)}">Remove</button></li>`;
}

const tokenSeg = (name, label, options, current) => `<div class="seg pl-prio" role="group" aria-label="${label}">${options.map(([value, text]) =>
  `<button type="button" data-tk="${name}" data-value="${value}" aria-pressed="${value === current}">${text}</button>`).join("")}</div>`;
function tokenFormHTML() {
  return `<form class="pl-form tk-form" id="tk-form" novalidate aria-label="New access token">
    <label class="a-label" for="tk-name">Name</label>
    <div class="a-field"><input id="tk-name" class="pl-plain" type="text" maxlength="40" placeholder="Home Assistant" autocomplete="off" spellcheck="false" aria-describedby="tk-name-err"></div>
    <p class="a-err" id="tk-name-err" aria-live="polite"></p>
    <p class="a-label">It can${info("tokenrights")}</p>${tokenSeg("rights", "It can", RIGHTS, "read")}
    <p class="a-label">Ends</p>${tokenSeg("days", "Ends", TOKEN_DAYS, 365)}
    ${againHTML("tk-cur")}
    <div class="pw-acts"><button class="btn sm" type="button" data-tok="cancel">Cancel</button><button class="btn sm solid tk-go" type="submit">Make token</button></div>
  </form>`;
}

/* The new token, this one time: a code box with Copy, and how a program sends it (Prometheus: its own words). */
function tokenMadeHTML() {
  const how = tokenMade.metrics ? 'Prometheus sends it as a bearer token. The <a href="https://github.com/lucidarasoft/clarity-net/blob/main/docs/api.md#prometheus-metrics" target="_blank" rel="noopener">API guide</a> has a scrape job to copy.'
    : `Your program sends it in the header <code>Authorization: Bearer</code> and the token.${info("tokenhow")}`;
  return `<div class="pl-form tk-made" role="group" aria-label="New token for ${esc(tokenMade.name)}">
    <div class="pl-head"><span class="pl-ico">${I.check}</span><b>${esc(tokenMade.name)}</b></div>
    <p class="tk-warn">${I.alert}<span>Copy it now. You won't see it again.</span></p>
    <div class="tk-code"><code id="tk-code">${esc(tokenMade.token)}</code>
      <button class="btn sm" type="button" data-copy="${esc(tokenMade.token)}" data-said="the token" aria-label="Copy the token">${I.copy}Copy</button></div>
    <small class="tk-how">${how}</small>
    <div class="pw-acts"><button class="btn sm solid" type="button" ${tokenMade.metrics ? 'data-mx="done"' : 'data-tok="done"'}>Done</button></div>
  </div>`;
}

async function makeToken(form) {
  const name = $("tk-name"), go = form.querySelector(".tk-go");
  if (go.disabled) return;
  if (!name.value.trim()) { authSay(name, "Give the token a name, like Home Assistant."); return name.focus(); }
  if (againMissing("tk-cur")) return;
  const pick = what => form.querySelector(`[data-tk="${what}"][aria-pressed="true"]`).dataset.value;
  authBusy(go, "Making");
  const answer = await authPost("/api/tokens/new", {name: name.value.trim(), rights: pick("rights"), days: +pick("days"), ...againSent("tk-cur")});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (!answer.ok) return againSay(answer, "tk-cur", name, go);
  tokenRows = answer.body.tokens;
  tokenForm = false;
  tokenMade = {name: tokenRows.find(t => t.id === answer.body.id).name, token: answer.body.token};
  redrawForm(".tk-code [data-copy]");
  loadActivity();
}

async function removeToken(button) {
  if (!button.dataset.sure) return sure(button, "Click again to remove");
  const row = (tokenRows || []).find(t => t.id === button.dataset.id);
  try {
    tokenRows = (await api("/api/tokens/remove", "POST", {id: button.dataset.id})).tokens;
    renderSettings();
    toast(`Removed ${row ? row.name : "the token"}. It no longer works`, I.check);
    const next = shownLayer.querySelector('[data-tok="remove"]') || shownLayer.querySelector('[data-tok="new"]');
    if (next) next.focus({preventScroll: true});
    loadActivity();
  } catch (err) { toast(err.fromScanner ? err.message : "ClarityNet doesn't answer"); }
}

function tokenAction(button) {
  const what = button.dataset.tok;
  if (what === "new") { tokenForm = true; tokenMade = null; goTo("apps/token"); }
  else if (what === "all") { tokensAll = true; renderSettings(); }
  else if (what === "cancel" || what === "done") leaveForm();
  else if (what === "remove") removeToken(button);
}

/* ---------- integrations (server mode): Prometheus reads /metrics with a read-only access token ---------- */
/* Where Prometheus finds it: this page's address, or the server's own on the network when this page runs on it (or
   inside Home Assistant's panel, whose address is Home Assistant's). */
const pageElsewhere = () => !!S.ingress || /^(localhost|127\.|\[::1\])/.test(location.host);
function metricsAddress() {
  const there = (S.addresses || [])[0];
  return (pageElsewhere() && there ? there.replace(/\/+$/, "") : location.origin) + "/metrics";
}

/* Prometheus: the switch, where it reads (to copy), and a token for it ("Make a token" opens its page). */
let mxAsk = false;
function metricsRows() {
  const on = !!cfg().metrics, url = metricsAddress(), made = (tokenRows || []).filter(t => t.name.startsWith("Prometheus"));
  const last = made[0], note = !made.length ? "Read only, for Prometheus" : `${last.name} · ${last.used ? "Used " + ago(last.used) : "Not used yet"}`;
  return setRow("Prometheus metrics", "", setSwitch("metrics", on, "Prometheus metrics"), on ? "Device counts and response times at /metrics" : "Off")
    + (on ? `<div class="set-path mx-url"><span title="${esc(url)}">${esc(url)}</span>`
      + `<button class="copy" type="button" data-copy="${esc(url)}" data-said="the address" aria-label="Copy the scrape address" title="Copy">${I.copy}</button></div>`
      + goRow('data-mx="token"', "apps/metrics-token", "Make a token", tokenRows ? note : "Looking") : "");
}

function metricsAskHTML() {
  return `<p class="pg-lead">A read-only token for Prometheus, shown once.</p><form class="pw-form mx-ask" id="mx-ask" novalidate aria-label="Make a token for Prometheus">
    ${againHTML("mx-cur")}
    <div class="pw-acts"><button class="btn sm" type="button" data-mx="cancel">Cancel</button><button class="btn sm solid mx-go" type="submit">Make token</button></div>
  </form>`;
}

async function metricsAction(button) {
  const what = button.dataset.mx;
  if (what === "done" || what === "cancel") return leaveForm('[data-opens="apps/metrics-token"]');
  mxAsk = true;                 // its page asks for the password (none in Home Assistant's panel without one), then shows the token
  tokenMade = null;
  goTo("apps/metrics-token");
}

/* A read-only token named Prometheus (Prometheus 2 ...), shown once. `go`: the button that waits; the password box, if any, is in its form. */
async function makeMetricsToken(go) {
  if (go.disabled || againMissing("mx-cur")) return;
  const taken = new Set((tokenRows || []).map(t => t.name));
  let name = "Prometheus";
  for (let n = 2; taken.has(name); n++) name = `Prometheus ${n}`;
  authBusy(go, "Making");
  const answer = await authPost("/api/tokens/new", {name, rights: "read", days: 365, ...againSent("mx-cur")});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (!answer.ok) return $("mx-cur") ? againSay(answer, "mx-cur", $("mx-cur"), go) : toast(answer.error);
  tokenRows = answer.body.tokens;
  tokenForm = false;
  tokenMade = {name, token: answer.body.token, metrics: true};
  mxAsk = false;
  redrawForm(".tk-code [data-copy]");
  loadActivity();
}

/* ---------- Home Assistant (MQTT): watched devices as home or away, by MQTT discovery ----------
   Not set up or off: "Set up" opens the form (filled with what is saved). Save turns it on. On: the row says how the
   connection is, and Change opens the form, which also holds Turn off (it asks twice: Home Assistant then removes the
   entities). While the form is open the rows are not redrawn, so what is typed stays. */
const MQTT_PORT = {plain: 1883, tls: 8883};
let mqForm = false;
const mqttIcon = () => `<span class="pl-ico">${glyph(`<path d="M4 11.5L12 4.5l8 7M6.5 9.5v10h11v-10"/><circle cx="12" cy="14.5" r="1.6" fill="currentColor" stroke="none"/>`, 18, 1.7)}</span>`;

function mqttNote(m) {
  const watched = (S.devices || []).filter(d => d.watch && d.mac).length, st = m.status || {};
  if (!m.on) return m.host ? "Off" : "Watched devices as home or away";
  if (st.state === "error") return `<span class="mq-bad">${esc(st.text)}</span>`;
  if (st.state !== "connected") return "Connecting";
  return `Connected · ${watched ? `${watched} watched ${plural(watched, "device", "devices")}` : "Watch a device to add it"}`;
}

function mqttFormHTML(m) {
  const tls = m.tls ? "tls" : "plain";
  return `<form class="pl-form mq-form" id="mq-form" novalidate aria-label="Home Assistant (MQTT)">
    <div class="pl-head">${mqttIcon()}<b>MQTT broker</b><span class="pl-howto">How to set it up${info("mqtthow")}</span></div>
    ${formField("mq-host", "Broker", m.host, {placeholder: "192.168.1.10", max: 253})}
    ${formSeg("tls", "Connection", "mqtttls", [["plain", "Plain"], ["tls", "TLS"]], tls)}
    ${formField("mq-port", "Port", m.port, {type: "number", max: 5})}
    ${formField("mq-user", "User", m.user, {placeholder: "A Home Assistant user", max: 100})}
    ${formField("mq-password", "Password", "", {secret: true, max: 200, placeholder: m.password ? "Saved. Leave empty to keep it" : ""})}
    ${formField("mq-prefix", "Discovery prefix", m.prefix, {placeholder: "homeassistant", max: 64, tip: "mqttprefix"})}
    <div class="pl-test"><button class="btn sm" type="button" data-mq="test">Test connection</button><p class="pl-said" id="mq-said" aria-live="polite"></p></div>
    <div class="pw-acts">${m.on ? '<button class="btn sm warn" type="button" data-mq="off">Turn off</button>' : ""}
      <button class="btn sm" type="button" data-mq="cancel">Cancel</button><button class="btn sm solid mq-go" type="submit">${m.on ? "Save" : "Save and turn on"}</button></div>
  </form>`;
}

/* What the form holds, as /api/integrations takes it: the password only when typed (the page never has the saved one). */
function mqttData(form) {
  const data = {host: $("mq-host").value.trim(), port: Number($("mq-port").value.trim() || 0), user: $("mq-user").value.trim(),
                tls: form.querySelector('[data-field="tls"] [aria-pressed="true"]').dataset.pick === "tls", prefix: $("mq-prefix").value.trim()};
  if ($("mq-password").value) data.password = $("mq-password").value;
  if (!data.user) data.password = "";
  return data;
}

/* A problem the page can see at once (the server checks again): [box, message], or null. */
function mqttProblem() {
  if (!$("mq-host").value.trim()) return [$("mq-host"), "Type the broker's name or address, like 192.168.1.10."];
  const port = Number($("mq-port").value.trim());
  if (!Number.isInteger(port) || port < 1 || port > 65535) return [$("mq-port"), "Pick a port from 1 to 65535. Brokers use 1883, or 8883 with TLS."];
  if ($("mq-password").value && !$("mq-user").value.trim()) return [$("mq-user"), "Type the user that goes with this password."];
  return null;
}

/* A new connection choice brings its usual port, unless another port was typed. */
function mqttTls(before, after) {
  const port = $("mq-port");
  if (port && (!port.value.trim() || +port.value === MQTT_PORT[before])) port.value = MQTT_PORT[after];
}

async function mqttPost(data, button) {
  button.disabled = true;
  try {
    const answer = await authPost("/api/integrations", data);
    if (answer.status === 401) { signedOut(); return null; }
    if (answer.ok) return answer.body;
    const box = answer.field && $("mq-" + answer.field);
    if (box) { authSay(box, answer.error); box.focus(); } else toast(answer.error || "That could not be saved");
  } finally { if (button.isConnected) button.disabled = false; }
  return null;
}

async function testMqtt(button) {
  const said = $("mq-said"), problem = mqttProblem();
  if (problem) { authSay(...problem); return problem[0].focus(); }
  said.className = "pl-said busy";
  said.innerHTML = `<span class="u-spin" aria-hidden="true"></span>Connecting`;
  const answer = await mqttPost({action: "test", mqtt: mqttData($("mq-form"))}, button);
  if (!said.isConnected) return;
  if (!answer) { said.className = "pl-said"; said.textContent = ""; return; }
  said.className = "pl-said " + (answer.ok ? "ok" : "bad");
  said.innerHTML = (answer.ok ? I.check : I.alert) + `<span>${esc(answer.ok ? "Connected. Save to send your watched devices." : answer.text)}</span>`;
}

async function saveMqtt(form) {
  const go = form.querySelector(".mq-go"), problem = mqttProblem();
  if (go.disabled) return;
  if (problem) { authSay(...problem); return problem[0].focus(); }
  const was = !!S.mqtt.on, answer = await mqttPost({action: "save", mqtt: Object.assign(mqttData(form), {on: true})}, go);
  if (!answer) return;
  S = answer;
  leaveForm();
  render(true);
  toast(was ? "Saved" : "Home Assistant (MQTT) is on. Watched devices show up there", I.check);
  loadActivity();
}

async function mqttAction(button) {
  const what = button.dataset.mq;
  if (what === "open") { mqForm = true; return goTo("apps/mqtt"); }
  if (what === "cancel") return leaveForm();
  if (what === "test") return testMqtt(button);
  if (what !== "off") return;
  if (!button.dataset.sure) return sure(button, "Click again to turn off");
  const answer = await mqttPost({action: "save", mqtt: {on: false}}, button);
  if (!answer) return;
  S = answer;
  leaveForm();
  render(true);
  toast("Home Assistant (MQTT) is off. Its entities are removed", I.check);
  loadActivity();
}

/* ---------- activity: sign-ins and security changes, 20 at a time ---------- */
const WHO_DID = e => e.who && e.who.startsWith("token ") ? "Token " + e.who.slice(6) : e.who === "command line" ? "On the server" : e.who === "family" ? "Family" : "";
const SEC_SAY = {
  setup: e => e.who === "command line" ? "Password set from a file at start" : `Set up the password on ${e.device}`,
  signin: e => `${e.who === "family" ? "Family signed in" : "Signed in"} on ${e.device}`,
  failed: () => "Wrong password",
  code: () => "Wrong setup code",
  lockout: () => "Too many wrong tries: sign-in paused",
  token_failed: () => "Wrong access token",
  code_failed: () => "Wrong two-step code",
  recovery_used: () => "Used a recovery code",
  two_step_on: () => "Turned on two-step verification",
  two_step_off: e => e.who === "command line" ? "Two-step verification turned off on the server" : "Turned off two-step verification",
  viewer_on: () => "Turned on family view",
  viewer_changed: () => "Changed the family password",
  viewer_off: () => "Turned off family view",
  signout: e => `${e.who === "family" ? "Family signed out" : "Signed out"} on ${e.device}`,
  ended: e => `Signed out ${e.what || "a device"}`,
  others: () => "Signed out every other device",
  password: () => "Changed the password",
  password_reset: () => "Password set on the server",
  token_new: e => `Made access token ${e.what}`,
  token_removed: e => `Removed access token ${e.what}`,
  channel_added: e => `Added alert channel ${e.what}`,
  channel_changed: e => `Changed alert channel ${e.what}`,
  channel_removed: e => `Removed alert channel ${e.what}`,
  backup: () => "Downloaded a backup",
  restore: e => e.what === "replace" ? "Restored a backup in place of everything" : "Restored a backup, added to what was here",
  alert_known: e => `Marked ${e.what || "a device"} known from an alert`,
  mqtt: e => e.what === "off" ? "Turned off Home Assistant (MQTT)" : "Changed Home Assistant (MQTT)",
  action_failed: () => "Old or wrong alert button",
};
const BAD_EVENTS = ["failed", "code", "lockout", "token_failed", "code_failed", "action_failed"];
function secIcon(e) {
  if (BAD_EVENTS.includes(e.event)) return I.alert;
  if (e.event.startsWith("token")) return I.code;
  if (e.event.startsWith("viewer")) return I.eye;
  if (e.event.startsWith("channel") || e.event === "alert_known") return I.bellSm;
  if (e.event === "mqtt") return I.code;
  if (e.event === "backup" || e.event === "restore") return I.download;
  if (["signin", "signout", "setup"].includes(e.event) && e.device) return sessionIcon(e.device);
  return I.shield;
}

function activityRow(e) {
  const say = (SEC_SAY[e.event] || (() => e.event.replace(/_/g, " ")))(e);
  const count = e.count > 1 ? `<em class="sl-count">${e.count} times</em>` : "";
  const facts = [e.address, WHO_DID(e), ago(e.at)].filter(Boolean).join(" · ");
  return `<li class="ss-row sl-row${BAD_EVENTS.includes(e.event) ? " bad" : ""}"><span class="ss-ico">${secIcon(e)}</span>
    <div><b><span>${esc(say)}</span>${count}</b><small title="${esc(stamp(e.at))}">${esc(facts)}</small></div></li>`;
}

/* The newest 20 again (after a change), or `older`: the next 20 under the ones shown. */
async function loadActivity(older) {
  try {
    const last = older && activity && activity.length ? {before: activity[activity.length - 1].at} : {};
    const page = await api("/api/security-log", "POST", last);
    activity = older ? [...(activity || []), ...page.entries] : page.entries;
    activityMore = page.more;
    renderSettings();
  } catch (err) { /* signed out: the sign-in card shows; offline: the list waits for the next opening */ }
}

const sessionIcon = device => glyph(KINDS[/Android|iPhone|iPad/.test(device) ? "phone" : "computer"][1], 18);
function sessionRow(r) {
  return `<li class="ss-row${r.current ? " me" : ""}"><span class="ss-ico">${sessionIcon(r.device)}</span>
    <div><b><span>${esc(r.device)}</span>${r.current ? '<em class="ss-this">This device</em>' : r.role === "viewer" ? '<em class="ss-this ss-fam">Family</em>' : ""}</b>
      <small>${esc(r.address || "Address unknown")} · ${r.current ? "Now" : "Last used " + ago(r.last)}</small></div>
    <button class="btn sm" type="button" data-end="${esc(r.id)}"${r.current ? ' data-me="1"' : ""} aria-label="Sign out ${esc(r.device)}${r.current ? " (this device)" : ""}">Sign out</button></li>`;
}

/* The same password boxes and rules as setup (signin.js). The hidden user name lets password managers update it. */
function passwordForm() {
  return `<form class="pw-form" id="pw-form" novalidate aria-label="Change password">
    <input class="sr" type="text" name="username" value="owner" autocomplete="username" tabindex="-1" aria-hidden="true">
    ${noPassword() ? "" : authPassword("pw-cur", `Current password${info("forgot")}`, "current-password")}
    ${authPassword("pw-new", "New password", "new-password", true)}
    ${authPassword("pw-again", "New password again", "new-password")}
    <div class="a-suggest"><button class="a-link" type="button" data-sec="suggest">Suggest a passphrase</button>${info("passphrase")}</div>
    <p class="a-note" id="pw-written" hidden aria-live="polite">Write it down or save it in your password manager before you save.</p>
    <div class="pw-acts"><button class="btn sm" type="button" data-sec="cancel">Cancel</button><button class="btn sm solid pw-go" type="submit">Save password</button></div>
  </form>`;
}

/* ---------- two-step verification: a code from an authenticator app after the password ---------- */
const groupKey = key => key.replace(/(.{4})/g, "$1 ").trim();     // JBSW Y3DP ...: easier to type by hand
/* The two-step page, by step: the password first, then the QR code and the first code, then the recovery codes shown
   once; or, when it is on, Turn off (with the password). */
function twoStepPage() {
  const t = S.two_step || {on: false, left: 0};
  const lead = `<p class="pg-lead">After your password, ClarityNet asks for a 6-digit code from an app on your phone.${info("twostep")}</p>`;
  if (twoCodes) return recoveryHTML();
  if (twoSetup) return twoSetupHTML();
  if (twoOff) return `<p class="pg-lead">Two-step verification is on. ${count(t.left, "recovery code", "recovery codes")} left.${info("recovery")}</p>`
    + `<p class="pg-sub">Type your password to turn it off.</p>` + twoOffHTML();
  return lead + (noPassword() ? "" : `<p class="pg-sub">Type your password to go on.</p>`) + twoAskHTML();
}

function twoSetupHTML() {
  return `<form class="pl-form ts-form" id="ts-form" novalidate aria-label="Turn on two-step verification">
    <div class="ts-scan"><div class="pl-qr">${qrSVG(twoSetup.uri, "QR code for your authenticator app")}</div>
      <div class="pl-how"><b>1. Scan it with your app</b><small>Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden or Aegis.</small></div></div>
    <p class="a-label ts-or">Or type this key${info("twokey")}</p>
    <div class="tk-code ts-key"><code>${esc(groupKey(twoSetup.secret))}</code>
      <button class="btn sm" type="button" data-copy="${esc(twoSetup.secret)}" data-said="the key" aria-label="Copy the key">${I.copy}Copy</button></div>
    <label class="a-label" for="ts-code">2. Type the 6-digit code it shows</label>
    <div class="a-field"><input id="ts-code" class="a-code ts-code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="123456" spellcheck="false" aria-describedby="ts-code-err"></div>
    <p class="a-err" id="ts-code-err" aria-live="polite"></p>
    <div class="pw-acts"><button class="btn sm" type="button" data-two="cancel">Cancel</button><button class="btn sm solid ts-go" type="submit">Turn on</button></div>
  </form>`;
}

/* The recovery codes, this one time: Copy, Download as text, then Done. */
function recoveryHTML() {
  return `<div class="pl-form tk-made rc-made" role="group" aria-label="Recovery codes">
    <div class="pl-head"><span class="pl-ico">${I.check}</span><b>Two-step verification is on</b></div>
    <p class="tk-warn">${I.alert}<span>Save these recovery codes now. You won't see them again.</span>${info("recovery")}</p>
    <ol class="rc-list">${twoCodes.map(code => `<li><code>${esc(code)}</code></li>`).join("")}</ol>
    <div class="pw-acts rc-acts"><button class="btn sm" type="button" data-copy="${esc(twoCodes.join("\n"))}" data-said="the recovery codes">${I.copy}Copy</button>
      <button class="btn sm" type="button" data-two="download">${I.download}Download as text</button><span class="rc-gap"></span>
      <button class="btn sm solid" type="button" data-two="done">Done</button></div>
  </div>`;
}

function twoOffHTML() {
  return `<form class="pw-form ts-off" id="ts-off" novalidate aria-label="Turn off two-step verification">
    <input class="sr" type="text" name="username" value="owner" autocomplete="username" tabindex="-1" aria-hidden="true">
    ${authPassword("ts-pass", "Your password", "current-password")}
    <div class="pw-acts"><button class="btn sm" type="button" data-two="cancel">Cancel</button><button class="btn sm warn ts-go" type="submit">Turn off</button></div>
  </form>`;
}

function twoAskHTML() {
  return `<form class="pw-form ts-ask" id="ts-ask" novalidate aria-label="Turn on two-step verification">
    ${againHTML("ts-cur")}
    <div class="pw-acts"><button class="btn sm" type="button" data-two="cancel">Cancel</button><button class="btn sm solid ts-go" type="submit">Next</button></div>
  </form>`;
}

async function twoAction(button) {
  const what = button.dataset.two;
  if (what === "begin") {
    twoAsk = true;
    return goTo("security/two-step");
  }
  if (what === "off") { twoOff = true; return goTo("security/two-step"); }
  if (what === "cancel" || what === "done") return leaveForm();
  if (what === "download") {
    const text = ["ClarityNet recovery codes", `For ${homeAddress()}`, `Made ${new Date().toLocaleString()}`, "",
      "Each code signs you in once, in place of a code from your app.", "", ...twoCodes.map((code, i) => `${i + 1}. ${code}`), ""].join("\r\n");
    return saveFile(new Blob([text], {type: "text/plain"}), "recovery-codes", "txt", true);
  }
}

/* The secret and its QR code (after the password, when there is one). `go`: the button that waits. */
async function beginTwoStep(go) {
  if (go.disabled || againMissing("ts-cur")) return;
  authBusy(go, "Starting");
  const answer = await authPost("/api/two-step", {action: "begin", ...againSent("ts-cur")});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (!answer.ok) return $("ts-cur") ? againSay(answer, "ts-cur", $("ts-cur"), go) : toast(answer.error);
  twoSetup = answer.body;
  twoAsk = false;
  redrawForm("#ts-code");
}

async function confirmTwoStep(form) {
  const field = $("ts-code"), go = form.querySelector(".ts-go"), code = field.value.replace(/\s/g, "");
  if (go.disabled) return;
  if (!/^\d{6}$/.test(code)) { authSay(field, "Type the 6 digits your app shows."); return field.focus(); }
  authBusy(go, "Checking");
  const answer = await authPost("/api/two-step", {action: "confirm", code});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (!answer.ok) {
    if (answer.wait) return authWait(field, go, answer.wait, "throttle");
    authSay(field, answer.error);
    field.focus();
    return field.select();
  }
  S.two_step = {on: true, left: answer.body.recovery.length};      // the next state says the same
  twoSetup = null;
  twoCodes = answer.body.recovery;
  redrawForm(".rc-made [data-copy]");
  toast("Two-step verification is on", I.check);
  loadActivity();
}

async function turnOffTwoStep(form) {
  const pass = $("ts-pass"), go = form.querySelector(".ts-go");
  if (go.disabled) return;
  if (!pass.value) { authSay(pass, "Type your password."); return pass.focus(); }
  authBusy(go, "Turning off");
  const answer = await authPost("/api/two-step", {action: "off", password: pass.value});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (!answer.ok) {
    if (answer.wait) return authWait(pass, go, answer.wait, "throttle");
    authSay(pass, answer.error);
    return pass.focus();
  }
  S.two_step = {on: false, left: 0};
  leaveForm('[data-two="begin"]');
  toast("Two-step verification is off", I.check);
  loadActivity();
}

/* ---------- family view: a second password that can look, not change ---------- */
/* Where family members open the dashboard: this page's address, or the server's own on the network when this page
   runs on the server itself (or in Home Assistant's panel). */
function homeAddress() {
  const there = (S.addresses || [])[0];
  return (pageElsewhere() && there ? there : location.origin).replace(/\/+$/, "");
}

/* Family view: off, one card to turn it on; on, the password (a page), the address to share, and the family devices
   signed in, each with Sign out. */
function familyPage() {
  if (!S.family) return [group("off", "", emptyCard("Family view is off", "Let others at home look, but not change anything.",
    '<button class="btn sm solid" type="button" data-fam="on" data-opens="family/password">Turn on</button>'), "family")];
  const url = homeAddress(), fam = (sessionRows || []).filter(r => r.role === "viewer");
  return [
    group("fam", "", setRow("Family view", "family", '<button class="btn sm" type="button" data-fam="off">Turn off</button>', "On. They can look, but not change anything")
      + goRow('data-fam="change"', "family/password", "Family password", "A new password signs your family out")
      + setRow("Address for family", "familyshare", `<button class="copy" type="button" data-copy="${esc(url)}" data-said="the address" aria-label="Copy the address" title="Copy">${I.copy}</button>`,
               `<span class="fv-url">${esc(url)}</span>`)),
    group("devs", "Family devices", !sessionRows ? looking : fam.length ? `<ul class="ss-list">${fam.map(sessionRow).join("")}</ul>` : '<p class="sg-wait">Nobody signed in yet</p>'),
  ];
}

function familyFormHTML() {
  return `<form class="pw-form fv-form" id="fv-form" novalidate aria-label="${famForm === "on" ? "Turn on family view" : "New family password"}">
    <input class="sr" type="text" name="username" value="family" autocomplete="username" tabindex="-1" aria-hidden="true">
    ${authPassword("fv-pass", "Family password", "new-password", true)}
    ${authPassword("fv-again", "Family password again", "new-password")}
    <div class="a-suggest"><button class="a-link" type="button" data-fam="suggest">Suggest a passphrase</button>${info("passphrase")}</div>
    <p class="a-note" id="fv-written" hidden aria-live="polite">You can copy it on the next step, to share it.</p>
    ${againHTML("fv-cur")}
    <div class="pw-acts"><button class="btn sm" type="button" data-fam="cancel">Cancel</button><button class="btn sm solid fv-go" type="submit">${famForm === "on" ? "Turn on" : "Save password"}</button></div>
  </form>`;
}

/* "Share this with family": the address and the password, each with Copy, this one time. */
function familyShareHTML() {
  const url = homeAddress();
  return `<div class="pl-form tk-made fv-made" role="group" aria-label="Share with family">
    <div class="pl-head"><span class="pl-ico">${I.check}</span><b>Share this with family</b>${info("familyshare")}</div>
    <p class="a-label">Address</p>
    <div class="tk-code"><code>${esc(url)}</code><button class="btn sm" type="button" data-copy="${esc(url)}" data-said="the address" aria-label="Copy the address">${I.copy}Copy</button></div>
    <p class="a-label">Family password</p>
    <div class="tk-code"><code>${esc(famMade)}</code><button class="btn sm" type="button" data-copy="${esc(famMade)}" data-said="the family password" aria-label="Copy the family password">${I.copy}Copy</button></div>
    <small class="tk-how">They see everything and can use Ping now, but can't change anything.</small>
    <div class="pw-acts"><button class="btn sm solid" type="button" data-fam="done">Done</button></div>
  </div>`;
}

async function familyAction(button) {
  const what = button.dataset.fam;
  if (what === "on" || what === "change") { famForm = what; famMade = ""; return goTo("family/password"); }
  if (what === "cancel" || what === "done") return leaveForm();
  if (what === "suggest") {
    try { authFill($("fv-pass"), $("fv-again"), (await api("/api/passphrase", "POST", {})).passphrase, $("fv-written")); }
    catch (err) { toast(err.fromScanner ? err.message : "ClarityNet doesn't answer"); }
    return;
  }
  if (what === "off") {
    if (!button.dataset.sure) return sure(button, "Click again to turn off");
    try {
      S = await api("/api/viewer", "POST", {off: true});
      render(true);
      toast("Family view is off. Family devices are signed out", I.check, 3600);
      loadSessions();
      const on = shownLayer.querySelector('[data-fam="on"]');
      if (on) on.focus({preventScroll: true});
    } catch (err) { toast(err.fromScanner ? err.message : "ClarityNet doesn't answer"); }
  }
}

async function saveFamily(form) {
  const pass = $("fv-pass"), again = $("fv-again"), go = form.querySelector(".fv-go");
  if (go.disabled) return;
  const problem = authNewProblem(pass, again);
  if (problem) { authSay(...problem); return problem[0].focus(); }
  if (againMissing("fv-cur")) return;
  const changing = famForm === "change";
  authBusy(go, "Saving");
  const answer = await authPost("/api/viewer", {password: pass.value, ...againSent("fv-cur")});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (!answer.ok) return againSay(answer, "fv-cur", pass, go);
  S = answer.body;
  famForm = "";
  famMade = pass.value;
  redrawForm(".fv-made [data-copy]");
  render(true);
  toast(changing ? "New family password. Family devices are signed out" : "Family view on", I.check, 3600);
  loadSessions();
}

async function loadSessions() {
  try { sessionRows = (await api("/api/sessions", "POST", {})).sessions; renderSettings(); }
  catch (err) { /* signed out: the sign-in card shows; offline: the list waits for the next opening */ }
}
async function loadTokens() {
  try { tokenRows = (await api("/api/tokens", "POST", {})).tokens; renderSettings(); }
  catch (err) { /* as above */ }
}

async function securityAction(button) {
  const what = button.dataset.sec;
  if (what === "change") {
    pwOpen = true;
    goTo("security/password");
  } else if (what === "cancel") {
    leaveForm();
  } else if (what === "older") {
    loadActivity(true);
  } else if (what === "suggest") {
    try { authFill($("pw-new"), $("pw-again"), (await api("/api/passphrase", "POST", {})).passphrase, $("pw-written")); }
    catch (err) { toast(err.fromScanner ? err.message : "ClarityNet doesn't answer"); }
  } else if (what === "others") {
    if (!button.dataset.sure) return sure(button, "Click again to sign out the others");
    endSessions({others: true}, "Signed out everywhere else");
  }
}

/* Sign out one row at once. This device's own row: the same as signing out (the page then shows the sign-in page). */
function endSession(button) {
  if (button.dataset.me) {
    button.disabled = true;
    return fetch(BASE + "/api/logout", {method: "POST", headers: {"X-ClarityNet": "1"}, cache: "no-store"})
      .catch(() => {}).finally(() => location.replace(BASE + "/"));
  }
  const row = (sessionRows || []).find(r => r.id === button.dataset.end);
  endSessions({id: button.dataset.end}, row ? `Signed out ${row.device}` : "Signed out");
}

async function endSessions(body, done) {
  try {
    sessionRows = (await api("/api/sessions/end", "POST", body)).sessions;
    renderSettings();
    toast(done, I.check);
    loadActivity();
    const next = shownLayer && shownLayer.querySelector("[data-end]");    // the button pressed is gone: the focus moves on, not to the page
    if (next && (!document.activeElement || document.activeElement === document.body)) next.focus();
  } catch (err) { toast(err.fromScanner ? err.message : "ClarityNet doesn't answer"); }
}

async function savePassword(form) {
  const cur = $("pw-cur"), pass = $("pw-new"), again = $("pw-again"), go = form.querySelector(".pw-go");
  if (go.disabled) return;
  const problem = cur && !cur.value ? [cur, "Type your current password."] : authNewProblem(pass, again);
  if (problem) { authSay(...problem); return problem[0].focus(); }
  authBusy(go, "Saving");
  const answer = await authPost("/api/password", cur ? {current: cur.value, new: pass.value} : {new: pass.value});
  authBusy(go);
  if (answer.status === 401) return signedOut();
  if (answer.ok) {
    if (!cur) S.password = true;
    leaveForm();
    toast(cur ? "Password changed. Other devices are signed out" : "Password set. ClarityNet's own address asks for it", I.check, 3600);
    loadSessions();
    return loadActivity();
  }
  const field = answer.field === "new" || !cur ? pass : cur;
  if (answer.wait) return authWait(field, go, answer.wait, "throttle");
  authSay(field, answer.error);
  field.focus();
}
