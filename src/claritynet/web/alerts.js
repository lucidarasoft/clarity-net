/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- Settings > Alerts: where alerts go, the place forms, Tell me when, quiet times ---------- */
/* Alerts, all in one place: where they go (this computer's desktop notices, and the places the owner adds), the address
   their links open, and, while any alerts are on, what new networks do and which networks alert. */
function alertRows(c) {
  if (placeForm && alertsFrozen) return alertsFrozen;
  const a = S.alerts || {}, places = a.places || [], nets = S.networks || [], on = nets.filter(n => n.alerts).length, busy = placeForm || placeAdding;
  const html = setRow("Send alerts to", "places", busy ? "" : `<button class="btn sm" type="button" data-pl="add">Add${I.next}</button>`,
                      places.length || (c.notify && !S.server) ? "" : "Nowhere yet: add your phone")
    + `<ul class="pl-list">${S.server ? "" : desktopRow(c)}${places.map(p => placeForm && placeForm.id === p.id ? `<li>${placeFormHTML(p)}</li>` : placeRow(p)).join("")}</ul>`
    + (placeAdding ? addChoice() : placeForm && !placeForm.id ? placeFormHTML(null) : "")
    + (places.length ? linkRow(a) : "")
    + (alertsAny() ? rulesHTML(c) + calmRows(c) : "")
    + (alertsAny() ? setRow("New networks", "newnets", choice("new_net", [["ask", "Ask"], ["on", "On"], ["off", "Off"]], c.new_net || "ask"), S.server ? "When ClarityNet joins one" : "When this computer joins one", "set-dep")
      + (nets.length > 1 ? setRow("Networks that alert", "netbells", `<button class="btn sm" type="button" data-set="nets">Choose${I.next}</button>`, `${on} of ${nets.length}`, "set-dep") : "") : "");
  return placeForm ? (alertsFrozen = html) : html;
}

/* ---------- alert places: one row each, an inline form to add, edit, test or remove one ---------- */
let placeForm = null, placeAdding = false, alertsFrozen = "", placeClear = new Set();
/* Each kind of place: its name, a short note for the Add list, an example name, whether its form has a "How to get
   this" tip (TIPS key = the kind), and its fields: [field, label, options]. Options: `secret` (kept on the server, shown
   as ••••abcd), `saved` (a secret address, shown with its site), `need` (what to say when it is left empty), `seg`
   (a choice instead of a text box), `value` (what a new form holds), `tip`, `max`, `type`, `placeholder`. */
const PLACE_KINDS = {
  ntfy: {name: "ntfy", note: "Free phone app, with a QR code", group: "Phone", example: "My phone", fields: [
    ["server", "Server", {value: "https://ntfy.sh", placeholder: "https://ntfy.sh"}],
    ["topic", "Topic", {max: 64, tip: "ntfy"}],
    ["token", "Access token", {secret: true, max: 200, placeholder: "Only for a protected topic"}]]},
  pushover: {name: "Pushover", note: "Phone app, paid once", group: "Phone", example: "My phone", how: true, fields: [
    ["user", "User key", {secret: true, max: 30, placeholder: "30 letters and numbers", need: "Paste your user key."}],
    ["token", "App token", {secret: true, max: 30, placeholder: "30 letters and numbers", need: "Paste the app token."}]]},
  gotify: {name: "Gotify", note: "Your own alert server", group: "Phone", example: "Home server", how: true, fields: [
    ["server", "Server", {placeholder: "http://192.168.1.20:8080", need: "Type your Gotify address."}],
    ["token", "App token", {secret: true, max: 200, need: "Paste the app token."}]]},
  telegram: {name: "Telegram", note: "Messages from your own bot", group: "Phone", example: "My phone", how: true, fields: [
    ["token", "Bot token", {secret: true, max: 120, placeholder: "123456789:AAH...", need: "Paste the bot token."}],
    ["chat", "Chat ID", {max: 40, placeholder: "123456789", need: "Type the chat ID."}]]},
  discord: {name: "Discord", note: "A channel on your server", group: "Chat", example: "Family server", how: true, fields: [
    ["url", "Webhook address", {saved: true, max: 2000, placeholder: "https://discord.com/api/webhooks/...", need: "Paste the webhook address."}]]},
  slack: {name: "Slack", note: "A channel in your workspace", group: "Chat", example: "Team channel", how: true, fields: [
    ["url", "Webhook address", {saved: true, max: 2000, placeholder: "https://hooks.slack.com/services/...", need: "Paste the webhook address."}]]},
  teams: {name: "Microsoft Teams", note: "A channel, by a workflow", group: "Chat", example: "Team channel", how: true, fields: [
    ["url", "Workflow address", {saved: true, max: 2000, placeholder: "https://...", need: "Paste the workflow address."}]]},
  email: {name: "Email", note: "Any mail account", group: "Other", example: "My inbox", how: true, fields: [
    ["host", "Mail server", {placeholder: "smtp.gmail.com", max: 253, need: "Type the mail server."}],
    ["security", "Security", {seg: [["starttls", "STARTTLS"], ["ssl", "SSL"], ["none", "None"]], value: "starttls", tip: "emailsec"}],
    ["port", "Port", {type: "number", value: 587, max: 5}],
    ["user", "User", {placeholder: "you@gmail.com", max: 200}],
    ["password", "Password", {secret: true, max: 200, placeholder: "An app password"}],
    ["from", "From", {placeholder: "Same as user", max: 254}],
    ["to", "To", {placeholder: "you@example.com", max: 600, need: "Type the address alerts go to."}]]},
  webhook: {name: "Webhook", note: "Home Assistant, n8n and other apps", group: "Other", example: "Home Assistant", fields: [
    ["url", "Address", {saved: true, tip: "webhook", max: 2000, placeholder: "https://", need: "Type the address that takes the alerts."}],
    ["secret", "Secret", {secret: true, tip: "whsecret", max: 200, placeholder: "Optional"}]]},
};
const PLACE_ICONS = {
  desktop: KINDS.computer[1], ntfy: KINDS.phone[1],
  pushover: `<path d="M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 1.5h-15zM10 20.5a2.2 2.2 0 0 0 4 0"/>`,
  gotify: `<rect x="4" y="4" width="16" height="6.5" rx="1.6"/><rect x="4" y="13.5" width="16" height="6.5" rx="1.6"/><path d="M7.5 7.25h1.5M7.5 16.75h1.5"/>`,
  telegram: `<path d="M20.5 3.5L3.5 10.6l6.4 2.6 2.6 6.8z"/><path d="M9.9 13.2l5-5"/>`,
  discord: `<path d="M5 5h14a1.5 1.5 0 0 1 1.5 1.5v8.5a1.5 1.5 0 0 1-1.5 1.5h-8.5L6 20v-3.5H5A1.5 1.5 0 0 1 3.5 15V6.5A1.5 1.5 0 0 1 5 5z"/>`,
  slack: `<path d="M10 4l-2 16M16 4l-2 16M4.5 9h15.5M4 15h15.5"/>`,
  teams: `<circle cx="9" cy="8.5" r="3"/><path d="M3.5 19.5a5.5 5.5 0 0 1 11 0M15.5 5.8a3 3 0 0 1 0 5.4M17.5 14.3a5.5 5.5 0 0 1 3 5.2"/>`,
  email: `<rect x="3.5" y="5.5" width="17" height="13" rx="1.8"/><path d="M4.5 7l7.5 6 7.5-6"/>`,
  webhook: `<path d="M8.5 7.5L4 12l4.5 4.5M15.5 7.5L20 12l-4.5 4.5M13.5 5l-3 14"/>`,
};
const PRIORITY = {ntfy: [[1, "Min"], [2, "Low"], [3, "Normal"], [4, "High"], [5, "Max"]],      // [value, label], the usual one third
                  gotify: [[2, "Low"], [5, "Normal"], [8, "High"]], pushover: [[-1, "Low"], [0, "Normal"], [1, "High"]]};
const PRIORITY_USUAL = {ntfy: 3, gotify: 5, pushover: 0};
const MAIL_PORT = {starttls: 587, ssl: 465, none: 25};
const SENT = {ntfy: "Sent. Look at your phone.", pushover: "Sent. Look at your phone.", gotify: "Sent. Look at your phone.",
              telegram: "Sent. Look in Telegram.", discord: "Sent. Look in the channel.", slack: "Sent. Look in the channel.",
              teams: "Sent. Look in the channel.", email: "Sent. Look in your inbox, and in spam.", webhook: "Sent. The address answered."};
const placeIcon = kind => `<span class="pl-ico">${glyph(PLACE_ICONS[kind], 18, kind === "desktop" || kind === "ntfy" ? 1.5 : 1.7)}</span>`;
const placeTitle = p => p.name || PLACE_KINDS[p.kind].name;
const savedText = (p, field, o) => !p ? "" : o.saved ? `${p.site}/${p[field]}` : o.secret ? p[field] || "" : "";

function desktopRow(c) {
  return `<li class="pl-row" data-key="desktop">${placeIcon("desktop")}<div><b>This computer${info("alerts")}</b><small>Desktop notices</small></div>${setSwitch("notify", c.notify)}</li>`;
}

/* Where it sends (the address for email), whether it takes only important alerts, and the last send: when it worked,
   or when and why it failed. */
function placeLast(p) {
  const host = esc(p.kind === "email" ? p.to : p.where || ""), only = p.send === "important" ? " · Only important" : "";
  const where = (p.name ? `${PLACE_KINDS[p.kind].name} · ${host}` : host) + only;
  if (!p.last) return `<small>${where}</small>`;
  return p.last.ok ? `<small>${where} · Sent ${clock(p.last.at)}</small>`
    : `<small class="pl-bad">Last send failed at ${clock(p.last.at)}: ${esc(p.last.text)}</small>`;
}

function placeRow(p) {
  return `<li class="pl-row" data-key="${esc(p.id)}">${placeIcon(p.kind)}<div><b><span>${esc(placeTitle(p))}</span></b>${placeLast(p)}</div>
    <button class="btn sm" type="button" data-pl="edit" data-id="${esc(p.id)}" aria-label="Edit ${esc(placeTitle(p))}">Edit</button></li>`;
}

/* The Add list: every kind, in three short groups. */
function addChoice() {
  const groups = ["Phone", "Chat", "Other"].map(group => `<p class="pl-group">${group}</p>` + Object.entries(PLACE_KINDS).filter(([, k]) => k.group === group)
    .map(([kind, k]) => `<button class="pl-pick" type="button" data-pl="new" data-kind="${kind}">${placeIcon(kind)}<span><b>${k.name}</b><small>${k.note}</small></span>${I.next}</button>`).join(""));
  return `<div class="pl-add" role="group" aria-label="Add a place for alerts">${groups.join("")}
    <button class="btn sm pl-cancel" type="button" data-pl="cancel">Cancel</button></div>`;
}

/* A text box of the place form, with its label and error line. `secret`: a saved value shows only as ••••abcd and is
   kept when the box is left empty (the page never has it); "Remove" clears it at Save. */
function placeField(id, label, value, opts = {}) {
  const tip = opts.tip ? info(opts.tip) : "";
  const saved = opts.saved && !placeClear.has(id);
  const hint = opts.saved ? `<p class="a-hint pl-keep" id="${id}-hint">${saved ? `Saved ${esc(opts.saved)}. Leave empty to keep it. <button class="a-link" type="button" data-pl="clear" data-field="${id}">Remove</button>`
    : `Removed at Save. <button class="a-link" type="button" data-pl="clear" data-field="${id}">Keep it</button>`}</p>` : "";
  return `<label class="a-label" for="${id}">${label}${tip}</label>
    <div class="a-field"><input id="${id}" type="${opts.secret ? "password" : opts.type || "text"}" value="${esc(value == null ? "" : value)}" placeholder="${esc(opts.placeholder || "")}" autocomplete="off" spellcheck="false" autocapitalize="off"
      maxlength="${opts.max || 300}" aria-describedby="${id}-err${hint ? ` ${id}-hint` : ""}"${opts.saved ? ' data-saved="1"' : ""}${opts.type === "number" ? ' inputmode="numeric" min="1" max="65535"' : ""}${opts.secret ? "" : ' class="pl-plain"'}>${opts.secret ? `<button class="a-show" type="button" data-show="${id}" aria-pressed="false" aria-label="Show ${label.toLowerCase()}">Show</button>` : ""}</div>
    ${hint}<p class="a-err" id="${id}-err" aria-live="polite"></p>`;
}

/* A choice of the place form (priority, email security, what to send): its value is read from the pressed button. */
const placeSeg = (field, label, tip, options, current, num) => `<p class="a-label">${label}${tip ? info(tip) : ""}</p>
  <div class="seg pl-seg" role="group" aria-label="${label}" data-field="${field}"${num ? ' data-num="1"' : ""}>${options.map(([v, text]) =>
    `<button type="button" data-pick="${v}" aria-pressed="${String(v) === String(current)}">${text}</button>`).join("")}</div>`;

const randomTopic = () => "claritynet-" + [...crypto.getRandomValues(new Uint8Array(16))].map(b => "abcdefghijklmnopqrstuvwxyz0123456789"[b % 36]).join("");

/* The form for one place (`p`), or a new one of placeForm.kind, drawn from its field table. */
function placeFormHTML(p) {
  const kind = p ? p.kind : placeForm.kind, K = PLACE_KINDS[kind], title = p ? `Edit ${esc(placeTitle(p))}` : `Add ${K.name}`;
  const fields = K.fields.map(([field, label, o]) => {
    if (o.seg) {
      const now = p ? p[field] : o.value;
      return placeSeg(field, label, o.tip, o.seg, now) + (field === "security"
        ? `<p class="pl-warn" id="pl-plainwarn"${now === "none" ? "" : " hidden"}>${I.alert}<span>Your email password will be sent without encryption.</span></p>` : "");
    }
    const saved = savedText(p, field, o);
    const value = o.secret || o.saved ? "" : p ? p[field] : field === "topic" ? placeForm.topic : o.value;
    return placeField("pl-" + field, label, value, {...o, saved, placeholder: o.saved && saved ? saved : o.placeholder});
  }).join("");
  const prio = PRIORITY[kind] ? placeSeg("priority", "Priority", kind === "ntfy" ? "ntfyprio" : "placeprio", PRIORITY[kind], p ? p.priority : PRIORITY_USUAL[kind], true) : "";
  return `<form class="pl-form" id="pl-form" novalidate aria-label="${title}" data-kind="${kind}">
    <div class="pl-head">${placeIcon(kind)}<b>${title}</b>${K.how ? `<span class="pl-howto">How to get this${info(kind)}</span>` : ""}</div>
    ${placeField("pl-name", "Name", p ? p.name : "", {placeholder: K.example, max: 40})}
    ${fields}${prio}${kind === "ntfy" ? `<div class="pl-sub" id="pl-sub"></div>` + (S.server ? `<p class="pl-note">Buttons: Open, It's mine${info("alertactions")}</p>` : "") : ""}
    ${placeSeg("send", "Send", "send", [["all", "All alerts"], ["important", "Only important"]], p ? p.send || "all" : "all")}
    <div class="pl-test"><button class="btn sm" type="button" data-pl="test">Send a test</button><p class="pl-said" id="pl-said" aria-live="polite"></p></div>
    <div class="pw-acts">${p ? `<button class="btn sm warn pl-remove" type="button" data-pl="remove" data-id="${esc(p.id)}">Remove</button>` : ""}
      <button class="btn sm" type="button" data-pl="cancel">Cancel</button><button class="btn sm solid pl-go" type="submit">Save</button></div>
  </form>`;
}

/* Email: a new security choice brings its usual port (unless another port was typed), and "None" a plain warning. */
function placeSecurity(before, after) {
  const port = $("pl-port");
  if (port && (!port.value.trim() || +port.value === MAIL_PORT[before])) port.value = MAIL_PORT[after];
  $("pl-plainwarn").hidden = after !== "none";
}

/* ntfy: the QR code and link that subscribe a phone to the topic, drawn again as the server or topic changes. */
function placeSubscribe() {
  const box = $("pl-sub"), server = $("pl-server"), topic = $("pl-topic");
  if (!box) return;
  let url = null;
  try { url = new URL(/^https?:\/\//i.test(server.value.trim()) ? server.value.trim() : "https://" + server.value.trim()); } catch (err) { /* half typed */ }
  const name = topic.value.trim();
  if (!url || !/^[-_A-Za-z0-9]{1,64}$/.test(name)) { box.hidden = true; return; }
  const base = (url.host + url.pathname).replace(/\/+$/, ""), web = `${url.protocol}//${base}/${name}`;
  const app = `ntfy://${base}/${name}` + (url.protocol === "http:" ? "?secure=false" : "");
  box.hidden = false;
  box.innerHTML = `<div class="pl-qr">${qrSVG(app, "QR code to subscribe in the ntfy app")}</div>
    <div class="pl-how"><b>On your phone</b><small>Install ntfy, then scan this code with the phone's camera. Or open:</small>
      <span class="pl-url"><a href="${esc(web)}" target="_blank" rel="noopener noreferrer">${esc(web)}</a>
      <button class="copy" type="button" data-copy="${esc(web)}" aria-label="Copy the link" title="Copy">${I.copy}</button></span></div>`;
}

/* What the form holds, as /api/places takes it: secrets only when typed (or removed), a port only when typed. */
function placeData(form) {
  const kind = form.dataset.kind, data = {kind, name: $("pl-name").value.trim()};
  for (const [field, , o] of PLACE_KINDS[kind].fields) {
    if (o.seg) continue;
    const id = "pl-" + field, value = $(id).value.trim();
    if (o.secret || o.saved) { if (value) data[field] = value; else if (placeClear.has(id)) data[field] = ""; }
    else if (o.type === "number") { if (value) data[field] = Number(value); }
    else data[field] = value;
  }
  form.querySelectorAll(".pl-seg").forEach(seg => {
    const pick = seg.querySelector('[aria-pressed="true"]').dataset.pick;
    data[seg.dataset.field] = seg.dataset.num ? +pick : pick;
  });
  if (placeForm.id) data.id = placeForm.id;
  return data;
}

/* A problem the page can see at once (the server checks again): [box, message], or null. */
function placeProblem(form) {
  const kind = form.dataset.kind;
  if (kind === "ntfy" && !/^[-_A-Za-z0-9]{1,64}$/.test($("pl-topic").value.trim())) return [$("pl-topic"), "Type a topic: letters, numbers, - and _ only, at most 64."];
  for (const [field, , o] of PLACE_KINDS[kind].fields) {
    const box = $("pl-" + field);
    if (o.need && !box.value.trim() && !(box.dataset.saved && !placeClear.has(box.id))) return [box, o.need];
  }
  if (kind === "email" && !$("pl-from").value.trim() && !$("pl-user").value.includes("@")) return [$("pl-from"), "Type the address alerts come from."];
  return null;
}

function openPlaceForm(kind, id) {
  placeAdding = false;
  placeClear = new Set();
  placeForm = {kind, id: id || "", topic: id ? "" : randomTopic()};
  alertsFrozen = "";
  renderSettings();
  placeSubscribe();
  const first = $(id ? "pl-name" : kind === "ntfy" ? "pl-topic" : "pl-" + PLACE_KINDS[kind].fields[0][0]);
  if (first) {
    first.closest(".pl-form").scrollIntoView({block: "nearest", behavior: calm ? "auto" : "smooth"});
    if (finePointer) first.focus({preventScroll: true});
  }
}

function closePlaceForm(focusId) {
  placeForm = null;
  placeAdding = false;
  alertsFrozen = "";
  renderSettings();
  const to = (focusId && $("set-body").querySelector(`[data-pl="edit"][data-id="${CSS.escape(focusId)}"]`)) || $("set-body").querySelector('[data-pl="add"]');
  if (!to) return;
  to.closest(".pl-row, .set-row").scrollIntoView({block: "nearest"});     // the form was taller: keep the place in view
  to.focus({preventScroll: true});
}

/* Send what the form holds; 400 names the box that is wrong. Returns the answer, or null after showing a problem. */
async function placePost(data, button) {
  button.disabled = true;
  try {
    const res = await fetch(BASE + "/api/places", {method: "POST", cache: "no-store", body: JSON.stringify(data),
                                             headers: {"X-ClarityNet": "1", "Content-Type": "application/json"}});
    if (res.status === 401) { signedOut(); return null; }
    const body = await res.json();
    if (res.ok) return body;
    const box = body.field && $("pl-" + body.field);
    if (box) { authSay(box, body.error); box.focus(); } else toast(body.error || "That could not be saved");
  } catch (err) { toast("ClarityNet doesn't answer"); }
  finally { if (button.isConnected) button.disabled = false; }
  return null;
}

async function testPlace(button) {
  const form = $("pl-form"), said = $("pl-said"), problem = placeProblem(form);
  if (problem) { authSay(...problem); return problem[0].focus(); }
  said.className = "pl-said busy";
  said.innerHTML = `<span class="u-spin" aria-hidden="true"></span>Sending…`;
  const answer = await placePost({...placeData(form), action: "test"}, button);
  if (!said.isConnected) return;
  if (!answer) { said.className = "pl-said"; said.textContent = ""; return; }
  said.className = "pl-said " + (answer.ok ? "ok" : "bad");
  said.innerHTML = (answer.ok ? I.check : I.alert) + `<span>${esc(answer.ok ? SENT[form.dataset.kind] : answer.text)}</span>`;
}

async function savePlace(form) {
  const go = form.querySelector(".pl-go"), problem = placeProblem(form);
  if (go.disabled) return;
  if (problem) { authSay(...problem); return problem[0].focus(); }
  const adding = !placeForm.id, answer = await placePost({...placeData(form), action: adding ? "add" : "edit"}, go);
  if (!answer) return;
  const id = placeForm.id || ((answer.alerts || {}).places || []).slice(-1).map(p => p.id)[0];
  S = answer;
  closePlaceForm(id);
  render(true);
  toast(adding ? `${PLACE_KINDS[form.dataset.kind].name} added. Alerts go there now` : "Saved", I.check);
}

async function removePlace(button) {
  if (!button.dataset.sure) return sure(button, "Click again to remove");
  const answer = await placePost({action: "remove", id: button.dataset.id}, button);
  if (!answer) return;
  S = answer;
  closePlaceForm();
  render(true);
  toast("Removed", I.check);
}

function placeAction(button) {
  const what = button.dataset.pl;
  if (what === "add") { placeAdding = true; renderSettings(); const pick = $("set-body").querySelector(".pl-pick"); if (pick) pick.focus(); }
  else if (what === "new") openPlaceForm(button.dataset.kind);
  else if (what === "edit") { const p = ((S.alerts || {}).places || []).find(x => x.id === button.dataset.id); if (p) openPlaceForm(p.kind, p.id); }
  else if (what === "cancel") closePlaceForm(placeForm && placeForm.id);
  else if (what === "test") testPlace(button);
  else if (what === "remove") removePlace(button);
  else if (what === "clear") {
    const id = button.dataset.field;
    if (placeClear.has(id)) placeClear.delete(id); else placeClear.add(id);
    const p = ((S.alerts || {}).places || []).find(x => x.id === placeForm.id), [field, , o] = PLACE_KINDS[placeForm.kind].fields.find(f => "pl-" + f[0] === id);
    $(id + "-hint").innerHTML = placeClear.has(id) ? `Removed at Save. <button class="a-link" type="button" data-pl="clear" data-field="${id}">Keep it</button>`
      : `Saved ${esc(savedText(p, field, o))}. Leave empty to keep it. <button class="a-link" type="button" data-pl="clear" data-field="${id}">Remove</button>`;
    $(id + "-hint").querySelector("button").focus();
  }
}

/* "Tell me when": a switch per event that sends alerts (to every place and this computer's desktop notices). The
   internet rule needs the internet check, and says so with a way to turn it on; sign-ins exist only on a server. */
const RULES = [["new", "A new device joins", "rulenew"], ["watch", "A watched device comes or goes", "rulewatch"],
               ["important", "An important device is offline", "ruleimportant"], ["internet", "The internet stops answering", "ruleinternet"],
               ["scans", "Scans keep failing", "rulescans"], ["address", "A known device gets a new address", "ruleaddress"],
               ["signin", "Someone signs in from a new device", "rulesignin"], ["update", "A new version is out", "ruleupdate"]];
function rulesHTML(c) {
  const on = (S.alerts || {}).rules || {}, marked = (S.devices || []).filter(d => d.important).length;
  const rows = RULES.filter(([name]) => (name !== "signin" || S.server) && (name !== "update" || S.update)).map(([name, label, tip]) => {
    const needs = name === "internet" && !c.internet;
    const note = needs ? `<small>Needs the internet check · <button class="a-link" type="button" data-set="goinet">Turn it on</button></small>`
      : name === "important" ? `<small>${marked ? `${marked} ${plural(marked, "device", "devices")} marked` : "Mark one in its details"}</small>` : "";
    return `<li class="rl-row${needs ? " rl-off" : ""}" data-key="${name}"><div><span>${label}${info(tip)}</span>${note}</div>
      <button class="switch" type="button" role="switch" data-rule="${name}" aria-checked="${!!on[name] && !needs}" aria-label="${label}"${needs ? " disabled" : ""}><span class="track"><span class="thumb"></span></span></button></li>`;
  });
  return `<div class="set-row rl-head"><div><b>Tell me when${info("rules")}</b></div></div><ul class="rl-list">${rows.join("")}</ul>`;
}

/* When alerts go out: quiet hours (two times, and whether new devices still alert), the daily summary (one time) and
   the hourly limit, which is fixed and only explained. Times are saved when whole; two equal quiet times are refused. */
const QUIET_DEFAULT = {on: false, from: "23:00", to: "07:00", new_break: false}, SUMMARY_DEFAULT = {on: false, at: "08:00"};
const quietOf = c => Object.assign({}, QUIET_DEFAULT, c.quiet), summaryOf = c => Object.assign({}, SUMMARY_DEFAULT, c.summary);
const hm = text => { const [h, m] = text.split(":"); return new Date(2000, 0, 1, +h, +m).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"}); };
const timeBox = (name, field, label, value) => `<label class="cm-time"><span>${label}</span><input type="time" data-time="${name}" data-field="${field}"
  value="${esc(value)}" required aria-describedby="cm-${name}-err" aria-label="${label === "At" ? "Daily summary time" : `Quiet hours ${label.toLowerCase()}`}"></label>`;
function calmRows(c) {
  const q = quietOf(c), s = summaryOf(c);
  return setRow("Quiet hours", "quiethours", setSwitch("quiet", q.on, "Quiet hours"), q.on ? `${hm(q.from)} to ${hm(q.to)}` : "Alerts come at any time", "cm-head")
    + (q.on ? `<div class="set-row set-dep cm-times">${timeBox("quiet", "from", "From", q.from)}${timeBox("quiet", "to", "To", q.to)}
        <p class="a-err cm-err" id="cm-quiet-err" aria-live="polite"></p></div>`
      + setRow("New devices still alert", "quietbreak", setSwitch("quietbreak", q.new_break, "New devices still alert"), "", "set-dep") : "")
    + setRow("Daily summary", "summary", setSwitch("summary", s.on, "Daily summary"), s.on ? `Every day at ${hm(s.at)}` : "One message a day")
    + (s.on ? `<div class="set-row set-dep cm-times">${timeBox("summary", "at", "At", s.at)}<p class="a-err cm-err" id="cm-summary-err" aria-live="polite"></p></div>` : "")
    + setRow("Hourly limit", "alertlimit", "", "10 alerts per place, then they wait in Activity");
}
function calmSwitch(name) {
  const q = quietOf(cfg()), s = summaryOf(cfg());
  if (name === "quiet") return change("/api/settings", {quiet: {on: !q.on}}, q.on ? "Quiet hours off" : `Quiet hours on: ${hm(q.from)} to ${hm(q.to)}`);
  if (name === "quietbreak") return change("/api/settings", {quiet: {new_break: !q.new_break}}, q.new_break ? "New devices wait for the morning too" : "New devices still alert in quiet hours");
  change("/api/settings", {summary: {on: !s.on}}, s.on ? "Daily summary off" : `Daily summary at ${hm(s.at)}`);
}
function saveTime(input) {
  const name = input.dataset.time, field = input.dataset.field, err = $(`cm-${name}-err`), q = quietOf(cfg());
  const now = name === "quiet" ? q[field] : summaryOf(cfg()).at;
  setText(err, "");
  input.removeAttribute("aria-invalid");
  if (!/^\d\d:\d\d$/.test(input.value)) { input.value = now; return; }             // emptied: back to the saved time
  if (input.value === now) return;
  if (name === "quiet" && input.value === q[field === "from" ? "to" : "from"]) {
    input.setAttribute("aria-invalid", "true");
    return setText(err, "Pick two different times.");
  }
  if (name === "quiet") {
    const next = Object.assign({}, q, {[field]: input.value});
    return change("/api/settings", {quiet: {[field]: input.value}}, `Quiet hours ${hm(next.from)} to ${hm(next.to)}`);
  }
  change("/api/settings", {summary: {at: input.value}}, `Daily summary at ${hm(input.value)}`);
}

/* Where an alert's link opens: the owner's address, or the first address ClarityNet prints. Saved on Enter or leaving the box. */
function linkRow(a) {
  return `<div class="set-row pl-linkrow"><div><b>Dashboard address for links${info("alertlink")}</b>
    <small>${a.link ? "Your address" : "The address ClarityNet found"}</small></div></div>
    <div class="pl-linkbox a-field"><input id="pl-link" class="pl-plain" type="url" value="${esc(a.link || "")}" placeholder="${esc(a.auto || "http://192.168.1.20:8765")}"
      autocomplete="off" spellcheck="false" autocapitalize="off" maxlength="300" aria-label="Dashboard address for links" aria-describedby="pl-link-err"></div>
    <p class="a-err" id="pl-link-err" aria-live="polite"></p>`;
}

async function saveLink(input) {
  const value = input.value.trim(), now = (S.alerts || {}).link || "";
  if (value === now) return;
  const answer = await placePost({action: "link", link: value}, input);
  if (!answer) return;
  S = answer;
  input.value = S.alerts.link;                       // as saved: https:// added, no final slash
  renderSettings();
  toast(`Alert links open ${S.alerts.link || S.alerts.auto}`, I.check);
}
