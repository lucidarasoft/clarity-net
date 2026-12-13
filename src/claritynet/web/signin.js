/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- sign-in (server mode) ----------
   The sign-in card, on its own page (auth.js) and in place of the dashboard when a session ends (core.js signedOut).
   Loaded first in both, so it uses no dashboard helper; its names start with "auth" or "SIGN". */
const SIGN_TIPS = {
  keepsigned: "Stays signed in on this device for 30 days after your last visit. Untick it on a shared computer. Then you are signed out after 12 hours.",
  throttle: "ClarityNet waits a little after many wrong passwords, so nobody can guess yours. If you forgot it, see Forgot password.",
  throttlecode: "ClarityNet waits a little after many wrong codes, so nobody can guess the code. The code is in the server's log.",
  throttletwo: "ClarityNet waits a little after many wrong codes, so nobody can guess them.",
  otp: "The 6-digit code your authenticator app shows for ClarityNet. It changes every 30 seconds. If it is always wrong, check the time on the server and on your phone.",
  recoverycode: "One of the 10 codes you saved when you turned on two-step verification. Each one works once. If you lost them too, run claritynet --set-password --reset-two-step on the server.",
  passphrase: "Four random words are easy to remember and hard to guess. Write them down or keep them in a password manager.",
  unencrypted: "This is fine on your home Wi-Fi. For more safety, use HTTPS or a VPN like Tailscale. See the server guide.",
};
/* The path before every address the page asks for: Home Assistant's panel puts its own in front (server.page_for). */
const BASE = /*BASE*/"";
const AUTH_SHORT = 15, AUTH_LONG = 128;                       // the password rules' lengths (auth.py)
const authChars = text => [...text.normalize("NFKC")].length;  // each character once, as the server counts
/* How to set a new password on the server itself, for "Forgot password?". */
const AUTH_FORGOT = "Run this on the server: <code>claritynet --set-password</code><br>In Docker: <code>docker exec -it claritynet claritynet --set-password</code>"
  + "<br>For the Linux service: <code>sudo claritynet --set-password</code><br>Every device is then signed out.";
const AUTH_STAR = `<svg class="star" viewBox="-12 -12 24 24" aria-hidden="true"><path d="M0,-11 L2.6,-2.6 L11,0 L2.6,2.6 L0,11 L-2.6,2.6 L-11,0 L-2.6,-2.6 Z"/><circle r="2"/></svg>`;
const authInfo = key => `<button class="info" type="button" data-tip="${key}" aria-label="More information" aria-expanded="false">i</button>`;

/* ---------- the "i" tips, on both pages ----------
   A tip is a string (\n starts a new line), or a list for a long one: a lead sentence (in bold), then plain lines as
   paragraphs and "- " lines as a list; at most 6 items, more belongs in the docs. `code` in backticks shows as code.
   All text is escaped. */
const authEsc = text => String(text).replace(/[&<>"']/g, c => "&#" + c.charCodeAt(0) + ";");
const tipInline = text => authEsc(text).replace(/`([^`]+)`/g, "<code>$1</code>");
function tipHTML(value) {
  if (!Array.isArray(value)) return tipInline(value || "").split("\n").join("<br>");
  let html = `<p class="tip-lead">${tipInline(value[0])}</p>`, list = "";
  for (const line of value.slice(1)) {
    if (line.startsWith("- ")) { list += `<li>${tipInline(line.slice(2))}</li>`; continue; }
    if (list) { html += `<ul>${list}</ul>`; list = ""; }
    html += `<p>${tipInline(line)}</p>`;
  }
  return html + (list ? `<ul>${list}</ul>` : "");
}
/* Put the tip by its pill, on phones too (a popover, like other apps): above it, or below when there is more room
   there; always inside the screen, and a tip longer than the room scrolls on its own. While it shows, the pill is
   described by it (a toggletip: #pop is role=status). */
function tipPlace(pop, button) {
  const r = button.getBoundingClientRect(), gap = 10, edge = 8;
  const room = {up: r.top - gap - edge, down: innerHeight - r.bottom - gap - edge};
  pop.style.maxHeight = "";
  pop.scrollTop = 0;
  button.setAttribute("aria-describedby", "pop");
  const w = pop.offsetWidth, full = pop.offsetHeight;
  const side = full <= room.up || full > room.down && room.up > room.down ? "up" : "down";
  const h = Math.min(full, room[side]);
  pop.style.maxHeight = h < full ? h + "px" : "";
  pop.classList.toggle("scroll", h < full);                   // too long for the room: it scrolls on its own
  pop.style.left = Math.max(edge, Math.min(innerWidth - w - edge, r.left + r.width / 2 - w / 2)) + "px";
  pop.style.top = (side === "up" ? r.top - gap - h : r.bottom + gap) + "px";
}
/* "Not encrypted", a quiet line for plain HTTP from another device. The auth page has it from the server (AUTH.plain);
   the sign-in card inside the dashboard sees it in the address (authPlainHere). */
const AUTH_OPEN_LOCK = `<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="11" width="14" height="9.5" rx="2"/><path d="M8.5 11V7.5a3.5 3.5 0 0 1 6.8-1.2"/></svg>`;
const authPlainLine = plain => plain ? `<p class="a-plain">${AUTH_OPEN_LOCK}<span>Not encrypted</span>${authInfo("unencrypted")}</p>` : "";
const authPlainHere = () => location.protocol === "http:" && !/^(localhost|127(\.\d{1,3}){3}|\[::1\])$/.test(location.hostname);

/* A password box with its Show button, label and error line. `hint`: a live line under it (setup). */
function authPassword(id, label, complete, hint) {
  return `<label class="a-label" for="${id}">${label}</label>
    <div class="a-field"><input id="${id}" type="password" autocomplete="${complete}" spellcheck="false" autocapitalize="off" maxlength="512" aria-describedby="${id}-err${hint ? ` ${id}-hint` : ""}">
      <button class="a-show" type="button" data-show="${id}" aria-pressed="false" aria-label="Show password">Show</button></div>
    ${hint ? `<p class="a-hint" id="${id}-hint" aria-live="polite"></p>` : ""}<p class="a-err" id="${id}-err" aria-live="polite"></p>`;
}

/* The card's top: the brand, then the title. */
const authHead = (title, sub) => `<div class="a-brand">${AUTH_STAR}<span>ClarityNet</span></div><h1 class="a-title" id="a-title">${title}</h1>${sub ? `<p class="a-sub">${sub}</p>` : ""}`;

/* `note`: why the card shows (a session that ended); `plain`: see authPlainLine. The hidden user name lets password
   managers save the password. */
function signinHTML(note, plain) {
  return `<form class="a-card" id="a-form" method="post" action="/api/login" novalidate aria-labelledby="a-title">${signinInner(note, plain)}</form>`;
}
function signinInner(note, plain) {
  return `${authHead("Sign in to ClarityNet", note)}
    <input class="sr" type="text" name="username" value="owner" autocomplete="username" tabindex="-1" aria-hidden="true">
    ${authPassword("a-pass", "Password", "current-password")}
    <label class="a-check"><input type="checkbox" id="a-keep" checked><span>Keep me signed in on this device</span>${authInfo("keepsigned")}</label>
    <button class="btn solid a-go" type="submit">Sign in</button>
    <div class="a-foot"><button class="a-link" type="button" data-forgot aria-expanded="false" aria-controls="a-forgot">Forgot password?</button></div>
    <p class="a-help" id="a-forgot" hidden>${AUTH_FORGOT}</p>
    ${authPlainLine(plain)}`;
}

/* Two-step verification, after a right password: a code from the app, or (`recovery`) one of the recovery codes. */
function codeInner(recovery, plain) {
  const field = recovery
    ? `<label class="a-label" for="a-code">Recovery code${authInfo("recoverycode")}</label>
      <div class="a-field"><input id="a-code" class="a-code" type="text" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="13" placeholder="XXXXX-XXXXX" aria-describedby="a-code-err"></div>`
    : `<label class="a-label" for="a-code">Code from your app${authInfo("otp")}</label>
      <div class="a-field"><input id="a-code" class="a-code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" maxlength="7" placeholder="123456" aria-describedby="a-code-err"></div>`;
  return `${authHead("Two-step verification", recovery ? "Type one of your recovery codes." : "Type the 6-digit code from your authenticator app.")}
    ${field}<p class="a-err" id="a-code-err" aria-live="polite"></p>
    <button class="btn solid a-go" type="submit">Sign in</button>
    <div class="a-foot a-foot-two"><button class="a-link" type="button" data-recovery>${recovery ? "Use a code from your app" : "Use a recovery code"}</button>
      <button class="a-link" type="button" data-back>Back</button></div>
    ${authPlainLine(plain)}`;
}

/* "12 of 15 characters" under a new password while too short, then a quiet check. */
function authLength(input) {
  const n = authChars(input.value), line = document.getElementById(input.id + "-hint");
  line.textContent = !n ? `At least ${AUTH_SHORT} characters` : n < AUTH_SHORT ? `${n} of ${AUTH_SHORT} characters` : n > AUTH_LONG ? `${n} characters, ${AUTH_LONG} at most` : `${n} characters`;
  line.classList.toggle("ok", n >= AUTH_SHORT && n <= AUTH_LONG);
}

/* What is wrong with a new password and its second copy, before it is sent: [field, message], or null. */
function authNewProblem(pass, again) {
  const n = authChars(pass.value);
  return n < AUTH_SHORT ? [pass, `Use at least ${AUTH_SHORT} characters.`] : n > AUTH_LONG ? [pass, `Use at most ${AUTH_LONG} characters.`]
    : again.value !== pass.value ? [again, "The two passwords are not the same."] : null;
}

/* "Suggest a passphrase": the words go in both boxes, shown, with the note to write them down. */
function authFill(pass, again, words, note) {
  for (const input of [pass, again]) { input.value = words; input.type = "text"; authSay(input, ""); }
  for (const input of [pass, again]) {
    const show = input.parentNode.querySelector("[data-show]");
    show.textContent = "Hide"; show.setAttribute("aria-pressed", "true"); show.setAttribute("aria-label", "Hide password");
  }
  authLength(pass);
  note.hidden = false;
  pass.focus();
  pass.select();
}

/* POST to a sign-in route. {ok, body} or {error, field, status, wait}; a dropped connection says so in plain words.
   `wait`: seconds before the next try (429, too many wrong tries). */
async function authPost(path, data) {
  try {
    const res = await fetch(BASE + path, {method: "POST", headers: {"X-ClarityNet": "1", "Content-Type": "application/json"}, cache: "no-store", body: JSON.stringify(data)});
    const body = await res.json().catch(() => ({}));
    const wait = res.status === 429 ? Number(res.headers.get("Retry-After")) || Number(body.wait) || 0 : 0;
    return res.ok ? {ok: true, body} : {error: body.error || "That didn't work. Try again.", field: body.field || "", status: res.status, wait};
  } catch (err) {
    return {error: "ClarityNet doesn't answer. Check that it is still running, then try again.", field: ""};
  }
}

/* Show a message under a field (empty clears it) and mark the field. Typing doesn't clear a running wait. */
function authSay(input, text) {
  if (!text && input.dataset.waiting) return;
  const line = document.getElementById(input.id + "-err");
  if (line.textContent !== text) line.textContent = text;
  input.setAttribute("aria-invalid", String(!!text));
}

/* A button that waits for the server: its label says so, and a second press does nothing. */
function authBusy(button, label) {
  if (label) { button.dataset.label = button.textContent; button.textContent = label; button.disabled = true; }
  else { button.textContent = button.dataset.label || button.textContent; button.disabled = false; }
}

/* Too many wrong tries: the line under the field counts down (m:ss, written only while the page is seen), the
   button waits, and what was typed stays. Screen readers hear the wait once, in words. `tip`: the "i" pill's key. */
function authWait(input, button, seconds, tip) {
  const line = document.getElementById(input.id + "-err"), end = Date.now() + seconds * 1000, mins = Math.round(seconds / 60);
  const said = seconds < 90 ? `${seconds} seconds` : `${mins} minutes`;
  line.innerHTML = `<span class="sr">Too many tries. Try again in ${said}.</span><span aria-hidden="true"></span>${authInfo(tip)}`;
  const shown = line.children[1];
  input.setAttribute("aria-invalid", "true");
  input.dataset.waiting = "1";
  button.disabled = true;
  button.classList.add("waiting");
  clearInterval(button._wait);
  const tick = () => {
    const left = Math.ceil((end - Date.now()) / 1000);
    if (left <= 0) {
      clearInterval(button._wait);
      delete input.dataset.waiting;
      button.disabled = false;
      button.classList.remove("waiting");
      return authSay(input, "");
    }
    if (document.hidden) return;
    const text = `Too many tries. Try again in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}.`;
    if (shown.textContent !== text) shown.textContent = text;
  };
  tick();
  button._wait = setInterval(tick, 1000);
}

/* Clicks every card shares: Show / Hide on a password box, "Forgot password?". */
function authClicks(root) {
  root.addEventListener("click", event => {
    const show = event.target.closest("[data-show]"), forgot = event.target.closest("[data-forgot]");
    if (show) {
      const input = document.getElementById(show.dataset.show), shown = input.type === "password";
      input.type = shown ? "text" : "password";
      show.textContent = shown ? "Hide" : "Show";
      show.setAttribute("aria-pressed", String(shown));
      show.setAttribute("aria-label", shown ? "Hide password" : "Show password");
    } else if (forgot) {
      const help = document.getElementById("a-forgot");
      help.hidden = !help.hidden;
      forgot.setAttribute("aria-expanded", String(!help.hidden));
    }
  });
}

/* Make the sign-in form work; `done` runs once signed in (the cookie is set by then). With two-step verification on, a
   right password turns the card into the code step (the server keeps "keep me signed in" with the pending sign-in). */
function wireSignin(form, done) {
  authClicks(form);
  const note = (form.querySelector(".a-sub") || {}).textContent || "", plain = !!form.querySelector(".a-plain");
  let pending = "", recovery = false;
  const draw = (html, focus) => {
    form.innerHTML = html;
    const first = form.querySelector(focus);
    if (first && (matchMedia("(hover: hover)").matches || pending)) first.focus();
  };
  const toPassword = said => {
    pending = "";
    recovery = false;
    draw(signinInner(note, plain), "#a-pass");
    if (said) authSay(form.querySelector("#a-pass"), said);
  };
  form.addEventListener("input", event => {
    if (event.target.id !== "a-pass" && event.target.id !== "a-code") return;
    authSay(event.target, "");
    if (event.target.id === "a-code" && !recovery && /^\d{6}$/.test(event.target.value.replace(/\s/g, "")) && !form.querySelector(".a-go").disabled) form.requestSubmit();
  });
  form.addEventListener("click", event => {
    if (event.target.closest("[data-recovery]")) { recovery = !recovery; draw(codeInner(recovery, plain), "#a-code"); }
    else if (event.target.closest("[data-back]")) toPassword("");
  });
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const go = form.querySelector(".a-go");
    if (go.disabled) return;
    if (pending) return sendCode(go);
    const pass = form.querySelector("#a-pass");
    if (!pass.value) { authSay(pass, "Type your password."); return pass.focus(); }
    authBusy(go, "Signing in");
    const answer = await authPost("/api/login", {password: pass.value, keep: form.querySelector("#a-keep").checked});
    if (answer.ok && answer.body.need === "code") {
      pending = answer.body.pending;
      return draw(codeInner(false, plain), "#a-code");
    }
    if (answer.ok) return done();
    authBusy(go);
    if (answer.wait) return authWait(pass, go, answer.wait, "throttle");
    authSay(pass, answer.error);
    pass.focus();
    pass.select();
  });
  async function sendCode(go) {
    const field = form.querySelector("#a-code"), typed = field.value.trim();
    if (!recovery && !/^\d{6}$/.test(typed.replace(/\s/g, ""))) { authSay(field, "Type the 6 digits your app shows."); return field.focus(); }
    if (recovery && typed.replace(/[\s-]/g, "").length !== 10) { authSay(field, "Type the 10 letters and numbers of a recovery code."); return field.focus(); }
    authBusy(go, "Checking");
    const answer = await authPost("/api/login/code", recovery ? {pending, recovery: typed} : {pending, code: typed});
    if (answer.ok) return done();
    authBusy(go);
    if (answer.field === "pending") return toPassword(answer.error);      // too slow or too many tries: the password again
    if (answer.wait) return authWait(field, go, answer.wait, "throttletwo");
    authSay(field, answer.error);
    field.focus();
    field.select();
  }
}
