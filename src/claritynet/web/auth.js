/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- server mode's own page: set up the owner password, or sign in ---------- */
const AUTH = /*AUTH*/null;             // {"kind": "setup" | "signin", "code": the setup code is needed, "plain": not encrypted}
const WORDS = /*WORDS*/[];             // passphrase words (web/words.txt), setup only
const TIPS = Object.assign({
  setupcode: "A one-time code that shows you can reach the computer ClarityNet runs on. Find it in ClarityNet's window "
    + "or log (Linux service: journalctl -u claritynet; Docker: docker logs claritynet; Home Assistant: the add-on's Log tab). "
    + "It works for 60 minutes; restart ClarityNet for a new one. "
    + `On that computer itself, open ${location.protocol}//127.0.0.1${location.port ? ":" + location.port : ""}: no code needed.`,
}, SIGN_TIPS);
const box = document.getElementById("auth"), pop = document.getElementById("pop");

function setupHTML() {
  return `<form class="a-card" id="a-form" method="post" action="/api/setup" novalidate aria-labelledby="a-title">
    ${authHead("Set up ClarityNet", "Choose the owner password. Only you can then open this dashboard.")}
    <input class="sr" type="text" name="username" value="owner" autocomplete="username" tabindex="-1" aria-hidden="true">
    ${AUTH.code ? `<label class="a-label" for="a-code">Setup code${authInfo("setupcode")}</label>
      <div class="a-field"><input id="a-code" class="a-code" type="text" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" maxlength="12" placeholder="XXXX-XXXX" aria-describedby="a-code-hint a-code-err"></div>
      <p class="a-hint" id="a-code-hint">Shown in the window or log where ClarityNet runs</p>
      <p class="a-err" id="a-code-err" aria-live="polite"></p>` : ""}
    ${authPassword("a-pass", "Password", "new-password", true)}
    ${authPassword("a-again", "Password again", "new-password")}
    <div class="a-suggest"><button class="a-link" type="button" data-suggest>Suggest a passphrase</button>${authInfo("passphrase")}</div>
    <p class="a-note a-written" id="a-written" hidden aria-live="polite">Write it down or save it in your password manager before you go on.</p>
    <button class="btn solid a-go" type="submit">Save and open</button>
    ${authPlainLine(AUTH.plain)}
  </form>`;
}

/* Four random words, joined by dashes (crypto.getRandomValues; the bias of % on 1,295 words is under one in 3 million). */
function passphrase() {
  const picks = crypto.getRandomValues(new Uint32Array(4));
  return [...picks].map(n => WORDS[n % WORDS.length]).join("-");
}

function wireSetup(form) {
  authClicks(form);
  const code = form.querySelector("#a-code"), pass = form.querySelector("#a-pass"), again = form.querySelector("#a-again"), go = form.querySelector(".a-go");
  authLength(pass);
  pass.addEventListener("input", () => { authSay(pass, ""); authLength(pass); document.getElementById("a-written").hidden = true; });
  again.addEventListener("input", () => authSay(again, ""));
  if (code) code.addEventListener("input", () => {             // K7QD3MZP -> K7QD-3MZP as it is typed
    const raw = code.value.toUpperCase().replace(/[^0-9A-Z]/g, "").slice(0, 8);
    const shown = raw.length > 4 ? raw.slice(0, 4) + "-" + raw.slice(4) : raw;
    if (code.value !== shown) code.value = shown;
    authSay(code, "");
  });
  form.querySelector("[data-suggest]").addEventListener("click", () => authFill(pass, again, passphrase(), document.getElementById("a-written")));
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (go.disabled) return;
    const problem = code && code.value.replace(/-/g, "").length !== 8 ? [code, "Type the 8 letters and numbers of the setup code."] : authNewProblem(pass, again);
    if (problem) { authSay(...problem); return problem[0].focus(); }
    authBusy(go, "Saving…");
    const answer = await authPost("/api/setup", {code: code ? code.value : "", password: pass.value});
    if (answer.ok) {
      try { sessionStorage.setItem("claritynet:welcome", "1"); } catch (err) { /* private mode */ }
      return location.reload();
    }
    authBusy(go);
    if (answer.status === 409) return show("signin", answer.error);       // someone else finished setup first
    const field = answer.field === "code" && code ? code : pass;
    if (answer.wait) return authWait(field, go, answer.wait, field === code ? "throttlecode" : "throttle");
    authSay(field, answer.error);
    field.focus();
  });
}

/* The "i" pills: their text in a small popover, on hover, focus or tap. A click or tap pins it (hover and focus came
   first, so the click must not close it again); a second click on the same pill closes it. */
let pinned = false;
function showTip(button, pin) {
  const text = TIPS[button.dataset.tip] || "";
  pop.textContent = text;
  button.setAttribute("aria-expanded", "true");
  const r = button.getBoundingClientRect(), w = pop.offsetWidth, h = pop.offsetHeight;
  pop.style.left = Math.max(8, Math.min(innerWidth - w - 8, r.left + r.width / 2 - w / 2)) + "px";
  pop.style.top = (r.top - h - 10 < 8 ? r.bottom + 10 : r.top - h - 10) + "px";
  pop.classList.add("show");
  pop.dataset.for = button.dataset.tip;
  pinned = !!pin;
}
function hideTip() {
  document.querySelectorAll(".info[aria-expanded=true]").forEach(b => b.setAttribute("aria-expanded", "false"));
  pop.classList.remove("show");
  pop.dataset.for = "";
  pinned = false;
}
document.addEventListener("click", event => {
  const button = event.target.closest(".info");
  if (!button) return hideTip();
  event.preventDefault();                                     // inside a label: don't tick the box
  if (pop.dataset.for === button.dataset.tip && pinned) hideTip(); else showTip(button, true);
});
document.addEventListener("mouseover", event => { const b = event.target.closest(".info"); if (b && !pinned && matchMedia("(hover: hover)").matches) showTip(b); });
document.addEventListener("mouseout", event => { if (event.target.closest(".info") && !pinned && matchMedia("(hover: hover)").matches) hideTip(); });
document.addEventListener("focusin", event => { if (event.target.matches(".info")) showTip(event.target); else hideTip(); });
document.addEventListener("keydown", event => { if (event.key === "Escape") hideTip(); });
addEventListener("scroll", hideTip, {passive: true});

/* Draw one card. `note`: a line under the title. The first field gets the focus. */
function show(kind, note) {
  box.innerHTML = kind === "setup" ? setupHTML() : signinHTML(note, AUTH.plain);
  document.title = (kind === "setup" ? "Set up" : "Sign in") + " · ClarityNet";
  const form = document.getElementById("a-form");
  if (kind === "setup") wireSetup(form); else wireSignin(form, () => location.reload());
  const first = form.querySelector("#a-code") || form.querySelector("#a-pass");
  if (matchMedia("(hover: hover)").matches) first.focus();    // phones: no keyboard popping up before a look at the page
}

show(AUTH.kind);
document.getElementById("a-year").textContent = new Date().getFullYear();
/* Back after signing out: never show a stale copy. */
addEventListener("pageshow", event => { if (event.persisted) location.reload(); });
