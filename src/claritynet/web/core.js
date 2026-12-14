/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
const SNAPSHOT = /*SNAPSHOT*/null;     // a saved report carries its results here
const NS = "http://www.w3.org/2000/svg";
const $ = id => document.getElementById(id);
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
/* A panel (Settings, "Who's this?") or a dialog covers the page. */
const panelOpen = () => !!document.querySelector(".scrim.open, dialog[open]");
/* The scrollbar gutter's width (0 with overlay scrollbars), for the scroll lock in base.css. Measured only while no
   panel is open: the lock takes the gutter away. */
function measureGutter() {
  if (panelOpen()) return;
  document.documentElement.style.setProperty("--gutter", Math.max(0, innerWidth - document.documentElement.getBoundingClientRect().width) + "px");
}
measureGutter();
addEventListener("resize", measureGutter);
const finePointer = matchMedia("(hover: hover)").matches;
const esc = v => String(v == null ? "" : v).replace(/[&<>"']/g, c => "&#" + c.charCodeAt(0) + ";");
const sleep = ms => new Promise(done => setTimeout(done, ms));
const keep = {
  get(name, fallback) { try { const v = localStorage.getItem("claritynet:" + name); return v === null ? fallback : v; } catch (err) { return fallback; } },
  set(name, value) { try { localStorage.setItem("claritynet:" + name, value); } catch (err) { /* private mode */ } },
};

/* ---------- icons ---------- */
const dot = (x, y) => `<circle cx="${x}" cy="${y}" r=".95" fill="currentColor" stroke="none"/>`;
const KINDS = {
  router:   ["Router", `<rect x="3" y="13.5" width="18" height="6.5" rx="2"/><path d="M12 13.5V11M8.6 8.2a4.8 4.8 0 0 1 6.8 0M6.2 5.8a8.2 8.2 0 0 1 11.6 0"/>${dot(6.8, 16.75)}${dot(9.8, 16.75)}`],
  computer: ["Computer", `<rect x="5" y="5" width="14" height="10" rx="1.5"/><path d="M2.8 18.5h18.4"/>`],
  phone:    ["Phone or tablet", `<rect x="7.5" y="3" width="9" height="18" rx="2.2"/><path d="M11 17.8h2"/>`],
  tv:       ["TV or streaming", `<rect x="3" y="5" width="18" height="11.5" rx="1.5"/><path d="M8.5 20h7M12 16.5V20"/>`],
  speaker:  ["Speaker", `<rect x="7" y="3" width="10" height="18" rx="2.2"/><circle cx="12" cy="14.3" r="2.7"/>${dot(12, 7.4)}`],
  printer:  ["Printer", `<path d="M7.5 9V4h9v5M7.5 16.5h-2A1.5 1.5 0 0 1 4 15v-4.5A1.5 1.5 0 0 1 5.5 9h13a1.5 1.5 0 0 1 1.5 1.5V15a1.5 1.5 0 0 1-1.5 1.5h-2M7.5 13.5h9V20h-9z"/>`],
  console:  ["Games console", `<rect x="2.5" y="7.5" width="19" height="9.5" rx="4.75"/><path d="M7.5 10.5V14M5.75 12.25h3.5"/>${dot(15.2, 13.4)}${dot(17.8, 11.2)}`],
  plug:     ["Smart home", `<path d="M9 3.5V8M15 3.5V8M6.5 8h11v3.2a5.5 5.5 0 0 1-11 0zM12 16.7V21"/>`],
  unknown:  ["Unknown type", `<circle cx="12" cy="12" r="8.2" stroke-dasharray="2.6 3.1"/>${dot(12, 12)}`],
};
const glyph = (body, size = 24, width = 1.5) => `<svg class="i" viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="${width}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
const kindIcon = kind => glyph((KINDS[kind] || KINDS.unknown)[1]);
const kindName = kind => (KINDS[kind] || KINDS.unknown)[0];
const I = {
  refresh: glyph(`<path d="M20 11.5a8 8 0 1 0-2.4 6.1"/><path d="M20.5 4.5v7h-7"/>`, 20, 1.8),
  bell:    glyph(`<path d="M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 1.5h-15zM10 20.5a2.2 2.2 0 0 0 4 0"/>`, 19, 1.7),
  belloff: glyph(`<path d="M6 16.5V11a6 6 0 0 1 9.2-5.1M18 11v5.5l1.5 1.5H8M10 20.5a2.2 2.2 0 0 0 4 0M4 4l16 16"/>`, 19, 1.7),
  down:    glyph(`<path d="M12 4v11M7 10.5l5 5 5-5M5 19.5h14"/>`, 19, 1.7),
  sun:     glyph(`<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"/>`, 19, 1.7),
  moon:    glyph(`<path d="M19.5 14.5A8 8 0 0 1 9.5 4.5a8 8 0 1 0 10 10z"/>`, 19, 1.7),
  auto:    glyph(`<circle cx="12" cy="12" r="8"/><path d="M12 4a8 8 0 0 1 0 16z" fill="currentColor"/>`, 19, 1.7),
  search:  glyph(`<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4 4"/>`, 18, 1.8),
  copy:    glyph(`<rect x="8.5" y="8.5" width="11" height="11" rx="2"/><path d="M15.5 8.5V6a1.5 1.5 0 0 0-1.5-1.5H6A1.5 1.5 0 0 0 4.5 6v8A1.5 1.5 0 0 0 6 15.5h2.5"/>`, 15, 1.8),
  ext:     glyph(`<path d="M14 4.5h5.5V10M19.5 4.5l-8 8M17 14v4.5a1 1 0 0 1-1 1H5.5a1 1 0 0 1-1-1V8a1 1 0 0 1 1-1H10"/>`, 15, 1.8),
  power:   glyph(`<path d="M12 3.5v8M7 6.5a7 7 0 1 0 10 0"/>`, 15, 1.8),
  trash:   glyph(`<path d="M4.5 7h15M9.5 7V4.5h5V7M6.5 7l1 12.5h9l1-12.5"/>`, 15, 1.8),
  check:   glyph(`<path d="M5 12.5l4.5 4.5L19 7.5"/>`, 16, 2),
  edit:    glyph(`<path d="M4 20h4l10.5-10.5a2.1 2.1 0 0 0-3-3L5 17v3zM13.5 7.5l3 3"/>`, 15, 1.8),
  sliders: glyph(`<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>`, 18, 1.8),
  gear:    glyph(`<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>`, 19, 1.6),
  close:   glyph(`<path d="M6 6l12 12M18 6L6 18"/>`, 18, 1.8),
  wifi:    glyph(`<path d="M2.5 9.2a13.5 13.5 0 0 1 19 0M5.6 12.6a9 9 0 0 1 12.8 0M8.8 15.9a4.6 4.6 0 0 1 6.4 0"/><circle cx="12" cy="19.2" r="1.3" fill="currentColor" stroke="none"/>`, 14, 1.9),
  cable:   glyph(`<path d="M4.5 9h15v8h-15zM8.5 9V6h7v3M7.5 17v3M10.5 17v3M13.5 17v3M16.5 17v3"/>`, 14, 1.9),
  star:    `<svg class="star" viewBox="-12 -12 24 24" aria-hidden="true"><path d="M0,-11 L2.6,-2.6 L11,0 L2.6,2.6 L0,11 L-2.6,2.6 L-11,0 L-2.6,-2.6 Z"/><circle r="2"/></svg>`,
  pulse:   glyph(`<path d="M3 12h4l2.5-6 4 12 2.5-6H21"/>`, 15, 1.8),
  bellSm:  glyph(`<path d="M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 1.5h-15zM10 20.5a2.2 2.2 0 0 0 4 0"/>`, 15, 1.8),
  bellOffSm: glyph(`<path d="M6 16.5V11a6 6 0 0 1 9.2-5.1M18 11v5.5l1.5 1.5H8M10 20.5a2.2 2.2 0 0 0 4 0M4 4l16 16"/>`, 15, 1.8),
  back:    glyph(`<path d="M14.5 5.5L8 12l6.5 6.5"/>`, 18, 1.8),
  door:    glyph(`<path d="M3.5 20.5h17M15 4.5h3v16M6 20.5V5l9-2v17.5"/><circle cx="12.4" cy="12" r="1.1" fill="currentColor" stroke="none"/>`, 15, 1.8),   // a door left ajar
  dooroff: glyph(`<path d="M3.5 20.5h17M15 4.5h3v16M6 20.5V5l9-2v17.5M3.5 3.5l17 17"/>`, 15, 1.8),
  next:    glyph(`<path d="M9.5 6.5L15 12l-5.5 5.5"/>`, 15, 1.9),
  chev:    glyph(`<path d="M6 9.5l6 6 6-6"/>`, 18, 1.8),
  eye:     glyph(`<path d="M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/>`, 18, 1.8),
  globe:   glyph(`<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.6 2.8 2.6 14.2 0 17M12 3.5c-2.6 2.8-2.6 14.2 0 17"/>`, 15, 1.7),
  arrowUp: glyph(`<path d="M12 19V6M6.5 11.5L12 6l5.5 5.5"/>`, 18, 1.9),
  download: glyph(`<path d="M12 4v11M7 10.5l5 5 5-5M5 19.5h14"/>`, 18, 1.8),
  shield:  glyph(`<path d="M12 3.5l7 2.8v5.2c0 4.3-2.9 7.6-7 9-4.1-1.4-7-4.7-7-9V6.3z"/>`, 15, 1.8),
  alert:   glyph(`<path d="M12 4l9 15.5H3z"/><path d="M12 10v4"/><circle cx="12" cy="16.8" r=".9" fill="currentColor" stroke="none"/>`, 18, 1.8),
  code:    glyph(`<path d="M8.5 7.5L4 12l4.5 4.5M15.5 7.5L20 12l-4.5 4.5M13.5 5l-3 14"/>`, 18, 1.8),
  gauge:   glyph(`<path d="M4 17a8 8 0 1 1 16 0"/><path d="M12 17l3.5-5"/><circle cx="12" cy="17" r="1.2" fill="currentColor" stroke="none"/>`, 15, 1.8),
  flag:    glyph(`<path d="M6 20.5V4M6 4.5h11.5l-2.3 4.25 2.3 4.25H6"/>`, 15, 1.8),
  share:   glyph(`<path d="M12 3.5v11M8.5 7l3.5-3.5L15.5 7M9 10H7a1 1 0 0 0-1 1v8.5a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1V11a1 1 0 0 0-1-1h-2"/>`, 15, 1.8),
  dots:    glyph(`<circle cx="12" cy="5.5" r="1.4"/><circle cx="12" cy="12" r="1.4"/><circle cx="12" cy="18.5" r="1.4"/>`, 15, 1.4),
  find:    glyph(`<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12l6-6"/><circle cx="12" cy="12" r="1.2" fill="currentColor" stroke="none"/>`, 17, 1.8),
  book:    glyph(`<path d="M12 6.8C10.4 5.4 8.2 4.8 4 4.8v13c4.2 0 6.4.6 8 2 1.6-1.4 3.8-2 8-2v-13c-4.2 0-6.4.6-8 2zM12 6.8v13"/>`, 17, 1.7),
  bug:     glyph(`<rect x="7.5" y="8.5" width="9" height="11.5" rx="4.5"/><path d="M9.6 8.6a2.4 2.4 0 0 1 4.8 0M12 12v8M7.5 13.5H4M20 13.5h-3.5M7.9 10.4 5.2 8.6M16.1 10.4l2.7-1.8M7.9 17.2l-2.7 2M16.1 17.2l2.7 2"/>`, 17, 1.7),
  bulb:    glyph(`<path d="M9.5 18h5M10.5 21h3M12 3.5a6 6 0 0 0-3.5 10.9c.5.4.8.9.8 1.5V18h5.4v-2.1c0-.6.3-1.1.8-1.5A6 6 0 0 0 12 3.5z"/>`, 17, 1.7),
  starO:   glyph(`<path d="M12 3.6l2.6 5.3 5.8.8-4.2 4.1 1 5.8L12 16.9l-5.2 2.7 1-5.8-4.2-4.1 5.8-.8z"/>`, 20, 1.6),   // GitHub's star: five points
};

/* ---------- the explanations behind each "i" ---------- */
const TIPS = {
  ...SIGN_TIPS,
  net: () => {
    const n = (S && S.network) || {};
    return [n.cidr && `Range: ${n.cidr}`, n.self && `This computer: ${n.self}`, n.gateway && `Router: ${n.gateway}${n.router ? ` (${n.router})` : ""}`, n.hosts && `Addresses checked: ${n.hosts}`,
            n.trimmed && "The network is bigger than one scan, so only the addresses closest to this computer were checked. Use --subnet to pick another range."]
      .filter(Boolean).join("\n");
  },
  radar: () => radarHub === "router"
    ? ["Your router is in the middle.", "A closer dot answered faster after the router. ClarityNet uses its answer time minus this computer's time to the router.",
       "- An estimate, not distance or signal strength", "- Mesh points and extra switches don't show", "- The line at the top is the way to the internet"]
    : "This computer is in the middle. A closer dot answered faster. It is not distance or signal strength.",
  networks: "Every network this computer joined, known by its router, so two with the same addresses stay apart. Open one to see its devices. The bell turns its alerts on or off.",
  newnet: "ClarityNet keeps each network apart, known by its router. This network's devices, history and alerts stay with it. Choose if it may send alerts.",
  newnets: "What happens when this computer joins a network for the first time. Ask: a notice asks you. On: that network sends alerts. Off: it stays quiet. You can change each network later.",
  netbells: "A network with its bell on sends alerts: a new device joined, or a device you watch joined or left. A network you only visit, like a cafe, can stay quiet.",
  portchecks: ["Port checks find what each device offers, like a web page, file sharing or printing.", "- A few common ports, checked slowly",
               "- Security software on other devices may still see this as a scan", "They are off on networks you only visit. Turn them on for networks you trust, like your home."],
  services: ["What this device offers, found by a port check.", "- With Port checks on (Settings > Networks), devices are checked once a day",
             "- Check services checks this one device now, in about 20 seconds", "- A web page you can open is a link"],
  uptime: ["How much of the time this device answered while ClarityNet was watching.", "- Time ClarityNet was off counts as no data",
           "- A gap shorter than Gone after (Settings > Scanning) is not an outage", "- Needs background scans"],
  upcard: "Devices you marked Important, with how much of the last 7 days they were online. Green: online. Red: offline. Grey: no data.",
  moreports: "Checks about 100 common ports, slowly, so the device doesn't think it is under attack. Takes about 2 minutes. Only check devices you own.",
  netquiet: "Turns alerts off for every network this computer is not on now. Scans and history go on as before.",
  netold: "Deletes networks not seen in the last 30 days, with their devices, names and history. The network you are on now stays.",
  viewing: "This computer is not on this network now. You see what ClarityNet saved when it was there. Scans still run on the network you are on.",
  quiet: "Connected, but did not answer this time. Phones do this to save battery.",
  missing: "Not seen in the last scan. Phones often sleep, so ClarityNet waits a little before it counts a device as gone.",
  gone: () => "How long a device must be missing before it counts as gone. Longer means fewer 'left' and 'back' events from sleeping phones."
    + (S && S.settings && S.settings.every * 2 > goneMin() * 60 ? ` With scans every ${S.settings.every / 60} min, it waits for two missed scans (${S.settings.every / 30} min).` : ""),
  away: () => ["Seen before, but not found in this scan.", `- Listed for ${keepDays()} ${plural(keepDays(), "day", "days")} (Settings > Data and backup), or until you forget it`,
               "- Short visits by devices nobody named are removed a day after they leave"],
  keep: "How long devices that left stay in the list. Short visits by unnamed devices, like guests in a cafe, are removed after a day. Devices you named or set up are always kept.",
  views: "Devices, Insights and Activity. Keys 1, 2 and 3 switch between them.",
  new: "First seen after your first scan. Opening or naming it clears New. Mark it as known once you recognise it.",
  unknown: "This device is not marked as known yet.",
  noname: "These devices gave no name. Phones often hide theirs. Give each one a name, or use Find a device to see which is which.",
  trend: "Answer time over the last scans. Low is fast. Marks at the bottom are scans with no answer.",
  makers: "Shows who made each device. One download of about 1.4 MB from the Nmap project on GitHub.",
  private: "The device uses a random (private) address on your network, so its maker is hidden. Phones do this by default.",
  name: "The name is saved only on this computer, and matched by the hardware address.",
  known: "Known devices are ones you recognise. Everything else shows under Unknown.",
  answer: "Ping: answered a ping.\nPort: ignored the ping, but answered a connection attempt.\nName: answered only a name question.\nNone: known only from the network's address list. Away devices also show None.",
  system: "A rough guess, based on the time-to-live (TTL) value of the reply.",
  system_said: "What the device told the network when it joined.",
  wake: "Sends a Wake-on-LAN signal. Works for wired computers that have it turned on.",
  router: "Your router's own page. It usually lists the names of all devices, even phones that hide them here.",
  alone: "Nothing else answered. On a guest network, the router often hides devices from each other.",
  activity: () => ["Devices joining, coming back and going away, newest first.", "- Shown as the scans see them", "- Visitors that join and leave close together are one line",
                   `- Kept ${Math.max(8, keepDays())} days (Settings > Data and backup)`],
  fold: "Devices nobody named, grouped or marked as known, that join and leave close together. Open the line to see each one.",
  watch: "Alerts you when this device joins or leaves the network, on this page and wherever alerts go (Settings > Alerts). With Background scan on, this works even when the page is closed.",
  note: "Your own note, for example where the device is. Saved on this computer only.",
  insights: "Built from ClarityNet's scans, for this network only. Turn on Background scan in Settings > Scanning to keep the charts full, even with this page closed.",
  watched: "ClarityNet sees a network only while this computer is on it. Time away is left out of the averages and shows hatched in the chart.",
  presence: "When the device was online, from ClarityNet's scans. A gap means it was missing longer than Gone after (Settings > Scanning), or ClarityNet was not scanning.",
  ping: "Checks the device three times, right now. Each box is one try and how long the answer took. A shorter bar is faster. \"port\" means it ignored the ping but answered on a network port.",
  group: "Put devices in groups, like rooms or people. Then filter the list by group.",
  ssh: "The command to log in to this device from a terminal. The button copies it.",
  link: "Only the router knows how each device connects. ClarityNet detects it for this computer and guesses it for the others. You can set it in Your settings. Icons show only when your network has both Wi-Fi and cable.",
  keepwatch: () => "Scans every 5 minutes in the background" + (S && S.startup != null ? " and starts ClarityNet quietly when you sign in" : "")
    + ". Alerts, online history and insights then keep working with this page closed. Change it any time in Settings > Scanning.",
  background: "Keeps scanning while ClarityNet runs, even with this page closed. Needed for online history, insights and alerts.",
  internet: ["Online or Offline comes from your computer's own internet check. Nothing extra is sent.",
             "When on, ClarityNet also pings one address with each scan, to show how fast the internet answers.",
             "- That company (Cloudflare or Google) then sees your public IP address", "- Nothing else leaves this computer"],
  alerts: "Desktop notifications on this computer, for the events you choose under Notify me when.",
  channels: "Channels are where ClarityNet sends alerts: a phone app, a chat, email or a webhook. Choose what they send under Notify me when.",
  gotify: "1. In Gotify, open Apps and choose Create application.\n2. Copy its token.\n3. Type your Gotify address, like http://192.168.1.20:8080, and paste the token here.",
  pushover: "1. Sign in at pushover.net and copy Your User Key.\n2. Choose Create an Application, name it ClarityNet, and copy its API token.\n3. Paste both here. The Pushover app on your phone shows the alerts.",
  telegram: ["Make a bot, then find your chat ID.", "1. In Telegram, open @BotFather, send /newbot and copy the token it gives.", "2. Open your new bot and send it any message.",
             "3. Open `api.telegram.org/bot<token>/getUpdates` in a browser. Copy the number after `\"chat\":{\"id\":`", "4. For a group, add the bot to the group first. Its ID starts with -100."],
  discord: "1. In Discord, open the channel's settings (the gear).\n2. Choose Integrations, then Webhooks, then New Webhook.\n3. Choose Copy Webhook URL and paste it here.",
  slack: "1. Open api.slack.com/apps and choose Create New App, then From scratch.\n2. Open Incoming Webhooks and turn them on.\n3. Choose Add New Webhook, pick the channel, and paste the address here.",
  teams: "1. In Teams, open the channel, choose More options (...), then Workflows.\n2. Pick the template \"Post to a channel when a webhook request is received\".\n3. Finish the steps and paste the address it shows here.",
  email: ["Use your mail provider's SMTP server.", "1. Server: like smtp.gmail.com or smtp.office365.com.", "2. Choose STARTTLS (port 587) or SSL (port 465).",
          "3. User: usually your email address.", "4. Gmail and Outlook need an app password. Make one in your account's security settings."],
  emailsec: ["How the connection to the mail server is kept private.", "- STARTTLS (port 587) and SSL (port 465) encrypt it and check the server's certificate",
             "- None sends everything without encryption, also the password. Use it only for a mail server on your own network"],
  channelprio: "How your phone shows the alert. High may sound even in quiet mode, depending on the phone.",
  send: "All alerts: every event you chose under Notify me when. Only important: important devices that go offline, the internet and scan problems. Use it for a channel that should stay quiet.",
  rules: "Each switch decides whether that event sends an alert. Device alerts come only from networks whose alerts are on.",
  rulenew: "A device this network has never seen joins. Everything one scan finds comes in one message.",
  rulewatch: "A device you watch joins or leaves the network. Turn on Alert when it joins or leaves in a device's details.",
  ruleimportant: "For devices that should always be on, like a NAS, camera or printer. Phones sleep often, so they are not good choices. "
    + "Mark a device Important in its details and choose how long it may be offline.",
  ruleinternet: "The internet check gets no answer twice in a row, and again when it answers. Channels at home get this alert at once. "
    + "Channels on the internet (like ntfy.sh) get it only when the internet is back.",
  rulescans: "3 scans in a row fail, for example when the network is gone, and again when a scan works.",
  ruleaddress: "A device you marked as known shows up with a new IP address. Useful for printers and servers that should keep theirs.",
  rulesignin: "Someone signs in from a device and address that did not sign in during the last 90 days. The alert opens your signed-in devices, where you can sign it out.",
  ruleupdate: "A new ClarityNet version is out. A version that fixes a security problem always sends an alert.",
  important: "An alert when this device is offline longer than the time you choose, and again when it is back. "
    + "For devices that should always be on, like a NAS, camera or printer. Phones sleep often, so they are not good choices.",
  ntfy: ["ClarityNet makes the topic for you. Keep its long random name, because anyone who knows it can read the alerts.", "1. Install the free ntfy app on your phone (App Store or Google Play).",
         "2. Scan the QR code below with the phone's camera to subscribe.", "3. Choose Send a test.", "To use your own ntfy server, change Server to its address."],
  ntfytopic: "Anyone who knows the topic name can read its alerts, so keep the long random name.",
  ntfyserver: "Keep ntfy.sh, the free public server. Change it only when you run your own ntfy server, like https://ntfy.example.com.",
  ntfytoken: ["Needed only for a protected topic, on your own ntfy server with sign-in or a reserved topic on ntfy.sh.",
              "Make a token in ntfy under Account > Access tokens, or with `ntfy token add` on your server. It starts with tk_."],
  ntfyprio: "How your phone shows the alert. Normal suits most people. High and Max may sound and vibrate even in quiet mode, depending on the phone.",
  webhook: "ClarityNet sends a short JSON message to this address for each alert. Add a secret to let the receiver check it came from ClarityNet.",
  whsecret: ["With a secret, each message carries `X-ClarityNet-Signature: sha256=` and an HMAC of the message.", "The receiver makes the same HMAC and compares them. See Check a webhook signature in the API guide."],
  quiethours: "No alerts are sent in this time. When it ends, you get one message with what happened.",
  quietbreak: "Alerts about new devices are still sent in quiet hours, so you know about unknown devices at once.",
  summary: "One message a day with devices seen, new devices, outages and internet downtime.",
  alertlimit: "Each channel gets at most 10 alerts an hour, so your phone does not get too many. The rest stay in Activity.",
  alertactions: ["Works when your phone can reach the dashboard (at home, or over a VPN).", "- One new device: Open, and It's mine to mark it as known",
                 "- Several new devices: Open shows them all", "Each button works once, within a day."],
  alertlink: "Alerts link here. Use an address your phone can open. Leave it empty to use the first address ClarityNet shows.",
  startup: "Starts ClarityNet quietly when you sign in to this computer, without opening the page. To see the page, start ClarityNet again. It opens the page of the copy that is already running.",
  envvars: "Some settings were given as environment variables when ClarityNet started. Change them in the place that starts ClarityNet, like your Docker Compose file, the service settings or the add-on's Configuration tab.",
  server: "Server mode: ClarityNet runs on this computer 24/7, and you open it from other devices. Features that open things on this computer's own screen are hidden.",
  servermode: () => ["Server mode runs ClarityNet 24/7. It starts each time the computer starts.", "- Open it from any device at home, or through a VPN",
                     "- A password, with 2FA if you want it", "- Family view and integrations",
                     ...(S && S.platform === "Windows" ? ["- A small icon in the notification area opens it on this computer"] : [])],
  trayicon: ["A small ClarityNet icon next to the clock, while you are signed in to Windows on this computer.", "- Click it to open ClarityNet",
             "- Hide this icon: hides only the icon, and ClarityNet keeps running", "- Stop ClarityNet: it stops until Windows restarts",
             "Turn this on again here to show the icon at your next sign-in."],
  addresses: "Open one of these on any phone, tablet or computer at home. Away from home, use a VPN like Tailscale or WireGuard.",
  security: "Who can open this dashboard, and how. A new password signs out every other device.",
  hapassword: "Inside Home Assistant you need no ClarityNet password. ClarityNet's own address (the port, for phones and other computers) asks for one. Set it here to use that address.",
  viewer: "You can look, but not change anything. Ask the owner for changes.",
  family: ["A second password for your family.", "- They see every device, its history and Insights, and can use Ping now",
           "- They can't rename, forget, scan or change settings", "Your own password still gives full access."],
  familyshare: "Family members open this address on their phone or computer at home and sign in with the family password. A new family password signs them out.",
  twostep: ["Two-step verification (2FA): after your password, a 6-digit code from an app on your phone.", "- Like Google Authenticator or Microsoft Authenticator",
            "- A leaked password alone is then not enough", "- Keep the time on the server and on your phone correct, or the codes won't match", "Family view stays password only."],
  twokey: "If you cannot scan the code, choose to enter a key in your app. Type this key and choose Time based. Spaces do not matter.",
  recovery: "Each recovery code signs you in once, in place of a code from your app. Keep them safe. If you run out, turn two-step verification off and on again to get 10 new codes.",
  sessions: "Each phone or browser that is signed in. Sign out any you don't know.",
  securitylog: "Sign-ins and security changes from the last 90 days. If you see one you don't know, change your password.",
  apps: ["Connect ClarityNet to other apps.", "- Home Assistant (MQTT)", "- Prometheus and Grafana (metrics)", "- Your own scripts (the API, with access tokens you can remove)",
         "Webhooks are alert channels, in Settings > Alerts."],
  tokens: "Let scripts and apps use the ClarityNet API without your password. Each one gets its own token. Remove a token to stop that app.",
  webhooks: "Send each alert as a short JSON message to your own address, for example n8n, Node-RED or Home Assistant. Webhooks are alert channels, so add and change them in Settings > Alerts.",
  tokenrights: ["What the token may do.", "- Read only: read devices and events", "- Read and change: also scan, rename devices and change settings",
                "A token can never change the password, see sign-ins or make tokens."],
  tokenhow: "For example: curl -H \"Authorization: Bearer cn_...\" http://<server>:8765/api/v1/devices. The API guide (docs/api.md) has more.",
  again: "A new token, a family password and two-step verification give someone access, so ClarityNet asks for your password first. Then nobody can make these changes on a device that you left signed in.",
  forgot: "Run this on the server: claritynet --set-password. In Docker, run docker exec -it claritynet claritynet --set-password. For the Linux service, run sudo claritynet --set-password. Every device is then signed out.",
  serverstop: "ClarityNet saves your data, then stops. Other devices cannot open it until it starts again. Windows starts it again when the computer restarts.",
  reset: "Deletes every saved device, name, group, note and all history. Settings stay.",
  backup: "A file with your networks, device names, groups and notes. Load it on another ClarityNet to keep them. Passwords and alert secrets are never in it.",
  restore: ["Load a backup file, for example from your old laptop. You see what is in it first.", "- Add to what's here: names, groups and notes from the backup fill in only empty ones, and the history is joined",
            "- Replace everything: the backup's list takes the place of this one"],
  metrics: "Lets Prometheus read device counts and response times, for example to show them in Grafana. Needs a read-only access token.",
  mqtt: ["Shows the devices you watch (Alert when it joins or leaves) in Home Assistant as home or away.", "- Also counts of devices online and new devices",
         "- Needs an MQTT broker, like the Mosquitto add-on", "- A device shows as away after the Gone after time", "- Turning it off removes them from Home Assistant",
         "A phone with a private Wi-Fi address may come back as a new device. To stop this, turn off the private address for your home Wi-Fi on the phone."],
  mqtthow: ["Connect to Home Assistant's MQTT broker.", "1. In Home Assistant, install the Mosquitto broker add-on, then add the MQTT integration.",
            "2. Make a Home Assistant user for ClarityNet (Settings > People).", "3. Broker: your Home Assistant's address. In the ClarityNet add-on, type localhost.",
            "4. Type that user and its password, then Test connection."],
  mqtttls: "TLS encrypts the connection and checks the broker's certificate. Brokers use port 8883 for it. Plain is fine on your home network.",
  mqttprefix: "Where Home Assistant looks for new devices. Keep homeassistant unless you changed it in Home Assistant's MQTT settings.",
  feedback: ["Report a bug opens the form on GitHub with your ClarityNet version, how you installed it and your system filled in.",
             "Nothing about your devices or your network is sent.", "You need a GitHub account to send a report or an idea.",
             "For a security problem, do not use a public form. Report it in private."],
  homescreen: "Over plain HTTP your phone makes a shortcut. Over HTTPS it can install ClarityNet as an app.",
  restoresettings: "Also restore the backup's settings, like scan times, alert rules and quiet hours. Alert channels, passwords and sign-ins are never in a backup, so set them again here.",
  keys: () => "<kbd>1</kbd><kbd>2</kbd><kbd>3</kbd>Devices, Insights, Activity\n<kbd>/</kbd>Search\n"
    + (readOnly() ? "" : "<kbd>R</kbd>Scan now\n<kbd>N</kbd>Name devices\n<kbd>F</kbd>Find a device\n") + (SNAPSHOT ? "" : "<kbd>,</kbd>Settings\n") + "<kbd>Esc</kbd>Close or clear",
  autoupdate: () => [...(S && S.update && S.update.server
    ? ["On: a new version installs at night, from 2 to 5 am server time.", "- When no page was open for 10 minutes and no scan runs", "- A security fix doesn't wait for the night"]
    : ["On: a new version installs while this page is closed.", "- When no page was open for 10 minutes and no scan runs", "- If the page is never closed, it asks first, with a 60-second countdown"]),
    "- A normal version waits one to two days, so a rare bad one can be stopped first", "Off: it tells you and waits.",
    "It checks GitHub once a day, with no device names and no ID. `--no-update-check` stops this."],
  updatecmd: () => `This copy was installed by ${(S && S.update && S.update.tool) || "a tool"}, which keeps its own programs up to date. Run this command to update it.`,
  updatedocker: "A Docker container doesn't change itself. Pull the new image and start the container again. Your data in the volume is kept.",
  updateservice: "The service can't change its own program files, so a small helper run by the system installs the update, then starts the service again.",
  updatesafe: "Every update is signed by LucidaraSoft. ClarityNet checks the signature, the size and the checksum before it installs anything, and deletes a file that doesn't pass.",
  updateneeded: "LucidaraSoft marks a version important or a security fix when it fixes something you shouldn't wait for. These can be postponed, not skipped.",
  updating: "ClarityNet saves your data, installs the new version and starts again. It takes a few seconds.",
  limiteddata: ["For networks where data costs money: mobile data, a phone hotspot or a capped plan.", "- Updates are not downloaded automatically",
                "- It still checks for them, which uses about 2 KB", "- ClarityNet also follows your system when it says the connection is limited"],
  about: () => SNAPSHOT ? "A saved report. Run ClarityNet to scan again."
    : S && S.server ? "Results stay on the server. ClarityNet keeps running there 24/7, with or without this page open."
    : "Results stay on this computer. ClarityNet keeps running after you close this page. To stop it, use Quit ClarityNet in Settings.",
};
const info = key => `<button class="info" type="button" data-tip="${key}" aria-label="More information" aria-expanded="false">i</button>`;
const fillInfo = root => root.querySelectorAll("span[data-info]").forEach(el => { el.outerHTML = info(el.dataset.info); });

/* ---------- state ---------- */
const scope = $("scope"), sweep = $("sweep"), tip = $("tip"), rows = $("rows"), pop = $("pop");
const arms = new Map();                // key -> {el, spoke, node, upright, ring, size, angle, r, on}
const open = new Set();                // keys of rows showing their details
const announced = new Set();           // keys already announced as new on this page
let hub = null, S = null, shownAt = null;
let polling = false, wasScanning = false, stopped = false, starting = false, watched = false, doneAt = 0;
let deferred = false;                  // a redraw waits while someone types in a row
let locked = false;                    // server mode: the session ended and the sign-in card covers the page
const cfg = () => (S && S.settings) || {every: 0, notify: false};      // background scans and desktop alerts live on the scanner
/* Family view (server mode): a family session can look and use "Ping now", nothing else (the server says 403 to the rest).
   readOnly: nothing on the page changes anything, as in a saved report. SNAPSHOT alone still means "no server at all". */
const viewer = () => !!(S && S.role === "viewer");
const readOnly = () => !!SNAPSHOT || viewer();
const alertsAny = () => (!!cfg().notify && !(S && S.server)) || !!(S && S.alerts && S.alerts.channels.length);   // desktop notices or a channel
/* What a toast adds when an alert would reach nobody yet: there is nowhere to send it, or its rule (Notify me when) is off. */
const alertHint = rule => !alertsAny() ? (S.server ? ". Add a channel for alerts in Settings > Alerts" : ". Turn on alerts in Settings > Alerts")
  : S.alerts && S.alerts.rules && S.alerts.rules[rule] === false ? ". Its alert is off in Settings > Alerts" : "";
let theme = keep.get("theme", "auto");
let filter = "all", query = "", order = keep.get("sort", "status"), groupSel = "";
let mixedLinks = false;                // show Wi-Fi / cable icons only when the network has both
const linkName = link => link === "wifi" ? "Wi-Fi" : link === "cable" ? "Cable" : "Unknown";
const linkTitle = d => linkName(d.link) + (d.link_user || d.self ? "" : " (a guess)");

/* ---------- talking to the scanner ---------- */
/* Every state carries a tag. A poll sends the tag of the state it has; when nothing changed the
   scanner answers 204 with no body, so the page has nothing to parse or redraw. Returns null then. */
let stateTag = "";
let viewNet = "";                      // the id of another network the page shows (empty: the one this computer is on)
async function api(path, method, data) {
  const headers = {"X-ClarityNet": "1"};
  if (path === "/api/state" && S && stateTag) headers["X-ClarityNet-Have"] = stateTag;
  if (viewNet) headers["X-ClarityNet-Net"] = viewNet;
  if (data !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(BASE + path, {method: method || "GET", headers, cache: "no-store", body: data === undefined ? undefined : JSON.stringify(data)});
  if (res.status === 204) return null;
  if (res.status === 401 && !SNAPSHOT) {
    signedOut();
    throw Object.assign(new Error("Sign in first."), {fromScanner: true});
  }
  const body = await res.json();
  if (!res.ok) throw Object.assign(new Error(body.error || "Request failed"), {fromScanner: true});
  stateTag = res.headers.get("X-ClarityNet-Tag") || stateTag;
  return body;
}

const watchingCheck = () => !document.hidden && (S.devices || []).some(d => d.checking && open.has(d.key));
const updateBusy = () => !document.hidden && !!S.update && ["downloading", "verifying", "installing"].includes(S.update.status);
async function poll() {
  if (polling || locked) return;
  polling = true;
  try {
    do {
      const next = await api("/api/state");
      if (next) draw(next);
      if (S.scanning) await sleep(400);
      else if (updateBusy()) await sleep(500);           // an update downloads: show its progress
      else if (watchingCheck()) await sleep(1000);       // an open device's port check: show its progress
    } while ((S.scanning && !document.hidden) || updateBusy() || watchingCheck());   // hidden: back on the tab polls again
  } catch (err) { halted(); }
  polling = false;
}

async function scan() {
  if (readOnly() || stopped || starting || (S && S.scanning)) return;
  starting = true;
  try { draw(await api("/api/scan", "POST")); poll(); } catch (err) { halted(); }
  starting = false;
}

function halted() {
  if (locked) return;                  // signed out: not stopped
  lostDuringUpdate();                  // an update restarts the program: the page waits for it, quietly
  if (S) S.scanning = false;
  stateTag = "";                       // the next answer is drawn in full, so the page comes back to life
  wasScanning = false;
  stopped = true;
  scope.classList.remove("busy");
  scope.classList.add("off");
  bar();
}

/* Server mode: the session ended (signed out on another tab, or too old). The sign-in card covers the page in
   place and polling pauses; nothing under it can be reached. Signed in again, the page goes on where it was:
   the same view, the same open device. */
function signedOut() {
  if (locked) return;
  locked = true;
  const page = settingsOpen && !flat() ? curPath() : null;        // Settings opens there again once signed in
  closeSettings();
  closeMenu();
  closeWho();
  hideTip();
  document.querySelectorAll("dialog[open]").forEach(dialog => dialog.close());
  const wrap = document.querySelector(".wrap"), layer = document.createElement("div");
  layer.className = "auth-layer";
  layer.innerHTML = `<div class="a-wrap">${signinHTML("Your session ended. Sign in to go on.", authPlainHere())}</div>`;
  document.body.appendChild(layer);
  document.body.classList.add("locked");
  wrap.inert = true;
  wireSignin(layer.querySelector("form"), () => {
    layer.remove();
    document.body.classList.remove("locked");
    wrap.inert = false;
    locked = false;
    stateTag = "";                     // the next answer is drawn in full
    if (page !== null) linkedSettings = page;
    poll();
    toast("Signed in", I.check);
  });
  if (finePointer) layer.querySelector("#a-pass").focus();
}

/* Send a change (name, type, known, forget, wake, settings), then redraw with the answer. */
async function change(path, data, done) {
  try {
    S = await api(path, "POST", data);
    render(true);
    bar();
    if (done) toast(done);
  } catch (err) {
    if (err.fromScanner) toast(err.message); else { halted(); toast("The scanner has stopped"); }
  }
}

/* ---------- small helpers ---------- */
const clock = at => new Date(at * 1000).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"});
const day = at => new Date(at * 1000).toLocaleDateString([], {day: "numeric", month: "short"});
const when = at => !at ? "Unknown" : new Date(at * 1000).toDateString() === new Date().toDateString() ? "Today " + clock(at) : day(at) + ", " + clock(at);
/* To the second, for records: "Today 07:54:12 PM", or the full date and time. */
const clockS = at => new Date(at * 1000).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", second: "2-digit"});
const whenS = at => !at ? "Unknown" : new Date(at * 1000).toDateString() === new Date().toDateString() ? "Today " + clockS(at) : day(at) + ", " + clockS(at);
const stamp = at => new Date(at * 1000).toLocaleString([], {weekday: "short", day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit"});
const took = ms => ms < 1 ? "<1 ms" : Math.round(ms) + " ms";
const ago = at => {
  const s = Math.max(0, Date.now() / 1000 - at);
  return s < 90 ? "just now" : s < 5400 ? Math.round(s / 60) + " min ago" : s < 129600 ? Math.round(s / 3600) + " h ago" : Math.round(s / 86400) + " d ago";
};
const ipNum = ip => (ip || "0.0.0.0").split(".").reduce((sum, part) => sum * 256 + (+part || 0), 0);
const plural = (n, one, many) => n === 1 ? one : many;
/* A filter that is on, as a chip with a button to take it off. */
const chip = (text, key) => `<span class="chip">${esc(text)}<button type="button" data-chip="${key}" aria-label="Remove ${esc(text)}">${I.close}</button></span>`;
/* Counts in tight places: 1.2k, 12k. */
const short = n => n < 1000 ? String(n) : (n / 1000).toFixed(n < 9950 ? 1 : 0).replace(/\.0$/, "") + "k";
const keepDays = () => (S && S.settings && S.settings.keep) || 30;
const goneMin = () => (S && S.settings && S.settings.gone) || 10;

/* The device with this key in the current state (a Map, rebuilt when a new state arrives). */
let byKeyOf = null, byKey = new Map();
function device(key) {
  if (byKeyOf !== S) { byKeyOf = S; byKey = new Map((S ? S.devices || [] : []).map(d => [d.key, d])); }
  return byKey.get(key);
}

/* Set text only when it changed: the once-a-second status would otherwise relayout every tick. */
function setText(el, text) {
  if (el.textContent !== text) el.textContent = text;
}

/* Set markup only when it changed, so hover, focus and open menus survive a refresh. */
function setHTML(el, html) {
  if (el._html !== html) keepFocus(el, () => { el._html = html; el.innerHTML = html; });
}

/* A button used from the keyboard is often redrawn by its own click. Put the focus back on the new copy
   of it, so the focus ring stays and Tab goes on from the same place, like after a mouse click. */
function keepFocus(box, redraw) {
  const was = document.activeElement;
  if (!was || was === document.body || !box.contains(was)) return redraw();
  const attrs = [...was.attributes].filter(a => a.name === "id" || (a.name.startsWith("data-") && a.name !== "data-sure"));
  const sel = was.tagName.toLowerCase() + (was.classList[0] ? "." + CSS.escape(was.classList[0]) : "")
    + attrs.map(a => `[${a.name}="${CSS.escape(a.value)}"]`).join("");
  const at = [...box.querySelectorAll(sel)].indexOf(was);
  redraw();
  if (was.isConnected || (document.activeElement && document.activeElement !== document.body)) return;
  const all = box.querySelectorAll(sel), next = all[at] || all[0];
  if (next) next.focus({preventScroll: true});
}

/* Bring `el` in line with `to` by changing only what differs: a switch then slides, a pressed button fades
   and focus stays, where a swapped copy would jump to its new state. A node of another kind is swapped. */
function morph(el, to) {
  if (el.nodeType !== to.nodeType || el.nodeName !== to.nodeName) return el.replaceWith(to);
  if (el.nodeType !== 1) { if (el.nodeValue !== to.nodeValue) el.nodeValue = to.nodeValue; return; }
  for (const a of [...el.attributes]) if (!to.hasAttribute(a.name)) el.removeAttribute(a.name);
  for (const a of [...to.attributes]) if (el.getAttribute(a.name) !== a.value) el.setAttribute(a.name, a.value);
  const want = [...to.childNodes];
  [...el.childNodes].slice(want.length).forEach(node => node.remove());
  want.forEach((node, i) => el.childNodes[i] ? morph(el.childNodes[i], node) : el.appendChild(node));
}

/* setHTML that changes only what differs (morph). For panels of controls the person clicks: Settings, network rows.
   Not for boxes holding other setHTML boxes: their saved markup would go stale. */
function morphHTML(el, html) {
  if (el._html === html) return;
  const to = el.cloneNode(false);
  to.innerHTML = html;
  el._html = html;
  morph(el, to);
}

/* Update a keyed list in place: unchanged items stay, changed ones are swapped (with `gentle`, morphed), new ones
   added, gone ones removed. */
function patchList(box, items, gentle) { keepFocus(box, () => patchItems(box, items, gentle)); }
function patchItems(box, items, gentle) {
  const old = new Map();
  for (const el of [...box.children]) { if (el.dataset && el.dataset.key) old.set(el.dataset.key, el); else el.remove(); }
  let prev = null;
  for (const {key, html} of items) {
    let el = old.get(key);
    if (!el || el._html !== html) {
      const tpl = document.createElement("template");
      tpl.innerHTML = html.trim();
      const fresh = tpl.content.firstElementChild;
      fresh._html = html;
      if (el && gentle) { morph(el, fresh); el._html = html; }
      else { if (el) el.replaceWith(fresh); el = fresh; }
    }
    old.delete(key);
    const want = prev ? prev.nextElementSibling : box.firstElementChild;
    if (el !== want) box.insertBefore(el, want);
    prev = el;
  }
  old.forEach(el => el.remove());
  box._html = null;
}
const DAY = 86400, HOUR = 3600, nowS = () => Date.now() / 1000;
const hourLabel = at => new Date(at * 1000).toLocaleTimeString([], {hour: "numeric"});
const weekday = (at, style) => new Date(at * 1000).toLocaleDateString([], {weekday: style || "short"});
const midnight = () => { const d = new Date(); d.setHours(0, 0, 0, 0); return d.getTime() / 1000; };
const dur = s => s < 60 ? "<1 min" : s < 3600 ? Math.round(s / 60) + " min" : (s / 3600).toFixed(s < 36000 ? 1 : 0).replace(/\.0$/, "") + " h";
/* Seconds of [from, to) that a device was present. A lone scan counts as one minute. */
function covered(sessions, from, to) {
  let total = 0;
  for (const [a, end] of sessions || []) {
    const lo = Math.max(a, from), hi = Math.min(Math.max(end, a + 60), to);
    if (hi > lo) total += hi - lo;
  }
  return total;
}

/* A spreadsheet file from rows of cells (Excel reads the UTF-8 mark). */
function csv(lines) {
  const cell = v => `"${String(v == null ? "" : v).replace(/"/g, '""')}"`;
  return new Blob(["﻿" + lines.map(line => line.map(cell).join(",")).join("\r\n")], {type: "text/csv"});
}
/* Download a file named claritynet-<what>-<date-time of the last scan>.<ext>, or with `today` claritynet-<what>-<date>.<ext>. */
function saveFile(blob, what, ext, today) {
  const at = today ? new Date() : new Date(((S && S.finished) || Date.now() / 1000) * 1000), two = n => String(n).padStart(2, "0");
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `claritynet-${what ? what + "-" : ""}${at.getFullYear()}-${two(at.getMonth() + 1)}-${two(at.getDate())}`
    + (today ? "" : `-${two(at.getHours())}${two(at.getMinutes())}`) + `.${ext}`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 4000);
  toast("Saved " + link.download, I.check);
}

function toast(message, icon, ms) {
  if (locked) return;                  // nobody sees it under the sign-in card
  const el = document.createElement("div");
  el.className = "toast";
  el.innerHTML = (icon || "") + `<span>${esc(message)}</span>`;
  $("toasts").appendChild(el);
  setTimeout(() => { el.classList.add("out"); setTimeout(() => el.remove(), 300); }, ms || 2600);
}

/* `said`: what the notice names instead of the text itself (a secret, like an access token). */
async function copy(text, said) {
  try { await navigator.clipboard.writeText(text); }
  catch (err) {
    const area = document.createElement("textarea");
    area.value = text;
    document.body.appendChild(area);
    area.select();
    document.execCommand("copy");
    area.remove();
  }
  toast("Copied " + (said || text), I.check);
}

/* Answer times on a log scale: 0.3 ms at the bottom, 1 s at the top. Gaps are scans with no answer. */
function spark(history, big) {
  const pts = (history || []).slice(-40);
  if (pts.length < 2 || pts.every(p => p[1] == null)) return big ? '<p class="sub">Not enough scans yet</p>' : "";
  const w = 80, h = big ? 64 : 24, pad = 3;
  const y = ms => h - pad - (h - pad * 2) * Math.min(1, Math.max(0, Math.log10(Math.max(ms, .3) / .3) / Math.log10(1000 / .3)));
  const step = w / (pts.length - 1);
  let line = "", area = "", run = [];
  const flush = () => {
    if (run.length > 1) area += `M${run[0][0]} ${h}` + run.map(([x, v]) => `L${x} ${v}`).join("") + `L${run[run.length - 1][0]} ${h}Z`;
    run = [];
  };
  const misses = [];
  pts.forEach(([, ms], i) => {
    const x = +(i * step).toFixed(1);
    if (ms == null) { flush(); misses.push(x); return; }
    const v = +y(ms).toFixed(1);
    line += (run.length ? "L" : "M") + x + " " + v + (run.length ? "" : "h.01");
    run.push([x, v]);
  });
  flush();
  return `<svg class="spark${big ? " big" : ""}" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">` +
    (big ? `<path class="area" d="${area}"/>` : "") + `<path d="${line}"${big ? ' pathLength="1"' : ""}/>` +
    misses.map(x => `<line class="miss" x1="${x}" x2="${x}" y1="${h - 2.5}" y2="${h}"/>`).join("") + "</svg>";
}

/* ---------- the "i" popover ---------- */
/* Also the exact time of anything marked data-at (seconds): hover, focus, tap, or touch and hold. */
let popFor = null, pinned = false;
const POPS = ".info, [data-at]";
function showTip(button, pin) {
  const text = button.dataset.at ? stamp(+button.dataset.at) : TIPS[button.dataset.tip];
  const value = typeof text === "function" ? text() : text || "";
  if (popFor && popFor !== button) { popFor.setAttribute("aria-expanded", "false"); popFor.removeAttribute("aria-describedby"); }
  pop.innerHTML = button.dataset.tip === "keys" ? value.split("\n").join("<br>") : tipHTML(value);
  popFor = button;
  pinned = !!pin;
  button.setAttribute("aria-expanded", "true");
  tipPlace(pop, button);
  pop.classList.add("show");
}
function hideTip() {
  if (popFor) { popFor.setAttribute("aria-expanded", "false"); popFor.removeAttribute("aria-describedby"); }
  popFor = null;
  pinned = false;
  pop.classList.remove("show");
}
document.addEventListener("click", event => {
  if (event.target.closest("#pop")) return;                    // a tap inside an open tip (scrolling a long one) keeps it
  const button = event.target.closest(POPS);
  if (button) {
    event.stopPropagation();
    if (popFor === button && pinned) hideTip(); else showTip(button, true);
    return;
  }
  if (!event.target.closest(".drop")) closeMenu();
  hideTip();
}, true);
document.addEventListener("mouseover", event => {
  const button = finePointer && event.target.closest(POPS);
  if (button && !pinned) showTip(button, false);
});
document.addEventListener("mouseout", event => {
  if (finePointer && !pinned && event.target.closest(POPS)) hideTip();
});
document.addEventListener("focusin", event => { if (event.target.matches(POPS)) showTip(event.target, false); });
document.addEventListener("focusout", event => { if (event.target.matches(POPS) && !pinned) hideTip(); });
document.addEventListener("contextmenu", event => {            // touch and hold on a time: the exact time, not the page menu
  const at = event.target.closest("[data-at]");
  if (at) { event.preventDefault(); showTip(at, true); }
});
addEventListener("scroll", event => { if (event.target !== pop) hideTip(); }, {passive: true});
