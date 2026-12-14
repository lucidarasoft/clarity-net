# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""alerts.py: every kind of channel (ntfy, Pushover, Gotify, Telegram, Discord, Slack, Teams, email, webhooks), retries,
the test button, rules and levels, secrets.json and the log. Every request goes to a fake server on this computer (HTTP,
or SMTP built from socketserver), never to the internet."""

import base64
import contextlib
import email
import email.policy
import hashlib
import hmac
import io
import json
import os
import socketserver
import ssl
import threading
import time
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import support
from claritynet import alerts, log
from claritynet.alerts import Alerts, Invalid, SendError
from claritynet.store import Store

TOKEN = "tk_secret0123456789abcd"
BOT = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1"
USER_KEY, APP_TOKEN = "uQiRzpo4DXghDmr9QzzfQu27cmVRsG", "azGDORePK8gMaC0QOYAMyEEuzJnyUi"
TLS = Path(__file__).with_name("tls")                 # test certificates, made for localhost and 127.0.0.1
NAME = "**bold** <b>x</b>"
ALERT = {"event": "joined", "time": 1_000_000, "link": "http://192.168.1.20:8765/#device=aa:bb:cc:dd:ee:ff",
         "device": {"key": "aa:bb:cc:dd:ee:ff", "name": NAME, "ip": "192.168.1.9", "mac": "aa:bb:cc:dd:ee:ff",
                    "maker": "Apple", "kind": "phone"}}


class Fake:
    """A small HTTP server on 127.0.0.1 that records each request and answers with the next status in `answers`
    (the last one repeats), after `delay` seconds."""

    def __init__(self, answers=(200,), delay=0.0):
        self.answers, self.delay, self.got = list(answers), delay, []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                fake.got.append({"path": self.path, "headers": self.headers, "body": body})   # names in any case
                time.sleep(fake.delay)
                status = fake.answers.pop(0) if len(fake.answers) > 1 else fake.answers[0]
                self.send_response(status)
                if 300 <= status < 400:
                    self.send_header("Location", "http://127.0.0.1:1/elsewhere")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.handle_error = lambda *args: None    # a client that gave up (the timeout tests) is no problem
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class FakeSMTP:
    """A small SMTP server on 127.0.0.1: `mode` "starttls" (offers STARTTLS unless `offer` is False), "ssl" (TLS from the
    first byte) or "none", with the test certificate. Records logins (user, password) and each mail it gets."""

    def __init__(self, mode="starttls", offer=True):
        self.mails, self.logins, self.secure = [], [], []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(TLS / "a-cert.pem", TLS / "a-key.pem")
        fake = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                conn = context.wrap_socket(self.request, server_side=True) if mode == "ssl" else self.request
                try:
                    stream = conn.makefile("rwb")

                    def say(*lines):
                        stream.write(b"".join(line.encode() + b"\r\n" for line in lines))
                        stream.flush()
                    say("220 fake ESMTP")
                    while True:
                        line = stream.readline().decode().strip()
                        verb = line.split(" ", 1)[0].upper()
                        if not line or verb == "QUIT":
                            return say("221 bye") if line else None
                        if verb in ("EHLO", "HELO"):
                            tls = not isinstance(conn, ssl.SSLSocket) and mode == "starttls" and offer
                            say(*["250-fake"] + (["250-STARTTLS"] if tls else []) + ["250 AUTH PLAIN"])
                        elif verb == "STARTTLS":
                            say("220 go ahead")
                            conn = context.wrap_socket(conn, server_side=True)
                            stream = conn.makefile("rwb")
                        elif verb == "AUTH":
                            fake.logins.append(tuple(part.decode() for part in base64.b64decode(line.split(" ")[2]).split(b"\0")[1:]))
                            say("235 ok")
                        elif verb == "DATA":
                            say("354 go ahead")
                            data = b"".join(iter(stream.readline, b".\r\n"))
                            fake.mails.append(email.message_from_bytes(data, policy=email.policy.default))
                            fake.secure.append(isinstance(conn, ssl.SSLSocket))
                            say("250 queued")
                        else:
                            say("250 ok")
                finally:
                    conn.close()                             # the TLS socket that took over the connection

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.handle_error = lambda *args: None    # a client that refuses the certificate is no problem
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def trusting():
    """The SSL settings of a client that trusts the test certificate (patched in for email)."""
    return REAL_CONTEXT(cafile=str(TLS / "a-cert.pem"))


REAL_CONTEXT = ssl.create_default_context


class NoWait:
    """Stands in for Alerts.stop: records each wait between tries instead of waiting."""

    def __init__(self):
        self.waits = []

    def wait(self, seconds):
        self.waits.append(seconds)
        return False


class Base(unittest.TestCase):
    def setUp(self):
        self.fake = Fake()
        self.addCleanup(self.fake.close)
        folder = support.SANDBOX / self.id()
        self.store = Store(folder / "devices.json")
        self.secrets_file = folder / "secrets.json"
        self.alerts = Alerts(self.store, self.secrets_file)
        self.alerts.stop = NoWait()
        quiet = mock.patch.object(alerts, "say")          # failed sends are told in the terminal; not in the test output
        quiet.start()
        self.addCleanup(quiet.stop)

    def add(self, **fields):
        self.alerts.act(dict({"action": "add", "kind": "ntfy", "server": self.fake.url, "topic": "claritynet-abcdefgh12345678"}, **fields), "")
        return self.alerts.channels()[-1]

    def hook(self, **fields):
        return self.add(**dict({"kind": "webhook", "url": self.fake.url + "/hooks/private-path"}, **fields))


class Ntfy(Base):
    def test_sends_plain_json_with_title_priority_link_and_token(self):
        channel = self.add(token=TOKEN, priority=4)
        self.alerts.deliver(channel["id"], ALERT)
        sent = self.fake.got[0]
        self.assertEqual(sent["path"], "/")
        self.assertEqual(sent["headers"]["Authorization"], f"Bearer {TOKEN}")
        self.assertEqual(json.loads(sent["body"]), {
            "topic": "claritynet-abcdefgh12345678", "title": "New device on your network",
            "message": f"{NAME}\n192.168.1.9 · Apple", "priority": 4, "markdown": False, "click": ALERT["link"],
            "actions": [{"action": "view", "label": "Open", "url": ALERT["link"], "clear": True}]})   # desktop mode: no "It's mine"
        self.assertEqual(self.alerts.results[channel["id"]]["text"], "Sent")

    def test_no_token_no_authorization(self):
        channel = self.add()
        self.alerts.deliver(channel["id"], dict(ALERT, event="left", link=""))
        sent = self.fake.got[0]
        self.assertNotIn("Authorization", sent["headers"])
        body = json.loads(sent["body"])
        self.assertEqual((body["title"], body["message"], body["priority"]), (f"{NAME} went away", "192.168.1.9 · Apple", 3))
        self.assertNotIn("click", body)
        self.assertNotIn("actions", body)

    def test_retries_5xx_with_growing_waits_then_gives_up(self):
        channel = self.add()
        self.fake.answers = [503]
        self.alerts.deliver(channel["id"], ALERT)
        self.assertEqual(len(self.fake.got), 3)
        self.assertEqual(self.alerts.stop.waits, list(alerts.WAITS))
        last = self.alerts.results[channel["id"]]
        self.assertEqual((last["ok"], last["text"]), (False, "ntfy answered 503: the server has a problem"))

    def test_a_5xx_then_success(self):
        channel = self.add()
        self.fake.answers = [502, 200]
        self.alerts.deliver(channel["id"], ALERT)
        self.assertEqual((len(self.fake.got), self.alerts.results[channel["id"]]["ok"]), (2, True))

    def test_results_are_counted_for_metrics(self):
        channel = self.add()
        self.alerts.deliver(channel["id"], ALERT)
        self.fake.answers = [403]
        self.alerts.deliver(channel["id"], ALERT)
        self.alerts.deliver(channel["id"], ALERT)
        self.assertEqual(self.alerts.counts(), {("ntfy", "sent"): 1, ("ntfy", "failed"): 2})

    def test_403_is_not_tried_again(self):
        channel = self.add()
        self.fake.answers = [403]
        self.alerts.deliver(channel["id"], ALERT)
        self.assertEqual(len(self.fake.got), 1)
        self.assertEqual(self.alerts.results[channel["id"]]["text"], "ntfy answered 403: check the access token")

    def test_redirects_are_not_followed(self):
        channel = self.add()
        self.fake.answers = [302]
        self.alerts.deliver(channel["id"], ALERT)
        self.assertEqual(len(self.fake.got), 1)
        self.assertEqual(self.alerts.results[channel["id"]]["text"], "ntfy answered 302")

    def test_unreachable_and_timeout(self):
        channel = self.add(server="http://ntfy.example.com")
        refused = urllib.error.URLError(ConnectionRefusedError())        # quicker than a closed port (Windows tries again)
        with mock.patch.object(alerts.OPENER, "open", side_effect=refused):
            self.alerts.deliver(channel["id"], ALERT)
        self.assertEqual(self.alerts.results[channel["id"]]["text"], "Can't reach ntfy.example.com")
        self.assertEqual(len(self.alerts.stop.waits), 2)                 # a network problem is tried 3 times
        self.fake.delay = 1.0
        with mock.patch.object(alerts, "TIMEOUT", 0.2):
            with self.assertRaises(SendError) as caught:
                alerts.Ntfy({"server": self.fake.url, "topic": "t"}, {}).send(ALERT)
        self.assertEqual((str(caught.exception), caught.exception.again), ("127.0.0.1 did not answer in 0.2 seconds", True))

    def test_a_certificate_this_computer_does_not_trust(self):
        refused = urllib.error.URLError(ssl.SSLCertVerificationError("self-signed certificate"))
        with mock.patch.object(alerts.OPENER, "open", side_effect=refused), self.assertRaises(SendError) as caught:
            alerts.Ntfy({"server": "https://ntfy.home", "topic": "t"}, {}).send(ALERT)
        self.assertFalse(caught.exception.again)
        self.assertIn("ntfy.home has a certificate this computer doesn't trust", str(caught.exception))

    def test_test_button_answers_in_time(self):
        config, secret = self.alerts.clean({"kind": "ntfy", "server": self.fake.url, "topic": "abc"}, None)
        self.assertEqual(self.alerts.test(config, secret, "http://192.168.1.20:8765"), {"ok": True, "text": "Sent"})
        body = json.loads(self.fake.got[0]["body"])
        self.assertEqual((body["title"], body["click"]), ("ClarityNet test", "http://192.168.1.20:8765"))
        self.fake.delay = 1.0
        with mock.patch.object(alerts, "TEST_WAIT", 0.2):
            self.assertEqual(self.alerts.test(config, secret, ""), {"ok": False, "text": "127.0.0.1 did not answer in 10 seconds"})


class Webhook(Base):
    def test_json_body_and_signature(self):
        channel = self.hook(secret="s3cret")
        self.alerts.deliver(channel["id"], ALERT)
        sent = self.fake.got[0]
        self.assertEqual(sent["path"], "/hooks/private-path")
        body = json.loads(sent["body"])
        self.assertEqual(body, {"event": "joined", "time": "1970-01-12T13:46:40Z", "level": "normal", "device": ALERT["device"], "link": ALERT["link"]})
        self.assertEqual(body["device"]["name"], NAME)                      # a JSON string, as typed
        expected = "sha256=" + hmac.new(b"s3cret", sent["body"], hashlib.sha256).hexdigest()
        self.assertEqual(sent["headers"]["X-ClarityNet-Signature"], expected)

    def test_unsigned_without_secret_and_grouped(self):
        channel = self.hook()
        many = [dict(ALERT["device"], key=str(n), name=f"Device {n}") for n in range(5)]
        self.alerts.deliver(channel["id"], {"event": "joined", "time": 1, "device": many[0], "devices": many, "count": 5, "link": "x"})
        sent = self.fake.got[0]
        self.assertNotIn("X-ClarityNet-Signature", sent["headers"])
        body = json.loads(sent["body"])
        self.assertEqual((body["count"], len(body["devices"]), body["device"]["name"]), (5, 5, "Device 0"))

    def test_404_says_check_the_address(self):
        channel = self.hook()
        self.fake.answers = [404]
        self.alerts.deliver(channel["id"], ALERT)
        self.assertEqual(self.alerts.results[channel["id"]]["text"], "127.0.0.1 answered 404: check the address")

    def test_grouped_words(self):
        many = [{"name": f"D{n}"} for n in range(12)]
        self.assertEqual(alerts.words({"event": "joined", "count": 12, "devices": many}),
                         ("12 new devices on your network", ", ".join(f"D{n}" for n in range(12))))
        crowd = [{"name": f"Galaxy-Tab-{n:03}-" + "x" * 40} for n in range(300)]          # a busy cafe: cut under 4 KB
        title, text = alerts.words({"event": "joined", "count": 300, "devices": crowd})
        self.assertLess(len(text.encode("utf-8")), 4000)
        self.assertRegex(text, r"^Galaxy-Tab-000-x+, Galaxy-Tab-001-x+, .* and \d+ more$")
        self.assertEqual(alerts.words({"event": "back", "device": {"name": "TV\nfake line", "ip": "192.168.1.5"}}),
                         ("TV fake line came online", "192.168.1.5"))

    def test_new_sign_in(self):
        """#35: "Someone signed in from a new device", by ntfy (words) and webhook (its own field)."""
        alert = {"event": "signin", "time": 1, "device": None, "signin": {"device": "Chrome on Android", "address": "192.168.1.23"}, "link": "x"}
        self.assertEqual(alerts.words(alert), ("New sign-in to ClarityNet", "Chrome on Android · 192.168.1.23"))
        channel = self.hook()
        self.alerts.deliver(channel["id"], alert)
        body = json.loads(self.fake.got[0]["body"])
        self.assertEqual((body["event"], body["device"], body["signin"]), ("signin", None, alert["signin"]))

    def test_sessions_link(self):
        """A new sign-in alert opens Settings > Security > Signed-in devices; its page address is the dashboard."""
        link = alerts.sessions_link("http://192.168.1.20:8765")
        self.assertEqual(link, "http://192.168.1.20:8765/#settings/security/devices")
        self.assertEqual(alerts.page_of(link), "http://192.168.1.20:8765")
        self.assertEqual(alerts.sessions_link(""), "")                       # no address known: no link

    def test_changes_to_channels_are_told(self):
        told = mock.Mock()
        self.alerts.act({"action": "add", "kind": "webhook", "name": "HA", "url": self.fake.url + "/h"}, "", told=told)
        pid = self.alerts.channels()[0]["id"]
        self.alerts.act({"action": "edit", "id": pid, "name": "Home"}, "", told=told)
        self.alerts.act({"action": "test", "id": pid}, "", told=told)            # a test changes nothing
        self.alerts.act({"action": "remove", "id": pid}, "", told=told)
        self.assertEqual([(c.args[0], c.args[1]["name"]) for c in told.call_args_list], [("added", "HA"), ("changed", "Home"), ("removed", "Home")])


class Kinds(Base):
    """#41: each channel sends the same content (title, name, address, maker, link), plain, to the exact request."""

    def channel(self, kind, **fields):
        self.alerts.act(dict({"action": "add", "kind": kind}, **fields), "")
        channel = self.alerts.channels()[-1]
        self.alerts.deliver(channel["id"], ALERT)
        self.assertEqual(self.alerts.results[channel["id"]], {"ok": True, "at": mock.ANY, "text": "Sent"})
        sent = self.fake.got[-1]
        return sent, json.loads(sent["body"])

    def test_pushover(self):
        with mock.patch.object(alerts, "PUSHOVER", self.fake.url):
            sent, body = self.channel("pushover", user=USER_KEY, token=APP_TOKEN, priority=1)
        self.assertEqual(sent["path"], "/1/messages.json")
        self.assertEqual(body, {"token": APP_TOKEN, "user": USER_KEY, "title": "New device on your network", "priority": 1,
                                "message": f"{NAME}\n192.168.1.9 · Apple", "url": ALERT["link"], "url_title": "Open ClarityNet"})

    def test_gotify_keeps_its_token_in_a_header(self):
        sent, body = self.channel("gotify", server=self.fake.url, token="AbCdEf.123")
        self.assertEqual((sent["path"], sent["headers"]["X-Gotify-Key"]), ("/message", "AbCdEf.123"))
        self.assertEqual(body, {"title": "New device on your network", "message": f"{NAME}\n192.168.1.9 · Apple", "priority": 5,
                                "extras": {"client::display": {"contentType": "text/plain"},
                                           "client::notification": {"click": {"url": ALERT["link"]}}}})

    def test_telegram_sends_plain_text_and_never_says_the_token(self):
        with mock.patch.object(alerts, "TELEGRAM", self.fake.url):
            sent, body = self.channel("telegram", token=BOT, chat="-1001234567890")
            self.assertEqual(sent["path"], f"/bot{BOT}/sendMessage")
            self.assertEqual(body, {"chat_id": -1001234567890, "text": f"New device on your network\n{NAME}\n192.168.1.9 · Apple\n{ALERT['link']}",
                                    "link_preview_options": {"is_disabled": True}})          # no parse_mode: names show as typed
            self.fake.answers = [401]
            channel = self.alerts.channels()[-1]
            self.alerts.deliver(channel["id"], ALERT)
        self.assertEqual(self.alerts.results[channel["id"]]["text"], "Telegram answered 401: check the bot token")
        self.assertNotIn(BOT.split(":")[1], json.dumps(self.alerts.state()))
        self.assertEqual(self.alerts.state()[0]["where"], "api.telegram.org")

    def test_discord_pings_nobody_and_escapes_markdown(self):
        everyone = dict(ALERT, device=dict(ALERT["device"], name="@everyone **x** [a](http://evil)"))
        self.alerts.act({"action": "add", "kind": "discord", "url": self.fake.url + "/api/webhooks/1/secret-key"}, "")
        self.alerts.deliver(self.alerts.channels()[0]["id"], everyone)
        body = json.loads(self.fake.got[0]["body"])
        self.assertEqual(body["allowed_mentions"], {"parse": []})
        self.assertEqual(body["content"], "**New device on your network**\n@everyone \\*\\*x\\*\\* \\[a\\]\\(http://evil\\)\n"
                                          f"192.168.1.9 · Apple\n<{ALERT['link']}>")
        self.assertEqual(self.alerts.state()[0]["url"], "••••-key")                         # the address is a secret

    def test_slack_plain_text(self):
        _, body = self.channel("slack", url=self.fake.url + "/services/T0/B0/xyz")
        self.assertEqual(body, {"text": f"New device on your network\n**bold** &lt;b&gt;x&lt;/b&gt;\n192.168.1.9 · Apple\n{ALERT['link']}",
                                "mrkdwn": False})

    def test_teams_adaptive_card_with_plain_text_runs(self):
        _, body = self.channel("teams", url=self.fake.url + "/workflows/abc/triggers/manual/paths/invoke?sig=" + "s" * 300)
        card = body["attachments"][0]["content"]
        self.assertEqual((body["type"], body["attachments"][0]["contentType"]), ("message", "application/vnd.microsoft.card.adaptive"))
        self.assertEqual([block["inlines"][0]["text"] for block in card["body"]], ["New device on your network", f"{NAME}\n192.168.1.9 · Apple"])
        self.assertTrue(all(block["type"] == "RichTextBlock" for block in card["body"]))     # text runs: never Markdown
        self.assertEqual(card["actions"], [{"type": "Action.OpenUrl", "title": "Open ClarityNet", "url": ALERT["link"]}])
        self.assertEqual(self.alerts.state()[0]["site"], self.fake.url)                      # the long address shows only as its site

    def test_what_each_form_checks(self):
        bad = [({"kind": "gotify", "server": "", "token": "x"}, "server"), ({"kind": "gotify", "server": self.fake.url}, "token"),
               ({"kind": "telegram", "token": "123:short", "chat": "1"}, "token"), ({"kind": "telegram", "token": BOT, "chat": "my chat"}, "chat"),
               ({"kind": "pushover", "user": "short", "token": APP_TOKEN}, "user"), ({"kind": "pushover", "user": USER_KEY}, "token"),
               ({"kind": "discord"}, "url"), ({"kind": "slack", "url": "ftp://x"}, "url"),
               ({"kind": "email", "host": "smtp.example.com", "to": "me@example.com"}, "from"),
               ({"kind": "email", "host": "smtp example", "from": "a@example.com", "to": "me@example.com"}, "host"),
               ({"kind": "email", "host": "smtp.example.com", "from": "a@example.com", "to": "me@example.com\nBcc: x@y.z"}, "to"),
               ({"kind": "email", "host": "smtp.example.com", "from": "a@example.com", "to": "me@example.com", "port": 70000}, "port")]
        for fields, field in bad:
            with self.assertRaises(Invalid, msg=fields) as caught:
                self.alerts.act(dict({"action": "add"}, **fields), "")
            self.assertEqual(caught.exception.field, field, fields)
        for wrong in ({"kind": "gotify", "server": self.fake.url, "token": "x", "priority": 3}, {"kind": "slack", "url": "h.example", "send": "some"},
                      {"kind": "email", "host": "smtp.example.com", "from": "a@example.com", "to": "b@example.com", "security": "tls"}):
            with self.assertRaises(ValueError):
                self.alerts.act(dict({"action": "add"}, **wrong), "")
        self.alerts.act({"action": "add", "kind": "email", "host": "SMTP.Example.com", "user": "me@example.com", "password": "pw",
                         "to": "a@example.com, b@example.com"}, "")
        self.assertEqual({k: self.alerts.channels()[0][k] for k in ("host", "port", "security", "from", "to", "send")},
                         {"host": "smtp.example.com", "port": 587, "security": "starttls", "from": "me@example.com",
                          "to": "a@example.com, b@example.com", "send": "all"})
        self.assertNotIn('"pw"', self.store.path.read_text(encoding="utf-8"))


class Email(Base):
    """#41: email by SMTP, STARTTLS on 587 or SSL on 465, the certificate checked, plain text plus HTML."""

    def mail(self, mode="starttls", offer=True, trusted=True, **fields):
        server = FakeSMTP(mode, offer)
        self.addCleanup(server.close)
        config, secret = self.alerts.clean(dict({"kind": "email", "host": "127.0.0.1", "port": server.port, "security": mode,
                                                 "user": "me@example.com", "password": "app-pass", "to": "you@example.com"}, **fields), None)
        alert = dict(ALERT, device=dict(ALERT["device"], name="Galaxy-Tab <b>&</b>"))
        with mock.patch.object(alerts.ssl, "create_default_context", side_effect=trusting if trusted else REAL_CONTEXT):
            try:
                alerts.Email(config, secret).send(alert)
            except SendError as problem:
                return server, problem
        return server, None

    def test_starttls_with_login_plain_and_html(self):
        server, problem = self.mail()
        self.assertIsNone(problem)
        self.assertEqual((server.logins, server.secure), ([("me@example.com", "app-pass")], [True]))
        mail = server.mails[0]
        self.assertEqual((mail["Subject"], mail["From"], mail["To"]), ("ClarityNet: new device Galaxy-Tab <b>&</b>", "me@example.com", "you@example.com"))
        plain = mail.get_body(("plain",)).get_content().replace("\r\n", "\n")
        self.assertEqual(plain.strip(), f"New device on your network\nGalaxy-Tab <b>&</b>\n192.168.1.9 · Apple\n{ALERT['link']}")
        page = mail.get_body(("html",)).get_content()
        self.assertIn("Galaxy-Tab &lt;b&gt;&amp;&lt;/b&gt;<br>192.168.1.9 · Apple", page)
        self.assertNotIn("<b>&", page)
        self.assertIn(f'<a href="{ALERT["link"]}">Open ClarityNet</a>', page)

    def test_ssl(self):
        server, problem = self.mail("ssl")
        self.assertIsNone(problem)
        self.assertEqual((len(server.mails), server.secure), (1, [True]))

    def test_a_server_without_starttls_fails_plainly(self):
        server, problem = self.mail(offer=False)
        self.assertEqual(str(problem), "127.0.0.1 doesn't offer STARTTLS. Choose SSL (usually port 465).")
        self.assertEqual((server.mails, server.logins), ([], []))                          # the password never went out

    def test_the_certificate_is_checked(self):
        server, problem = self.mail(trusted=False)
        self.assertIn("127.0.0.1 has a certificate this computer doesn't trust", str(problem))
        self.assertEqual(server.mails, [])

    def test_none_sends_without_encryption_when_chosen(self):
        server, problem = self.mail("none", user="", password="", **{"from": "alerts@example.com"})
        self.assertIsNone(problem)
        self.assertEqual((server.secure, server.logins), ([False], []))

    def test_test_button_subject(self):
        self.assertEqual(alerts.subject({"event": "test"}), "ClarityNet: test alert")
        self.assertEqual(alerts.subject({"event": "offline", "since": time.time() - 60, "device": {"name": "NAS"}}), "ClarityNet: NAS is offline")


class Levels(Base):
    """#42: a channel takes all alerts or only important ones; an alert whose rule is turned off is dropped."""

    def test_only_important_channels_skip_normal_alerts(self):
        everything, urgent = self.add(), self.add(send="important")
        self.alerts.worker = mock.Mock()                                 # no sending thread: look at the queue
        self.alerts.send([dict(ALERT, level="normal", rule="new"), dict(ALERT, event="offline", since=1, level="important", rule="important")])
        queued = [(pid, alert["event"]) for pid, alert in list(self.alerts.waiting.queue)]
        self.assertEqual(queued, [(everything["id"], "group"), (urgent["id"], "offline")])      # one message per scan and channel

    def test_rule_turned_off_drops_queued_alerts(self):
        channel = self.add()
        self.alerts.deliver(channel["id"], dict(ALERT, rule="new", level="normal"))
        self.store.configure({"rules": {"new": False}})
        self.alerts.deliver(channel["id"], dict(ALERT, rule="new", level="normal"))
        self.alerts.act({"action": "edit", "id": channel["id"], "send": "important"}, "")
        self.alerts.deliver(channel["id"], dict(ALERT, event="left", rule="watch", level="normal"))
        self.assertEqual(len(self.fake.got), 1)
        self.alerts.worker = mock.Mock()
        self.alerts.send([dict(ALERT, rule="new", level="important")])
        self.assertTrue(self.alerts.waiting.empty())

    def test_words_for_the_new_alerts(self):
        nas = {"name": "NAS", "ip": "192.168.1.50", "maker": "Synology"}
        with mock.patch.object(alerts, "since", return_value="02:10"):
            self.assertEqual(alerts.words({"event": "offline", "since": 1, "device": nas}), ("NAS is offline", "Not seen since 02:10\n192.168.1.50 · Synology"))
            self.assertEqual(alerts.words({"event": "internet_down", "since": 1, "target": "1.1.1.1"}),
                             ("The internet stopped answering", "1.1.1.1 has not answered since 02:10"))
        self.assertEqual(alerts.words({"event": "online", "gone": 1500, "device": nas}), ("NAS is back online", "Gone 25 min\n192.168.1.50 · Synology"))
        self.assertEqual(alerts.words({"event": "address", "was": "192.168.1.9", "device": nas}), ("NAS has a new address", "192.168.1.50 (was 192.168.1.9)"))
        self.assertEqual(alerts.words({"event": "internet_back", "gone": 7500}), ("The internet is back", "It was down for 2 h 5 min"))
        self.assertEqual(alerts.words({"event": "scans_failing", "text": "No network."}), ("ClarityNet scans keep failing", "No network."))
        self.assertEqual(alerts.words({"event": "update", "version": "1.2.0", "level": "important"})[0], "ClarityNet 1.2.0 fixes a security problem")
        self.assertEqual([alerts.span(s) for s in (5, 60, 3600, 3660, 3 * 86400)], ["1 min", "1 min", "1 h", "1 h 1 min", "3 days"])

    def test_webhook_carries_level_and_details(self):
        channel = self.hook()
        self.alerts.deliver(channel["id"], {"event": "online", "time": 100, "since": 10, "gone": 90, "level": "important", "device": ALERT["device"], "link": ""})
        body = json.loads(self.fake.got[0]["body"])
        self.assertEqual((body["level"], body["since"], body["gone"]), ("important", "1970-01-01T00:00:10Z", 90))


class Channels(Base):
    def test_secrets_stay_in_secrets_json_and_show_masked(self):
        channel = self.hook(secret="hmac-key-9876", name="  Home   Assistant ")
        ntfy = self.add(token=TOKEN)
        saved = self.store.path.read_text(encoding="utf-8")
        for secret in (TOKEN, "private-path", "hmac-key-9876"):
            self.assertNotIn(secret, saved)
        self.assertEqual(json.loads(self.secrets_file.read_text(encoding="utf-8"))["channels"][ntfy["id"]], {"token": TOKEN})
        if os.name == "posix":
            self.assertEqual(self.secrets_file.stat().st_mode & 0o777, 0o600)
        shown = {p["id"]: p for p in self.alerts.state()}
        self.assertEqual(shown[ntfy["id"]]["token"], "••••abcd")
        self.assertEqual((shown[channel["id"]]["url"], shown[channel["id"]]["secret"], shown[channel["id"]]["site"], shown[channel["id"]]["name"]),
                         ("••••path", "••••9876", self.fake.url, "Home Assistant"))
        self.assertNotIn(TOKEN, json.dumps(self.alerts.state()))
        again = Alerts(Store(self.store.path).load(), self.secrets_file)      # after a restart
        self.assertEqual(again.secrets.get(ntfy["id"]), {"token": TOKEN})

    def test_edit_keeps_a_secret_not_sent_and_clears_an_empty_one(self):
        channel = self.add(token=TOKEN)
        self.alerts.act({"action": "edit", "id": channel["id"], "topic": "new-topic", "priority": 5}, "")
        self.assertEqual(self.alerts.secrets.get(channel["id"]), {"token": TOKEN})
        self.assertEqual((self.alerts.channels()[0]["topic"], self.alerts.channels()[0]["priority"]), ("new-topic", 5))
        self.alerts.act({"action": "edit", "id": channel["id"], "token": ""}, "")
        self.assertEqual(self.alerts.secrets.get(channel["id"]), {})
        self.alerts.act({"action": "remove", "id": channel["id"]}, "")
        self.assertEqual((self.alerts.channels(), self.alerts.secrets.data), ([], {}))

    def test_checks_what_was_typed(self):
        bad = [({"topic": "has space"}, "topic"), ({"topic": ""}, "topic"), ({"server": "ftp://x"}, "server"),
               ({"server": "http://"}, "server"), ({"token": "two words"}, "token")]
        for fields, field in bad:
            with self.assertRaises(Invalid) as caught:
                self.add(**fields)
            self.assertEqual(caught.exception.field, field)
        with self.assertRaises(Invalid) as caught:
            self.add(kind="webhook")
        self.assertEqual(caught.exception.field, "url")
        for wrong in ({"priority": 9}, {"priority": True}, {"kind": "email"}, {"action": "edit", "id": "nope"}):
            with self.assertRaises(ValueError):
                self.add(**wrong)
        self.assertEqual(self.add(server="ntfy.example.com/")["server"], "https://ntfy.example.com")   # https unless http is typed
        self.assertEqual(self.add(server="http://192.168.1.4:8080")["server"], "http://192.168.1.4:8080")

    def test_link_and_limit(self):
        self.alerts.act({"action": "link", "link": "nas.home:8765/"}, "")
        self.assertEqual(self.store.settings["alert_link"], "https://nas.home:8765")
        self.alerts.act({"action": "link", "link": " "}, "")
        self.assertEqual(self.store.settings["alert_link"], "")
        for _ in range(alerts.MOST_CHANNELS):
            self.add()
        with self.assertRaises(Invalid):
            self.add()

    def test_a_removed_channel_gets_nothing(self):
        channel = self.add()
        self.alerts.act({"action": "remove", "id": channel["id"]}, "")
        self.alerts.deliver(channel["id"], ALERT)
        self.assertEqual(self.fake.got, [])

    def test_send_queues_for_every_channel_in_the_background(self):
        self.add()
        self.hook()
        done = threading.Event()
        real = self.alerts.deliver

        def deliver(*args):
            real(*args)
            if len(self.fake.got) == 2:
                done.set()
        with mock.patch.object(self.alerts, "deliver", side_effect=deliver):
            self.alerts.send([ALERT])
            self.assertTrue(done.wait(10))
        self.assertEqual(sorted(sent["path"] for sent in self.fake.got), ["/", "/hooks/private-path"])

    def test_log_names_the_host_never_a_secret(self):
        channel = self.hook(secret="hmac-key-9876")
        self.fake.answers = [500]
        out = io.StringIO()
        with mock.patch.object(log, "server", True), mock.patch.object(alerts, "say", log.say), contextlib.redirect_stdout(out):
            self.alerts.act({"action": "edit", "id": channel["id"], "name": "x"}, "")
            self.alerts.deliver(channel["id"], ALERT)
            self.alerts.deliver(channel["id"], ALERT)            # still failing: said once
            self.fake.answers = [200]
            self.alerts.deliver(channel["id"], ALERT)
        text = out.getvalue()
        self.assertIn("Alert channel changed: webhook (127.0.0.1)", text)
        self.assertEqual(text.count("Alert to webhook (127.0.0.1) failed: 127.0.0.1 answered 500"), 1)
        self.assertIn("Alerts to webhook (127.0.0.1) work again", text)
        for secret in ("private-path", "hmac-key-9876", "/hooks"):
            self.assertNotIn(secret, text)


BASE = 1_796_947_200                                 # an epoch taken as local midnight of day 0 (plan reads only `local`)
PHONE = {"id": "p1", "kind": "ntfy", "send": "all"}
URGENT = {"id": "p2", "kind": "ntfy", "send": "important"}
NIGHT = {"quiet": {"on": True, "from": "23:00", "to": "07:00", "new_break": False}, "summary": dict(alerts.SUMMARY)}
DAY_FACTS = {"seen": 14, "new": ["Galaxy-Tab"], "outages": [["NAS", 1500]], "internet": [1, 600]}


def clock(hour, minute=0, day=0, second=0, shift=0):
    """(now, local) at a local clock time on day `day`; `shift` moves the epoch (daylight saving: the clock jumped)."""
    now = BASE + day * 86400 + hour * 3600 + minute * 60 + second + shift
    return now, time.struct_time((2026, 12, 11 + day, hour, minute, second, 4, 345, 0))


def joined(name, at=BASE):
    return dict(ALERT, time=at, device=dict(ALERT["device"], name=name), rule="new", level="normal")


def offline(name, at=BASE):
    return {"event": "offline", "time": at, "since": at - 900, "device": {"name": name}, "link": "", "rule": "important", "level": "important"}


class Calm(unittest.TestCase):
    """#43: plan() with fixed times: one message per scan, the hourly limit, quiet hours and the daily summary."""

    def setUp(self):
        self.state, self.settings = alerts.calm_state(), {"quiet": dict(alerts.QUIET), "summary": dict(alerts.SUMMARY)}
        self.rules, self.channels, self.asked = {}, [PHONE], []

    def day(self, since, until):
        self.asked.append((since, until))
        return DAY_FACTS

    def plan(self, batch, when, restart=False):
        if restart:                                   # the state as alerts.json keeps it
            self.state = alerts.calm_state(json.loads(json.dumps(self.state)))
        out, self.state = alerts.plan(batch, self.state, self.settings, self.rules, self.channels, when[0], when[1], self.day, "http://cn")
        return out

    def titles(self, out):
        return [(pid, alerts.words(message)[0]) for pid, message in out]

    def test_one_message_per_scan_and_channel(self):
        self.channels = [PHONE, URGENT]
        out = self.plan([joined("Galaxy-Tab"), joined("iPhone"), offline("NAS")], clock(12))
        self.assertEqual(self.titles(out), [("p1", "3 alerts from your network"), ("p2", "NAS is offline")])
        self.assertEqual(alerts.words(out[0][1])[1], "2 new devices: Galaxy-Tab, iPhone\nNAS is offline")
        self.assertEqual(out[0][1]["link"], "http://cn")
        out = self.plan([joined("Galaxy-Tab"), joined("iPhone"), joined("Unknown (Espressif)")], clock(12, 5))
        self.assertEqual(alerts.words(out[0][1]), ("3 new devices on your network", "Galaxy-Tab, iPhone, Unknown (Espressif)"))
        self.assertEqual([pid for pid, _ in out], ["p1"])                                  # "Only important" gets none

    def test_long_lists_stay_under_4_kb(self):
        crowd = [joined(f"Phone-{n:03}-" + "x" * 50) for n in range(200)] + [offline(f"Camera-{n}") for n in range(300)]
        title, text = alerts.words(self.plan(crowd, clock(12))[0][1])
        self.assertLess(len(text.encode("utf-8")), 4000)
        self.assertRegex(text, r"^200 new devices: Phone-000-x+, .* and \d+ more\n")
        self.assertRegex(text, r"\nand \d+ more$")

    def test_a_rule_turned_off_drops_its_alerts_held_ones_too(self):
        self.rules = {"new": False}
        self.assertEqual(self.plan([joined("TV")], clock(12)), [])
        self.settings = NIGHT
        self.rules = {}
        self.plan([joined("TV"), offline("NAS")], clock(2))
        self.rules = {"important": False}
        out = self.plan([], clock(7))
        self.assertEqual(out[0][1]["alerts"][0]["event"], "joined")
        self.assertEqual(len(out[0][1]["alerts"]), 1)

    def test_ten_an_hour_then_one_notice_also_across_a_restart(self):
        sent = [self.titles(self.plan([joined(f"D{n}")], clock(20, n))) for n in range(9)]
        sent.append(self.titles(self.plan([joined("D9")], clock(20, 40), restart=True)))      # restarted at :40
        self.assertEqual(sum(len(s) for s in sent), 10)
        self.assertEqual(self.titles(self.plan([joined("D10")], clock(20, 41))), [("p1", "ClarityNet")])
        self.assertEqual(self.plan([joined("D11")], clock(20, 42), restart=True), [])        # the notice once, also after a restart
        self.assertEqual(self.plan([joined("D12")], clock(20, 59, second=59)), [])
        self.assertEqual(len(self.plan([joined("D13")], clock(21))), 1)                     # a new clock hour

    def test_the_notice_says_what_happened(self):
        self.assertEqual(alerts.words({"event": "held_back"}), ("ClarityNet", "More alerts held back. Open the dashboard to see them."))

    def test_quiet_hours_across_midnight(self):
        quiet = NIGHT["quiet"]
        self.assertEqual([alerts.in_quiet(quiet, h * 60 + m) for h, m in ((22, 59), (23, 0), (0, 30), (6, 59), (7, 0), (12, 0))],
                         [False, True, True, True, False, False])
        lunch = dict(quiet, **{"from": "13:00", "to": "14:00"})
        self.assertEqual([alerts.in_quiet(lunch, m) for m in (779, 780, 839, 840)], [False, True, True, False])
        self.assertFalse(alerts.in_quiet(dict(quiet, on=False), 60))

    def test_held_at_night_one_summary_in_the_morning(self):
        self.settings, self.channels = NIGHT, [PHONE, URGENT]
        self.assertEqual(self.plan([joined("TV", BASE + 1), offline("NAS", BASE + 2)], clock(23, 30)), [])
        self.assertEqual(self.plan([offline("Camera", BASE + 3)], clock(3, day=1), restart=True), [])   # a restart at 03:00 keeps them
        self.assertEqual(self.plan([], clock(6, 59, day=1)), [])
        out = self.plan([], clock(7, day=1))
        self.assertEqual(self.titles(out), [("p1", "3 alerts during quiet hours"), ("p2", "2 alerts during quiet hours")])
        self.assertEqual([a["event"] for a in out[1][1]["alerts"]], ["offline", "offline"])
        self.assertEqual(self.plan([], clock(7, 1, day=1)), [])                              # once
        self.assertEqual(self.state["held"], [])

    def test_turning_quiet_hours_off_sends_what_is_held(self):
        self.settings = dict(NIGHT)
        self.plan([offline("NAS")], clock(1))
        self.settings = {"quiet": dict(NIGHT["quiet"], on=False), "summary": NIGHT["summary"]}
        self.assertEqual(self.titles(self.plan([], clock(1, 0, second=2))), [("p1", "1 alert during quiet hours")])

    def test_new_devices_break_through_count_and_are_not_repeated(self):
        self.settings = {"quiet": dict(NIGHT["quiet"], new_break=True), "summary": NIGHT["summary"]}
        out = self.plan([joined("Stranger", BASE + 1), offline("NAS", BASE + 2)], clock(2, 10))
        self.assertEqual(self.titles(out), [("p1", "New device on your network")])
        for n in range(9):
            self.plan([joined(f"D{n}")], clock(2, 20 + n))
        self.assertEqual(self.titles(self.plan([joined("D9")], clock(2, 40))), [("p1", "ClarityNet")])   # they count to 10
        out = self.plan([], clock(7))
        text = out[0][1]["text"]
        self.assertEqual(out[0][1]["title"], "1 alert during quiet hours")
        self.assertNotIn("Stranger", text)
        self.assertRegex(text, r"NAS is offline\n10 alerts already sent since .+")
        for n in range(10):                                                                  # the summary didn't count
            self.assertEqual(len(self.plan([joined(f"E{n}")], clock(7, 1 + n))), 1)

    def test_one_already_sent_says_at(self):
        message = alerts.summary(PHONE, [offline("NAS", BASE + 5)], 0, [1, BASE], None, BASE, "")
        self.assertRegex(message["text"], r"\n1 alert already sent at [^\n]+$")

    def test_spring_forward_night_is_an_hour_shorter(self):
        self.settings = NIGHT
        self.plan([offline("NAS")], clock(1, 59))
        self.assertEqual(self.plan([], clock(3, 0, shift=-3600)), [])                       # 02:00 became 03:00
        out = self.plan([], clock(7, shift=-3600))                                           # 7 real hours after 23:00
        self.assertEqual(self.titles(out), [("p1", "1 alert during quiet hours")])

    def test_autumn_repeated_hour_has_its_own_limit(self):
        for n in range(11):
            self.plan([joined(f"D{n}")], clock(1, n))
        self.assertEqual(self.plan([joined("D11")], clock(1, 30)), [])
        self.assertEqual(len(self.plan([joined("D12")], clock(1, 30, shift=3600))), 1)       # 01:30 again, an hour later

    def test_start_equal_to_end_is_refused(self):
        with self.assertRaises(Invalid) as refused:
            alerts.timing({"quiet": {"from": "07:00"}}, {"quiet": alerts.QUIET}, 0)
        self.assertEqual((str(refused.exception), refused.exception.field), ("Pick two different times.", "quiet"))
        for bad in ({"quiet": {"to": "7:00"}}, {"quiet": {"on": 1}}, {"summary": {"at": "24:00"}}, {"summary": {"since": 5}}):
            with self.assertRaises(ValueError):
                alerts.timing(bad, {"quiet": alerts.QUIET, "summary": alerts.SUMMARY}, 0)

    def summary_on(self, at="20:00", since=0):
        self.settings = {"quiet": dict(alerts.QUIET), "summary": {"on": True, "at": at, "since": since}}

    def test_daily_summary_once_a_day_to_all_alerts_channels_only(self):
        self.summary_on()
        self.channels = [PHONE, URGENT]
        self.assertEqual(self.plan([], clock(19, 59)), [])
        out = self.plan([], clock(20))
        self.assertEqual(self.titles(out), [("p1", "Your daily summary")])
        self.assertEqual(out[0][1]["text"], "Devices seen: 14\nNew devices: Galaxy-Tab\nNAS was offline for 25 min\nInternet down 1 time, 10 min in all")
        self.assertEqual(self.asked, [(clock(20)[0] - 86400, clock(20)[0])])                 # the 24 hours before it
        self.assertEqual(self.plan([], clock(20, 1)) + self.plan([], clock(23), restart=True), [])
        self.assertEqual(self.titles(self.plan([], clock(20, day=1))), [("p1", "Your daily summary")])

    def test_a_quiet_day(self):
        self.assertEqual(alerts.daily_lines({"seen": 3, "new": [], "outages": [], "internet": [0, 0]}),
                         ["A quiet day: no new devices, no outages.", "Devices seen: 3"])

    def test_missed_summary_is_sent_up_to_3_hours_late_then_skipped(self):
        self.summary_on()
        self.assertEqual(len(self.plan([], clock(22, 59))), 1)                               # started again at 22:59
        self.summary_on()
        self.state = alerts.calm_state()
        self.assertEqual(self.plan([], clock(23, 1)), [])                                    # 3 h 1 min late: skipped
        self.assertEqual(self.plan([], clock(23, 2)), [])
        self.assertEqual(len(self.plan([], clock(20, day=1))), 1)

    def test_turned_on_after_todays_time_waits_for_tomorrow(self):
        self.summary_on(since=clock(20, 30)[0])
        self.assertEqual(self.plan([], clock(20, 31)), [])
        self.assertEqual(len(self.plan([], clock(20, day=1))), 1)

    def test_summary_in_quiet_hours_comes_with_their_end(self):
        self.settings = {"quiet": dict(NIGHT["quiet"]), "summary": {"on": True, "at": "05:00", "since": 0}}
        self.plan([offline("NAS")], clock(4))
        self.assertEqual(self.plan([], clock(5)), [])
        out = self.plan([], clock(7))                                                        # 2 hours after 05:00, merged
        self.assertEqual(self.titles(out), [("p1", "Daily summary and 1 alert from quiet hours")])
        self.assertRegex(out[0][1]["text"], r"NAS is offline\n\nDevices seen: 14")
        self.assertEqual(self.asked, [(clock(7)[0] - 86400, clock(7)[0])])
        self.assertEqual(self.plan([], clock(8)), [])

    def test_summary_on_the_end_of_quiet_hours_is_one_message(self):
        self.settings = {"quiet": dict(NIGHT["quiet"]), "summary": {"on": True, "at": "07:00", "since": 0}}
        self.plan([offline("NAS")], clock(2))
        self.assertEqual(self.titles(self.plan([], clock(7))), [("p1", "Daily summary and 1 alert from quiet hours")])

    def test_summary_before_midnight_inside_quiet_hours_comes_next_morning(self):
        self.settings = {"quiet": dict(NIGHT["quiet"]), "summary": {"on": True, "at": "23:30", "since": 0}}
        self.assertEqual(self.plan([], clock(23, 30)), [])
        out = self.plan([], clock(7, day=1))                                                 # 7.5 hours later: no 3-hour rule
        self.assertEqual(self.titles(out), [("p1", "Your daily summary")])

    def test_desktop_never_takes_a_new_version(self):
        self.channels = [alerts.DESKTOP]
        self.assertEqual(self.plan([{"event": "update", "time": 0, "version": "1.2.0", "level": "important"}], clock(12)), [])

    def test_webhook_gets_each_alert_of_a_group(self):
        group = alerts.one([joined("TV", BASE + 5), offline("NAS", BASE + 6)], "http://cn")
        data = alerts.hook_data(group)
        self.assertEqual((data["event"], data["level"], [a["event"] for a in data["alerts"]]), ("group", "important", ["joined", "offline"]))


class CalmFile(Base):
    """#43: alerts.json keeps held alerts and the hourly counts across a restart, written at once."""

    def test_written_at_once_and_read_again_then_reset_empties_it(self):
        path = support.SANDBOX / self.id() / "alerts.json"
        self.store.configure({"quiet": {"on": True}})
        first = Alerts(self.store, self.secrets_file, state_path=path)
        first.channels = mock.Mock(return_value=[PHONE])
        night = support.local_epoch(2026, 12, 11, 2)
        first.send([offline("NAS", night)], now=night)
        saved = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual([a["device"]["name"] for a in saved["held"]], ["NAS"])
        again = Alerts(self.store, self.secrets_file, state_path=path)                      # restarted
        self.assertEqual(again.calm["held"], first.calm["held"])
        again.forget()
        self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["held"], [])

    def test_a_broken_file_starts_fresh(self):
        path = support.SANDBOX / self.id() / "alerts.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{"held": [{"event": "offline"}, 7], "hours": {"p1": [1, "x", false]}, "more": -3}', encoding="utf-8")
        self.assertEqual(Alerts(self.store, state_path=path).calm, alerts.calm_state())


class AlertButtons(Base):
    """#44: ntfy buttons. One new device: "Open" and "It's mine" (server mode, a one-time code made as it is sent);
    several new devices and summaries: "Open" only; other channels get the link only."""

    def setUp(self):
        super().setUp()
        self.path = support.SANDBOX / self.id() / "alerts.json"
        self.alerts = Alerts(self.store, self.secrets_file, server=True, state_path=self.path)
        self.alerts.stop = NoWait()

    def actions(self, n=0):
        return json.loads(self.fake.got[n]["body"]).get("actions")

    def test_one_new_device_gets_open_and_its_mine(self):
        channel = self.add()
        self.alerts.deliver(channel["id"], ALERT)
        open_it, mine = self.actions()
        self.assertEqual(open_it, {"action": "view", "label": "Open", "url": ALERT["link"], "clear": True})
        self.assertEqual({k: mine[k] for k in ("action", "label", "url", "method", "headers", "clear")}, {
            "action": "http", "label": "It's mine", "url": "http://192.168.1.20:8765/api/alert-action", "method": "POST",
            "headers": {"X-ClarityNet": "1", "Content-Type": "application/json"}, "clear": True})
        code = json.loads(mine["body"])["code"]
        saved = self.path.read_text(encoding="utf-8")                  # kept at once, as a hash only
        self.assertNotIn(code, saved)
        self.assertEqual([c["key"] for c in json.loads(saved)["codes"]], ["aa:bb:cc:dd:ee:ff"])
        again = Alerts(self.store, self.secrets_file, server=True, state_path=self.path)      # after a restart
        self.assertEqual(again.use_code(code), ("aa:bb:cc:dd:ee:ff", "known"))
        self.assertTrue(json.loads(self.path.read_text(encoding="utf-8"))["codes"][0]["used"])
        self.assertNotIn("code", ALERT)                                 # the shared alert is never changed

    def test_one_code_for_all_tries_and_one_per_message(self):
        channel = self.add()
        self.fake.answers = [503, 200]
        self.alerts.deliver(channel["id"], ALERT)
        self.alerts.deliver(channel["id"], ALERT)
        codes = [json.loads(self.actions(n)[1]["body"])["code"] for n in range(3)]
        self.assertEqual(codes[0], codes[1])
        self.assertNotEqual(codes[1], codes[2])
        self.assertEqual(len(self.alerts.codes.items), 2)

    def test_several_new_devices_and_summaries_get_open_only(self):
        channel = self.add()
        group = alerts.one([joined("TV"), joined("iPhone")], "http://192.168.1.20:8765")
        self.assertEqual(group["link"], "http://192.168.1.20:8765/#filter=new")
        self.alerts.deliver(channel["id"], group)
        self.assertEqual(self.actions(), [{"action": "view", "label": "Open", "url": "http://192.168.1.20:8765/#filter=new", "clear": True}])
        quiet = alerts.summary(PHONE, [joined("TV")], 0, None, None, BASE, "http://192.168.1.20:8765")
        self.alerts.deliver(channel["id"], quiet)
        self.assertEqual([a["label"] for a in self.actions(1)], ["Open"])
        self.assertEqual(alerts.one([joined("TV"), offline("NAS")], "http://cn")["link"], "http://cn")   # a mixed group: the page
        self.assertEqual(self.alerts.codes.items, {})

    def test_other_channels_get_the_link_only(self):
        channel = self.hook()
        self.alerts.deliver(channel["id"], ALERT)
        body = json.loads(self.fake.got[0]["body"])
        self.assertEqual(body["link"], ALERT["link"])
        self.assertNotIn("code", json.dumps(body))
        self.assertEqual(self.alerts.codes.items, {})

    def test_reset_empties_the_codes(self):
        self.alerts.deliver(self.add()["id"], ALERT)
        self.alerts.forget()
        self.assertEqual(json.loads(self.path.read_text(encoding="utf-8"))["codes"], [])


if __name__ == "__main__":
    unittest.main()
