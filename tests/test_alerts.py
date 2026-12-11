# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""alerts.py: ntfy and webhook places, retries, the test button, secrets.json and the log. Every request goes to a
fake server on this computer, never to the internet."""

import contextlib
import hashlib
import hmac
import io
import json
import os
import ssl
import threading
import time
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import support
from claritynet import alerts, log
from claritynet.alerts import Alerts, Invalid, SendError
from claritynet.store import Store

TOKEN = "tk_secret0123456789abcd"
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
        return self.alerts.places()[-1]

    def hook(self, **fields):
        return self.add(**dict({"kind": "webhook", "url": self.fake.url + "/hooks/private-path"}, **fields))


class Ntfy(Base):
    def test_sends_plain_json_with_title_priority_link_and_token(self):
        place = self.add(token=TOKEN, priority=4)
        self.alerts.deliver(place["id"], ALERT)
        sent = self.fake.got[0]
        self.assertEqual(sent["path"], "/")
        self.assertEqual(sent["headers"]["Authorization"], f"Bearer {TOKEN}")
        self.assertEqual(json.loads(sent["body"]), {
            "topic": "claritynet-abcdefgh12345678", "title": "New device on your network",
            "message": f"{NAME}\n192.168.1.9 · Apple", "priority": 4, "markdown": False, "click": ALERT["link"]})
        self.assertEqual(self.alerts.results[place["id"]]["text"], "Sent")

    def test_no_token_no_authorization(self):
        place = self.add()
        self.alerts.deliver(place["id"], dict(ALERT, event="left", link=""))
        sent = self.fake.got[0]
        self.assertNotIn("Authorization", sent["headers"])
        body = json.loads(sent["body"])
        self.assertEqual((body["title"], body["message"], body["priority"]), (f"{NAME} went away", "192.168.1.9 · Apple", 3))
        self.assertNotIn("click", body)

    def test_retries_5xx_with_growing_waits_then_gives_up(self):
        place = self.add()
        self.fake.answers = [503]
        self.alerts.deliver(place["id"], ALERT)
        self.assertEqual(len(self.fake.got), 3)
        self.assertEqual(self.alerts.stop.waits, list(alerts.WAITS))
        last = self.alerts.results[place["id"]]
        self.assertEqual((last["ok"], last["text"]), (False, "ntfy answered 503: the server has a problem"))

    def test_a_5xx_then_success(self):
        place = self.add()
        self.fake.answers = [502, 200]
        self.alerts.deliver(place["id"], ALERT)
        self.assertEqual((len(self.fake.got), self.alerts.results[place["id"]]["ok"]), (2, True))

    def test_403_is_not_tried_again(self):
        place = self.add()
        self.fake.answers = [403]
        self.alerts.deliver(place["id"], ALERT)
        self.assertEqual(len(self.fake.got), 1)
        self.assertEqual(self.alerts.results[place["id"]]["text"], "ntfy answered 403: check the access token")

    def test_redirects_are_not_followed(self):
        place = self.add()
        self.fake.answers = [302]
        self.alerts.deliver(place["id"], ALERT)
        self.assertEqual(len(self.fake.got), 1)
        self.assertEqual(self.alerts.results[place["id"]]["text"], "ntfy answered 302")

    def test_unreachable_and_timeout(self):
        place = self.add(server="http://ntfy.example.com")
        refused = urllib.error.URLError(ConnectionRefusedError())        # quicker than a closed port (Windows tries again)
        with mock.patch.object(alerts.OPENER, "open", side_effect=refused):
            self.alerts.deliver(place["id"], ALERT)
        self.assertEqual(self.alerts.results[place["id"]]["text"], "Can't reach ntfy.example.com")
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
        place = self.hook(secret="s3cret")
        self.alerts.deliver(place["id"], ALERT)
        sent = self.fake.got[0]
        self.assertEqual(sent["path"], "/hooks/private-path")
        body = json.loads(sent["body"])
        self.assertEqual(body, {"event": "joined", "time": "1970-01-12T13:46:40Z", "device": ALERT["device"], "link": ALERT["link"]})
        self.assertEqual(body["device"]["name"], NAME)                      # a JSON string, as typed
        expected = "sha256=" + hmac.new(b"s3cret", sent["body"], hashlib.sha256).hexdigest()
        self.assertEqual(sent["headers"]["X-ClarityNet-Signature"], expected)

    def test_unsigned_without_secret_and_grouped(self):
        place = self.hook()
        many = [dict(ALERT["device"], key=str(n), name=f"Device {n}") for n in range(5)]
        self.alerts.deliver(place["id"], {"event": "joined", "time": 1, "device": many[0], "devices": many, "count": 5, "link": "x"})
        sent = self.fake.got[0]
        self.assertNotIn("X-ClarityNet-Signature", sent["headers"])
        body = json.loads(sent["body"])
        self.assertEqual((body["count"], len(body["devices"]), body["device"]["name"]), (5, 5, "Device 0"))

    def test_404_says_check_the_address(self):
        place = self.hook()
        self.fake.answers = [404]
        self.alerts.deliver(place["id"], ALERT)
        self.assertEqual(self.alerts.results[place["id"]]["text"], "127.0.0.1 answered 404: check the address")

    def test_grouped_words(self):
        many = [{"name": f"D{n}"} for n in range(12)]
        self.assertEqual(alerts.words({"event": "joined", "count": 12, "devices": many}),
                         ("12 new devices on your network", "D0, D1, D2, D3, D4, D5, D6, D7, D8, D9 and 2 more"))
        self.assertEqual(alerts.words({"event": "back", "device": {"name": "TV\nfake line", "ip": "192.168.1.5"}}),
                         ("TV fake line came online", "192.168.1.5"))

    def test_new_sign_in(self):
        """#35: "Someone signed in from a new device", by ntfy (words) and webhook (its own field)."""
        alert = {"event": "signin", "time": 1, "device": None, "signin": {"device": "Chrome on Android", "address": "192.168.1.23"}, "link": "x"}
        self.assertEqual(alerts.words(alert), ("New sign-in to ClarityNet", "Chrome on Android · 192.168.1.23"))
        place = self.hook()
        self.alerts.deliver(place["id"], alert)
        body = json.loads(self.fake.got[0]["body"])
        self.assertEqual((body["event"], body["device"], body["signin"]), ("signin", None, alert["signin"]))

    def test_changes_to_places_are_told(self):
        told = mock.Mock()
        self.alerts.act({"action": "add", "kind": "webhook", "name": "HA", "url": self.fake.url + "/h"}, "", told=told)
        pid = self.alerts.places()[0]["id"]
        self.alerts.act({"action": "edit", "id": pid, "name": "Home"}, "", told=told)
        self.alerts.act({"action": "test", "id": pid}, "", told=told)            # a test changes nothing
        self.alerts.act({"action": "remove", "id": pid}, "", told=told)
        self.assertEqual([(c.args[0], c.args[1]["name"]) for c in told.call_args_list], [("added", "HA"), ("changed", "Home"), ("removed", "Home")])


class Places(Base):
    def test_secrets_stay_in_secrets_json_and_show_masked(self):
        place = self.hook(secret="hmac-key-9876", name="  Home   Assistant ")
        ntfy = self.add(token=TOKEN)
        saved = self.store.path.read_text(encoding="utf-8")
        for secret in (TOKEN, "private-path", "hmac-key-9876"):
            self.assertNotIn(secret, saved)
        self.assertEqual(json.loads(self.secrets_file.read_text(encoding="utf-8"))["places"][ntfy["id"]], {"token": TOKEN})
        if os.name == "posix":
            self.assertEqual(self.secrets_file.stat().st_mode & 0o777, 0o600)
        shown = {p["id"]: p for p in self.alerts.state()}
        self.assertEqual(shown[ntfy["id"]]["token"], "••••abcd")
        self.assertEqual((shown[place["id"]]["url"], shown[place["id"]]["secret"], shown[place["id"]]["site"], shown[place["id"]]["name"]),
                         ("••••path", "••••9876", self.fake.url, "Home Assistant"))
        self.assertNotIn(TOKEN, json.dumps(self.alerts.state()))
        again = Alerts(Store(self.store.path).load(), self.secrets_file)      # after a restart
        self.assertEqual(again.secrets.get(ntfy["id"]), {"token": TOKEN})

    def test_edit_keeps_a_secret_not_sent_and_clears_an_empty_one(self):
        place = self.add(token=TOKEN)
        self.alerts.act({"action": "edit", "id": place["id"], "topic": "new-topic", "priority": 5}, "")
        self.assertEqual(self.alerts.secrets.get(place["id"]), {"token": TOKEN})
        self.assertEqual((self.alerts.places()[0]["topic"], self.alerts.places()[0]["priority"]), ("new-topic", 5))
        self.alerts.act({"action": "edit", "id": place["id"], "token": ""}, "")
        self.assertEqual(self.alerts.secrets.get(place["id"]), {})
        self.alerts.act({"action": "remove", "id": place["id"]}, "")
        self.assertEqual((self.alerts.places(), self.alerts.secrets.data), ([], {}))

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
        for _ in range(alerts.MOST_PLACES):
            self.add()
        with self.assertRaises(Invalid):
            self.add()

    def test_a_removed_place_gets_nothing(self):
        place = self.add()
        self.alerts.act({"action": "remove", "id": place["id"]}, "")
        self.alerts.deliver(place["id"], ALERT)
        self.assertEqual(self.fake.got, [])

    def test_send_queues_for_every_place_in_the_background(self):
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
        place = self.hook(secret="hmac-key-9876")
        self.fake.answers = [500]
        out = io.StringIO()
        with mock.patch.object(log, "server", True), mock.patch.object(alerts, "say", log.say), contextlib.redirect_stdout(out):
            self.alerts.act({"action": "edit", "id": place["id"], "name": "x"}, "")
            self.alerts.deliver(place["id"], ALERT)
            self.alerts.deliver(place["id"], ALERT)            # still failing: said once
            self.fake.answers = [200]
            self.alerts.deliver(place["id"], ALERT)
        text = out.getvalue()
        self.assertIn("Alert place changed: webhook (127.0.0.1)", text)
        self.assertEqual(text.count("Alert to webhook (127.0.0.1) failed: 127.0.0.1 answered 500"), 1)
        self.assertIn("Alerts to webhook (127.0.0.1) work again", text)
        for secret in ("private-path", "hmac-key-9876", "/hooks"):
            self.assertNotIn(secret, text)


if __name__ == "__main__":
    unittest.main()
