"""
End-to-end tests: start the Worker with `pywrangler dev` and send it requests.

A small local server plays both Cloudflare Access (the public signing keys) and
the TRMNL webhook, so nothing outside this computer is contacted by the Worker.

Run with:  uv run python -m unittest discover -s tests -v
Needs Node.js and the openssl command.
"""

import base64
import json
import os
import re
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
AUTHORS = {"me@example.com": "Alex", "partner@example.com": "Sam"}


# ---------------------------------------------------------------------------
# Signing Access tokens
# ---------------------------------------------------------------------------


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class SigningKey:
    def __init__(self, folder, name):
        self.path = str(Path(folder) / f"{name}.pem")
        openssl("genrsa", "-out", self.path, "2048")

    def public_jwk(self, kid):
        modulus = openssl("rsa", "-in", self.path, "-noout", "-modulus").decode()
        n = bytes.fromhex(modulus.strip().split("=")[1])
        return {"kid": kid, "kty": "RSA", "alg": "RS256", "e": "AQAB", "n": b64url(n)}

    def sign(self, text):
        return openssl("dgst", "-sha256", "-sign", self.path, stdin=text.encode())


def openssl(*args, stdin=None):
    return subprocess.run(["openssl", *args], input=stdin, capture_output=True, check=True).stdout


def make_token(key, claims, kid="test-key", alg="RS256"):
    header = b64url(json.dumps({"alg": alg, "kid": kid}).encode())
    payload = b64url(json.dumps(claims).encode())
    return f"{header}.{payload}.{b64url(key.sign(f'{header}.{payload}'))}"


# ---------------------------------------------------------------------------
# The fake Access + TRMNL server, and the Worker itself
# ---------------------------------------------------------------------------


class FakeServices:
    """GET returns the Access signing keys, POST is the TRMNL webhook."""

    def __init__(self, jwk):
        self.webhook_status = 200
        self.webhook_calls = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.reply(200, {"keys": [jwk]})

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                fake.webhook_calls.append(json.loads(body)["merge_variables"])
                self.reply(fake.webhook_status, {"message": "from the fake webhook"})

            def reply(self, status, data):
                self.send_response(status)
                self.end_headers()
                self.wfile.write(json.dumps(data).encode())

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Worker:
    """The Worker running in `pywrangler dev`, with its own settings and empty storage."""

    def __init__(self, folder, settings):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        self.log_path = Path(folder) / "worker.log"
        env_file = Path(folder) / "settings.env"
        env_file.write_text("".join(f"{name}='{value}'\n" for name, value in settings.items()))
        command = ["pywrangler", "dev", "--ip", "127.0.0.1", "--port", str(port), "--test-scheduled"]
        command += ["--env-file", str(env_file), "--persist-to", str(Path(folder) / "state")]
        with open(self.log_path, "w") as log:
            self.process = subprocess.Popen(
                command, cwd=REPO, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
        try:
            self.wait_until_ready()
        except BaseException:
            self.close()
            raise

    def log(self):
        return self.log_path.read_text()

    def wait_until_ready(self):
        deadline = time.time() + 180
        while time.time() < deadline and self.process.poll() is None:
            try:
                self.request("/")
                return
            except OSError:
                time.sleep(1)
        raise RuntimeError(f"the Worker did not start:\n{self.log()}")

    def request(self, path, token=None, form=None, origin=None):
        """Send a GET, or a POST if `form` is given. Returns (status, body, headers)."""
        headers = {}
        if token:
            headers["Cf-Access-Jwt-Assertion"] = token
        if origin:
            headers["Origin"] = origin
        data = None if form is None else urllib.parse.urlencode(form).encode()
        request = urllib.request.Request(self.url + path, data=data, headers=headers)
        try:
            response = OPENER.open(request, timeout=60)
        except urllib.error.HTTPError as error:  # also redirects, see NoRedirects
            response = error
        with response:
            return response.status, response.read().decode(), response.headers

    def close(self):
        try:
            os.killpg(self.process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        self.process.wait(timeout=30)


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirects)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class BoardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.addClassCleanup(folder.cleanup)
        cls.key = SigningKey(folder.name, "access")
        cls.other_key = SigningKey(folder.name, "other")
        cls.fake = FakeServices(cls.key.public_jwk("test-key"))
        cls.addClassCleanup(cls.fake.close)
        cls.worker = Worker(
            folder.name,
            {
                "TEAM_DOMAIN": cls.fake.url,
                "POLICY_AUD": "test-audience",
                "AUTHORS": json.dumps(AUTHORS),
                "TRMNL_WEBHOOK_URL": cls.fake.url + "/webhook",
                "TRMNL_MAX_BYTES": "5000",
            },
        )
        cls.addClassCleanup(cls.worker.close)

    def setUp(self):
        self.fake.webhook_status = 200
        self.token = make_token(self.key, self.claims())
        for note_id in self.note_ids():
            self.delete(note_id)
        self.fake.webhook_calls.clear()

    def claims(self, **changes):
        claims = {
            "email": "Me@Example.com",  # Access may keep capitals, AUTHORS is lower case
            "iss": self.fake.url,
            "aud": ["test-audience"],
            "exp": int(time.time()) + 600,
        }
        return {**claims, **changes}

    def board(self):
        status, page, _ = self.worker.request("/", self.token)
        self.assertEqual(status, 200)
        return page

    def note_ids(self):
        return re.findall(r"/notes/([0-9a-f]+)/delete", self.board())

    def add(self, text, token=None):
        status, _, _ = self.worker.request("/notes", token or self.token, {"text": text})
        self.assertEqual(status, 303)

    def delete(self, note_id):
        status, _, _ = self.worker.request(f"/notes/{note_id}/delete", self.token, {})
        self.assertEqual(status, 303)

    def run_cron(self):
        self.worker.request("/cdn-cgi/handler/scheduled?cron=*/10+*+*+*+*")

    # Access tokens

    def assert_refused(self, token, reason):
        status, body, _ = self.worker.request("/", token)
        self.assertEqual(status, 403, body)
        self.assertIn(reason, body)

    def test_valid_token_is_accepted(self):
        self.assertIn("Signed in as Alex", self.board())

    def test_bad_tokens_are_refused(self):
        hour_ago = int(time.time()) - 3600
        good = self.claims()
        header, _, signature = self.token.split(".")
        changed = b64url(json.dumps(self.claims(email="partner@example.com")).encode())
        list_header = f"{b64url(b'[]')}.{b64url(b'{}')}.AAAA"
        cases = {
            "missing": (None, "no Cloudflare Access token"),
            "malformed": ("garbage", "malformed"),
            "header is not an object": (list_header, "malformed"),
            "expired": (make_token(self.key, self.claims(exp=hour_ago)), "expired"),
            "not valid yet": (make_token(self.key, self.claims(nbf=good["exp"])), "not valid yet"),
            "other application": (make_token(self.key, self.claims(aud=["x"])), "another Access app"),
            "other team": (make_token(self.key, self.claims(iss="https://x")), "another Access team"),
            "unknown key": (make_token(self.key, good, kid="other"), "unknown key"),
            "forged signature": (make_token(self.other_key, good), "bad token signature"),
            "changed payload": (f"{header}.{changed}.{signature}", "bad token signature"),
            "no algorithm": (make_token(self.key, good, alg="none"), "algorithm"),
            "stranger": (make_token(self.key, self.claims(email="x@example.com")), "not in AUTHORS"),
        }
        for name, (token, reason) in cases.items():
            with self.subTest(name):
                self.assert_refused(token, reason)

    def test_adding_a_note_needs_a_token(self):
        status, _, _ = self.worker.request("/notes", None, {"text": "hi"})
        self.assertEqual(status, 403)
        self.assertEqual(self.fake.webhook_calls, [])

    # Notes

    def test_note_is_listed_and_sent_to_trmnl(self):
        self.add("Buy <b>milk</b>")
        page = self.board()
        self.assertIn("Buy &lt;b&gt;milk&lt;/b&gt;", page)
        self.assertNotIn("<b>milk", page)
        self.assertIn("Display updated", page)
        self.assertEqual(len(self.fake.webhook_calls), 1)
        sent = self.fake.webhook_calls[0]
        self.assertEqual(sent["total"], 1)
        self.assertEqual(sent["notes"][0]["text"], "Buy <b>milk</b>")
        self.assertEqual(sent["notes"][0]["author"], "Alex")

    def test_newest_note_is_first_and_author_comes_from_the_token(self):
        self.add("first")
        self.add("one\r\ntwo é", make_token(self.key, self.claims(email="partner@example.com")))
        notes = self.fake.webhook_calls[-1]["notes"]
        self.assertEqual([n["text"] for n in notes], ["one\ntwo é", "first"])
        self.assertEqual([n["author"] for n in notes], ["Sam", "Alex"])

    def test_empty_and_long_notes_are_rejected(self):
        for text, message in [("   ", "empty"), ("a" * 281, "280")]:
            with self.subTest(message):
                status, body, _ = self.worker.request("/notes", self.token, {"text": text})
                self.assertEqual(status, 400)
                self.assertIn(message, body)
        self.assertEqual(self.note_ids(), [])

    def test_delete(self):
        self.add("stays")
        self.add("goes")
        self.delete(self.note_ids()[0])
        self.assertEqual([n["text"] for n in self.fake.webhook_calls[-1]["notes"]], ["stays"])
        calls = len(self.fake.webhook_calls)
        self.delete("ffffff")  # unknown note: nothing to update
        self.assertEqual(len(self.fake.webhook_calls), calls)

    def test_oldest_notes_are_dropped_to_fit_the_size_limit(self):
        for i in range(22):
            self.add(f"Note {i} " + "é" * 100)
        sent = self.fake.webhook_calls[-1]
        self.assertLessEqual(len(json.dumps(sent, separators=(",", ":"))), 5000)
        self.assertEqual(sent["total"], 22)
        self.assertGreater(len(sent["notes"]), 0)
        self.assertLess(len(sent["notes"]), 20)
        self.assertTrue(sent["notes"][0]["text"].startswith("Note 21 "))

    # TRMNL failures

    def test_failed_update_is_shown_and_retried(self):
        self.fake.webhook_status = 429
        self.add("hello")
        self.assertIn("rate limit", self.board())
        self.fake.webhook_status = 200
        self.run_cron()
        self.assertEqual(len(self.fake.webhook_calls), 2)
        self.assertIn("Display updated", self.board())
        self.run_cron()  # up to date now, so nothing is sent
        self.assertEqual(len(self.fake.webhook_calls), 2)

    # Requests

    def test_posts_from_other_sites_are_refused(self):
        form = {"text": "hi"}
        status, _, _ = self.worker.request("/notes", self.token, form, "https://evil.example")
        self.assertEqual(status, 403)
        status, _, _ = self.worker.request("/notes", self.token, form, self.worker.url)
        self.assertEqual(status, 303)

    def test_security_headers(self):
        for token in (self.token, None):
            _, _, headers = self.worker.request("/", token)
            self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
            self.assertEqual(headers["X-Frame-Options"], "DENY")
            self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
            self.assertEqual(headers["Cache-Control"], "no-store")

    def test_unknown_page(self):
        self.assertEqual(self.worker.request("/nope", self.token)[0], 404)


class LocalDevelopmentTest(unittest.TestCase):
    """Signed in with DEV_AUTH_EMAIL, and with a webhook URL that can't work."""

    def test_dev_sign_in_and_webhook_url_stays_secret(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            settings = {
                "AUTHORS": json.dumps(AUTHORS),
                "DEV_AUTH_EMAIL": "me@example.com",
                "TRMNL_WEBHOOK_URL": "not-a-url/SECRET-PART",
            }
            worker = Worker(folder, settings)
            self.addCleanup(worker.close)
            self.assertEqual(worker.request("/notes", form={"text": "hi"})[0], 303)
            _, page, _ = worker.request("/")
            self.assertIn("Signed in as Alex", page)
            self.assertIn("could not reach TRMNL", page)
            self.assertNotIn("SECRET-PART", page)
            self.assertNotIn("SECRET-PART", worker.log())


if __name__ == "__main__":
    unittest.main()
