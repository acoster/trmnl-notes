"""
Shared notes board for a TRMNL e-ink display.

A Cloudflare Python Worker that:

  * serves a small web page to list, add and delete notes,
  * keeps the notes in Workers KV, as one JSON list under the key "notes",
  * checks the Cloudflare Access JWT on every request and takes the author from it,
  * sends the current list to a TRMNL private plugin webhook after every change.

Settings, from wrangler.toml [vars] or secrets (see README.md):

  TEAM_DOMAIN        https://<your-team>.cloudflareaccess.com
  POLICY_AUD         Application Audience (AUD) tag of the Access application
  AUTHORS            JSON object of allowed emails and display names,
                     e.g. {"me@example.com": "Alex", "you@example.com": "Sam"}
  TRMNL_WEBHOOK_URL  the private plugin's webhook URL (a secret)
  TRMNL_MAX_BYTES    TRMNL's payload limit: 5000, or 10000 with TRMNL+
  DEV_AUTH_EMAIL     local development only, see authenticate()
"""

import base64
import html
import json
import re
import secrets
import time
from string import Template
from urllib.parse import parse_qs, urlparse

from js import Object, crypto, fetch
from pyodide.ffi import to_js as _to_js
from workers import Response, WorkerEntrypoint

NOTES_KEY = "notes"  # KV key holding the list of notes, newest first
SYNC_KEY = "sync"  # KV key holding the result of the last TRMNL update

MAX_NOTE_LENGTH = 280  # characters
MAX_NOTES_ON_DISPLAY = 20  # no screen layout shows more than this
DEFAULT_TRMNL_MAX_BYTES = 5000
JWKS_CACHE_SECONDS = 3600
CLOCK_LEEWAY_SECONDS = 60

# Sent with every response: no framing by other sites, no caching of notes, and
# nothing loaded from elsewhere. (The page's own CSS and delete prompt are inline.)
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def now():
    return int(time.time())


def setting(env, name, default=None):
    """Read a var or secret; missing or empty settings give `default`."""
    value = getattr(env, name, None)
    return value if value else default


def to_js(value):
    """Convert Python data to JavaScript, with dicts becoming plain JS objects."""
    return _to_js(value, dict_converter=Object.fromEntries)


def time_ago(timestamp):
    """Short relative time, like the TRMNL screen shows: 'just now', '5m ago'."""
    seconds = now() - timestamp
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{seconds // 60}m ago"
    if seconds < 86400:
        return f"{seconds // 3600}h ago"
    if seconds < 7 * 86400:
        return f"{seconds // 86400}d ago"
    date = time.gmtime(timestamp)
    return f"{date.tm_mday} {time.strftime('%b %Y', date)}"


def text_response(text, status):
    headers = {"Content-Type": "text/plain; charset=utf-8", **SECURITY_HEADERS}
    return Response(text, status=status, headers=headers)


def html_response(page, status=200):
    headers = {"Content-Type": "text/html; charset=utf-8", **SECURITY_HEADERS}
    return Response(page, status=status, headers=headers)


def redirect(location):
    return Response("", status=303, headers={"Location": location, **SECURITY_HEADERS})


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------
# A note is {"id": "3f9a0c1d2b4e", "text": "...", "author": "Alex",
#            "email": "me@example.com", "created": 1766073600}


async def load_notes(env):
    raw = await env.NOTES.get(NOTES_KEY)
    return json.loads(raw) if raw else []


async def save_notes(env, notes):
    await env.NOTES.put(NOTES_KEY, json.dumps(notes))


async def load_sync(env):
    raw = await env.NOTES.get(SYNC_KEY)
    return json.loads(raw) if raw else None


# ---------------------------------------------------------------------------
# Cloudflare Access
# ---------------------------------------------------------------------------
# Access signs a JWT for every request it lets through and passes it in the
# Cf-Access-Jwt-Assertion header. We check its RS256 signature against the
# team's public keys (JWKS) with Web Crypto, then its expiry, issuer and
# audience. The keys are cached for the life of the Worker instance.


class AuthError(Exception):
    pass


_signing_keys = {}  # key id ("kid") -> Web Crypto public key
_keys_fetched_at = 0


def b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def team_domain(env):
    return setting(env, "TEAM_DOMAIN", "").rstrip("/")


async def fetch_signing_keys(env):
    global _keys_fetched_at
    response = await fetch(team_domain(env) + "/cdn-cgi/access/certs")
    if not response.ok:
        raise AuthError(f"could not fetch Access keys (HTTP {response.status})")
    jwks = json.loads(await response.text())

    keys = {}
    for jwk in jwks.get("keys", []):
        if jwk.get("kty") != "RSA":
            continue
        keys[jwk["kid"]] = await crypto.subtle.importKey(
            "jwk",
            to_js({"kty": "RSA", "n": jwk["n"], "e": jwk["e"], "ext": True}),
            to_js({"name": "RSASSA-PKCS1-v1_5", "hash": "SHA-256"}),
            False,
            to_js(["verify"]),
        )
    _signing_keys.clear()
    _signing_keys.update(keys)
    _keys_fetched_at = now()


async def signing_key(env, kid):
    age = now() - _keys_fetched_at
    # Refetch when the cache is old, or when Access has rotated to a key we
    # have not seen (at most once a minute, so bad tokens can't flood it).
    if age > JWKS_CACHE_SECONDS or (kid not in _signing_keys and age > 60):
        await fetch_signing_keys(env)
    if kid not in _signing_keys:
        raise AuthError("token signed with an unknown key")
    return _signing_keys[kid]


async def verify_access_jwt(env, token):
    """Return the token's claims, or raise AuthError."""
    try:
        header_b64, payload_b64, signature_b64 = token.split(".")
        header = json.loads(b64url_decode(header_b64))
        claims = json.loads(b64url_decode(payload_b64))
        signature = b64url_decode(signature_b64)
        signed_part = f"{header_b64}.{payload_b64}".encode("ascii")
    except ValueError:
        raise AuthError("malformed token")
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise AuthError("malformed token")

    if header.get("alg") != "RS256":
        raise AuthError("unexpected token algorithm")

    key = await signing_key(env, str(header.get("kid")))
    valid = await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5", key, to_js(signature), to_js(signed_part)
    )
    if not valid:
        raise AuthError("bad token signature")

    t = now()
    if claims.get("exp", 0) + CLOCK_LEEWAY_SECONDS < t:
        raise AuthError("token expired")
    if claims.get("nbf", 0) - CLOCK_LEEWAY_SECONDS > t:
        raise AuthError("token not valid yet")
    if claims.get("iss") != team_domain(env):
        raise AuthError("token from another Access team")
    audiences = claims.get("aud")
    if isinstance(audiences, str):
        audiences = [audiences]
    expected = setting(env, "POLICY_AUD")
    if expected not in (audiences or []):
        # Neither value is secret, and the signature has already been checked.
        raise AuthError(
            f"token for another Access application (token audience: "
            f"{', '.join(audiences or [])}; POLICY_AUD: {expected})"
        )
    return claims


async def authenticate(request, env):
    """Return {"email", "name"} for the signed-in user, or raise AuthError."""
    authors = {
        email.lower(): name for email, name in json.loads(setting(env, "AUTHORS", "{}")).items()
    }

    # For `wrangler dev` only: DEV_AUTH_EMAIL (in .dev.vars) signs you in
    # without Access, and only when the page is opened on localhost.
    dev_email = setting(env, "DEV_AUTH_EMAIL")
    if dev_email and urlparse(request.url).hostname in ("localhost", "127.0.0.1"):
        email = dev_email.lower()
    else:
        token = request.headers.get("Cf-Access-Jwt-Assertion")
        if not token:
            raise AuthError("no Cloudflare Access token")
        claims = await verify_access_jwt(env, token)
        email = (claims.get("email") or "").lower()

    if email not in authors:
        raise AuthError(f"{email or 'this identity'} is not in AUTHORS")
    return {"email": email, "name": authors[email]}


# ---------------------------------------------------------------------------
# TRMNL
# ---------------------------------------------------------------------------


def stored_size(data):
    """
    Bytes TRMNL counts against its limit for this data, erring on the high side.

    TRMNL measures the JSON it stores. Its serializer may write non-ASCII
    characters and <, >, & as \\uXXXX escapes, so count them that way.
    """
    text = json.dumps(data, separators=(",", ":"))  # escapes non-ASCII as \uXXXX
    return len(text) + 5 * sum(text.count(c) for c in "<>&")


def trmnl_merge_variables(notes, max_bytes):
    """The newest notes that fit in max_bytes, newest first."""
    shown = [
        {"text": note["text"], "author": note["author"], "created": note["created"]}
        for note in notes[:MAX_NOTES_ON_DISPLAY]
    ]
    while True:
        merge_variables = {"notes": shown, "total": len(notes), "updated": now()}
        if not shown or stored_size(merge_variables) <= max_bytes:
            return merge_variables
        shown = shown[:-1]  # drop the oldest note and try again


async def push_to_trmnl(env, notes):
    """Send the notes to the TRMNL webhook and remember how it went."""
    url = setting(env, "TRMNL_WEBHOOK_URL")
    max_bytes = int(setting(env, "TRMNL_MAX_BYTES", DEFAULT_TRMNL_MAX_BYTES))
    body = json.dumps({"merge_variables": trmnl_merge_variables(notes, max_bytes)})

    sync = {"ok": False, "at": now()}
    if not url:
        sync["error"] = "TRMNL_WEBHOOK_URL is not set"
    else:
        try:
            response = await fetch(
                url,
                to_js(
                    {
                        "method": "POST",
                        "headers": {"Content-Type": "application/json"},
                        "body": body,
                    }
                ),
            )
            if response.ok:
                sync["ok"] = True
            elif response.status == 429:
                sync["error"] = "TRMNL rate limit reached (12 updates an hour)"
            elif response.status == 422:  # TRMNL says why, e.g. payload too large
                detail = (await response.text())[:200]
                sync["error"] = f"TRMNL rejected the notes: {detail}"
            else:
                sync["error"] = f"TRMNL answered HTTP {response.status}"
        except Exception as error:
            # Don't show the error's text: it can contain the secret webhook URL.
            sync["error"] = f"could not reach TRMNL ({type(error).__name__}), check TRMNL_WEBHOOK_URL"

    if not sync["ok"]:
        print(f"TRMNL update failed: {sync['error']}")
    await env.NOTES.put(SYNC_KEY, json.dumps(sync))
    return sync


# ---------------------------------------------------------------------------
# Web page
# ---------------------------------------------------------------------------

PAGE = Template("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Notes</title>
<style>
  :root { color-scheme: light dark; --ink: #1a1a1a; --paper: #f7f6f2; --line: #d8d6cf; --muted: #6b6963; --warn: #8a3b12; }
  @media (prefers-color-scheme: dark) {
    :root { --ink: #ecebe6; --paper: #1b1b1a; --line: #3a3936; --muted: #a09d95; --warn: #f0a070; }
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--paper); color: var(--ink);
         font: 17px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
  main { max-width: 38rem; margin: 0 auto; padding: 1.25rem 1rem 3rem; }
  header { display: flex; justify-content: space-between; align-items: baseline; gap: 1rem; }
  h1 { font-size: 1.6rem; margin: 0 0 1rem; letter-spacing: -0.01em; }
  .who { color: var(--muted); font-size: 0.9rem; }
  form.add { display: grid; gap: 0.5rem; margin-bottom: 0.5rem; }
  textarea { width: 100%; min-height: 5.5rem; padding: 0.7rem 0.8rem; font: inherit; color: inherit;
             background: transparent; border: 1px solid var(--line); border-radius: 8px; resize: vertical; }
  textarea:focus { outline: 2px solid var(--ink); outline-offset: 1px; }
  .row { display: flex; justify-content: space-between; align-items: center; gap: 1rem; }
  .hint { color: var(--muted); font-size: 0.85rem; }
  button { font: inherit; cursor: pointer; border-radius: 8px; }
  .primary { padding: 0.55rem 1.3rem; background: var(--ink); color: var(--paper); border: 0; font-weight: 600; }
  .status { font-size: 0.85rem; color: var(--muted); margin: 0.25rem 0 1.5rem; }
  .status.warn, .error { color: var(--warn); }
  .error { margin: 0 0 0.75rem; font-weight: 600; }
  ul { list-style: none; margin: 0; padding: 0; border-top: 1px solid var(--line); }
  li { display: flex; gap: 0.75rem; justify-content: space-between; align-items: flex-start;
       padding: 0.9rem 0; border-bottom: 1px solid var(--line); }
  .text { margin: 0; white-space: pre-wrap; overflow-wrap: anywhere; }
  .meta { margin-top: 0.2rem; color: var(--muted); font-size: 0.85rem; }
  .delete { padding: 0.3rem 0.7rem; background: transparent; color: var(--muted);
            border: 1px solid var(--line); font-size: 0.85rem; }
  .delete:hover { color: var(--ink); border-color: var(--ink); }
  .empty { color: var(--muted); padding: 1.5rem 0; text-align: center; }
</style>
</head>
<body>
<main>
  <header>
    <h1>Notes</h1>
    <span class="who">Signed in as $name</span>
  </header>
  $error
  <form class="add" method="post" action="/notes">
    <textarea name="text" maxlength="$max_length" required placeholder="Write a note"
              aria-label="New note">$draft</textarea>
    <div class="row">
      <span class="hint">Up to $max_length characters</span>
      <button class="primary" type="submit">Add note</button>
    </div>
  </form>
  $status
  $notes
</main>
</body>
</html>
""")

NOTE_ITEM = Template("""<li>
      <div>
        <p class="text">$text</p>
        <div class="meta">$author &middot; <time datetime="$iso" title="$iso">$ago</time></div>
      </div>
      <form method="post" action="/notes/$id/delete" onsubmit="return confirm('Delete this note?')">
        <button class="delete" type="submit">Delete</button>
      </form>
    </li>""")


def render_sync_status(sync):
    if sync is None:
        return ""
    if sync["ok"]:
        return f'<p class="status">Display updated {time_ago(sync["at"])}.</p>'
    return (
        f'<p class="status warn">Display not updated: {html.escape(sync["error"])}. '
        "Retrying every 10 minutes.</p>"
    )


def render_page(user, notes, sync, error="", draft=""):
    if notes:
        items = [
            NOTE_ITEM.substitute(
                id=note["id"],
                text=html.escape(note["text"]),
                author=html.escape(note["author"]),
                iso=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(note["created"])),
                ago=time_ago(note["created"]),
            )
            for note in notes
        ]
        notes_html = "<ul>\n    " + "\n    ".join(items) + "\n  </ul>"
    else:
        notes_html = '<p class="empty">No notes yet.</p>'

    return PAGE.substitute(
        name=html.escape(user["name"]),
        error=f'<p class="error">{html.escape(error)}</p>' if error else "",
        draft=html.escape(draft),
        max_length=MAX_NOTE_LENGTH,
        status=render_sync_status(sync),
        notes=notes_html,
    )


# ---------------------------------------------------------------------------
# Request handling
# ---------------------------------------------------------------------------


def same_origin(request):
    """Refuse form posts sent from other sites (a CSRF guard)."""
    origin = request.headers.get("Origin")
    if origin is None:
        return True
    url = urlparse(request.url)
    return origin == f"{url.scheme}://{url.netloc}"


class Default(WorkerEntrypoint):
    async def fetch(self, request):
        try:
            user = await authenticate(request, self.env)
        except AuthError as error:
            return text_response(f"Forbidden: {error}", 403)

        path = urlparse(request.url).path
        if request.method == "GET" and path == "/":
            return await self.show_board(user)

        if request.method == "POST":
            if not same_origin(request):
                return text_response("Forbidden: cross-site request", 403)
            if path == "/notes":
                return await self.add_note(request, user)
            match = re.fullmatch(r"/notes/([0-9a-f]+)/delete", path)
            if match:
                return await self.delete_note(match.group(1))

        return text_response("Not found", 404)

    async def scheduled(self, controller, env, ctx):
        """Cron trigger: retry the TRMNL update if the last one failed."""
        sync = await load_sync(self.env)
        if sync is not None and not sync["ok"]:
            await push_to_trmnl(self.env, await load_notes(self.env))

    async def show_board(self, user, error="", draft="", status=200):
        notes = await load_notes(self.env)
        sync = await load_sync(self.env)
        return html_response(render_page(user, notes, sync, error, draft), status)

    async def add_note(self, request, user):
        form = parse_qs(await request.text())
        text = form.get("text", [""])[0].replace("\r\n", "\n").strip()
        if not text:
            return await self.show_board(user, error="The note is empty.", status=400)
        if len(text) > MAX_NOTE_LENGTH:
            return await self.show_board(
                user,
                error=f"Notes can be up to {MAX_NOTE_LENGTH} characters.",
                draft=text,
                status=400,
            )

        note = {
            "id": secrets.token_hex(6),
            "text": text,
            "author": user["name"],
            "email": user["email"],
            "created": now(),
        }
        notes = [note] + await load_notes(self.env)
        await save_notes(self.env, notes)
        await push_to_trmnl(self.env, notes)
        return redirect("/")

    async def delete_note(self, note_id):
        notes = await load_notes(self.env)
        remaining = [note for note in notes if note["id"] != note_id]
        if len(remaining) != len(notes):
            await save_notes(self.env, remaining)
            await push_to_trmnl(self.env, remaining)
        return redirect("/")
