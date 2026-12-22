# Notes for TRMNL

A small shared notes board for a TRMNL e-ink display. Two people add and delete short notes
from a web page; the display shows them newest first, with author and relative time.

- `src/index.py` is a Cloudflare Python Worker. It serves the web page, stores the notes in
  Workers KV, and sends the list to a TRMNL private plugin webhook after every change.
- Cloudflare Access sits in front of the Worker. The Worker also checks the Access token on
  every request itself, and takes each note's author from the signed-in identity.
- `trmnl/src/` holds the plugin markup (Liquid, TRMNL framework) for the full, half and
  quadrant layouts.

The Worker uses only the Python standard library and the Workers runtime (KV, `fetch` and
Web Crypto through the FFI). There are no third-party runtime packages.

## How it works

```
phone / laptop ──> Cloudflare Access ──> Worker ──> KV  (key "notes": JSON list, newest first)
                                            │
                                            └─ POST merge_variables ──> TRMNL webhook ──> display
```

- **Auth.** Access adds a signed JWT to each request in the `Cf-Access-Jwt-Assertion` header.
  The Worker verifies its RS256 signature against your team's public keys
  (`https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`), then the expiry, issuer
  (`TEAM_DOMAIN`) and audience (`POLICY_AUD`). The token's email must be in `AUTHORS`, which
  also gives the display name. Requests without a valid token get a 403, so the Worker stays
  closed even if Access is misconfigured.
- **Display updates.** After each add or delete the Worker POSTs
  `{"merge_variables": {"notes": [...], "total": N, "updated": <unix time>}}` to the webhook.
  TRMNL stores at most 5 KB (10 KB with TRMNL+), counted on the stored JSON. The Worker sends
  at most 20 notes and drops the oldest until the payload fits `TRMNL_MAX_BYTES`. It counts
  non-ASCII characters and `<`, `>`, `&` as 6-byte `\uXXXX` escapes, so its count is never
  below TRMNL's. The screen shows as many of them as fit, newest first, and the title bar shows
  `total`, which counts every note on the board.
- **Rate limit.** TRMNL accepts 12 webhook calls an hour (30 with TRMNL+). If an update fails,
  the web page says so. A cron trigger then retries every 10 minutes until an update succeeds.
  It sends nothing while the display is up to date.
- **Limits.** Notes are up to 280 characters. Form posts from other sites are refused.

## Setup

You need a Cloudflare account with Zero Trust enabled (the Free plan is enough),
[uv](https://docs.astral.sh/uv/) and Node.js. Run the commands from the repository root.

```sh
uv sync                      # installs pywrangler (dev only)
npx wrangler login
```

### 1. KV namespace

```sh
npx wrangler kv namespace create NOTES
```

Copy the `id` it prints into `wrangler.toml`, under `[[kv_namespaces]]`.

### 2. TRMNL private plugin

1. In TRMNL: Plugins → Private Plugin → Add new. Name it "Notes", set **Strategy** to
   **Webhook**, and save. Saving shows the **Webhook URL**
   (`https://trmnl.com/api/custom_plugins/<uuid>`).
2. Open **Edit Markup**. Paste `trmnl/src/shared.liquid` into the **Shared** tab, then
   `full.liquid`, `half_horizontal.liquid`, `half_vertical.liquid` and `quadrant.liquid`
   into their tabs. Save.
3. Add the plugin to your playlist.

The webhook URL is the only credential for the plugin, so keep it secret. Anyone who has it can
change what the display shows and read the notes last sent to it.

**Later markup changes upload themselves.** `.github/workflows/trmnl.yml` checks the markup and
uploads it to TRMNL whenever a change in `trmnl/` lands on `main`. To turn it on, create an
environment called `trmnl` (GitHub → Settings → Environments), limit it to the `main` branch, and
add your TRMNL API key to it as the secret `TRMNL_API_KEY`. Don't add it as a repository secret:
workflows on any branch could use it then. `trmnl/src/settings.yml` must contain your plugin's `id`; without it, every upload
creates a new plugin. Uploads replace changes made in TRMNL's web editor, so edit the files here.

### 3. Deploy the Worker and set its secrets

```sh
uv run pywrangler deploy
npx wrangler secret put TRMNL_WEBHOOK_URL
#   paste https://trmnl.com/api/custom_plugins/<uuid>
npx wrangler secret put AUTHORS
#   paste {"you@example.com": "Alex", "partner@example.com": "Sam"}
```

`AUTHORS` lists who may use the board, and the name shown for each person. Use the email
addresses you sign in to Access with. It is a secret only to keep the addresses out of git.

With TRMNL+, set `TRMNL_MAX_BYTES = "10000"` in `wrangler.toml` to show more notes.

### 4. Cloudflare Access

Menu names below follow Cloudflare's docs as of December 2026. The dashboard may label
things slightly differently.

1. **Turn on Zero Trust.** In the Cloudflare dashboard, select **Zero Trust** and choose a
   team name. Your team domain is `https://<team-name>.cloudflareaccess.com`. Pick the Free
   plan. Onboarding asks for payment details even on the Free plan, but does not charge
   them. Your account needs two-factor authentication.
2. **Add a login method.** Zero Trust → Integrations → Identity providers → **Add new
   identity provider** → **One-time PIN**. Access then emails a sign-in code to allowed
   addresses. You can add Google or another provider later.
3. **Create a policy.** Zero Trust → Access controls → Policies → **Add a policy**. Name it,
   set **Action** to **Allow**, and choose a session duration (a month saves signing in on
   your phone every day). Add an **Include** rule with the **Emails** selector listing both
   addresses, then save. Don't include everyone or a whole login method: either would let
   strangers in.
4. **Put Access in front of the Worker**, then attach the policy to the Access application:
   - **workers.dev:** Cloudflare's docs say Access can protect a Worker's `workers.dev` URL,
     but they don't document the steps. Look under Workers & Pages → `trmnl-notes` →
     Settings → Domains & Routes, next to `workers.dev`. Then find the application under
     Zero Trust → Access controls → Applications and attach your policy.
   - **Your own domain** (a zone on Cloudflare; this repo uses `board.coster.ch`): the
     `routes` entry in `wrangler.toml` makes deploying attach the Worker to that hostname.
     Then create a self-hosted application for the hostname under
     Zero Trust → Access controls → Applications, with your policy.
5. **Copy the AUD tag.** Zero Trust → Access controls → Applications → **Edit** your
   application → Additional settings → **Application Audience (AUD) Tag**. Put it in
   `POLICY_AUD` in `wrangler.toml`, and your team domain in `TEAM_DOMAIN`.
6. Deploy again: `uv run pywrangler deploy`.

Open the Worker's URL in a private window. You should see Cloudflare's sign-in page; enter
your email, then the code from the email. Add a note: the page should say "Display updated
just now", and the TRMNL plugin's **Your Variables** panel should list the note.

If the Worker answers "Forbidden", the reason after it says what to fix:

| Message | Fix |
| --- | --- |
| no Cloudflare Access token | Access is not in front of this URL |
| token for another Access application | `POLICY_AUD` does not match the application's AUD tag |
| token from another Access team | `TEAM_DOMAIN` should be exactly `https://<team-name>.cloudflareaccess.com` |
| ... is not in AUTHORS | add that email to the `AUTHORS` secret |

Sign-in codes come from `noreply@notify.cloudflare.com`; check spam if one doesn't arrive.

## Local development

```sh
cp .dev.vars.example .dev.vars   # edit the addresses
uv run pywrangler dev            # http://localhost:8787
```

`.dev.vars` sets `DEV_AUTH_EMAIL`, which signs you in as that address without Access. The
Worker accepts it only when the page is opened on `localhost` or `127.0.0.1`. Never set it as
a deployed secret. Local KV data is kept in `.wrangler/`. To test the cron retry, run
`uv run pywrangler dev --test-scheduled` and open
`http://localhost:8787/cdn-cgi/handler/scheduled`.

To run the tests (they need Node.js and `openssl`):

```sh
uv run python -m unittest discover -s tests -v
```

They start the Worker locally with a stand-in for Cloudflare Access and TRMNL, so they need no
secrets and don't touch your real board. GitHub runs them on every pull request.

To preview the TRMNL markup with [trmnlp](https://github.com/usetrmnl/trmnlp) and the
sample notes in `trmnl/.trmnlp.yml`:

```sh
cd trmnl
docker run --rm -p 4567:4567 -v "$PWD:/plugin" trmnl/trmnlp serve   # http://localhost:4567
```

The sample `created` times are fixed, so they show as older each day. Change them as needed.

## Notes and limits

- KV is eventually consistent. If you both change the board within the same second or two,
  one change can overwrite the other. For two people that is unlikely, and the cost is one
  note to re-add.
- TRMNL draws the relative times when it renders the screen, so "5m ago" is as fresh as the
  plugin's last refresh.
- The web page shows times in UTC for notes older than a week. The display uses your TRMNL
  time zone.
