# Console

szejod serves the console page from `ui/` at `/` and its one data route, `GET /v1/build/apps`, from the contract. Its Security part reads szejo-bot's approvals, findings and audit check straight from the browser, because Envoy sends `/v1/bot/*` on the same origin to bot. The page is plain HTML, CSS and an ES module with no build step. Its look comes only from szejo-ui's `szejo.css`, `tokens.css` and fonts, copied into `ui/szejo-ui/` by `make ui-sync` from the commit pinned in the `Makefile`.

## Sub-features

- `console-files` `/`, `/console.css`, `/console.js` and `/szejo-ui/...` are served byte for byte with a strict CSP, `nosniff`, `no-cache` and `no-referrer`. No token is needed and no chain event is written. Any other path, `/index.html` and `MANIFEST` included, is 404.
- `console-apps` `GET /v1/build/apps` with `build:read` gives every app with its live release, a live `/health` probe, kept releases, 24-hour health and each branch's build, preview and a 40-line log tail. Every branch and release carries its commit's subject line and author, recorded at checkout next to the build log, or null when build has not checked that commit out. Each call writes one `build.apps.listed` event.
- `console-view` `ui/console.js` turns one app into the lead sentence, facts, numbers and deployment rows. `view()` is pure, so node can run it on served JSON.
- `console-security` `ui/console.js` reads `GET /v1/bot/approvals?status=pending`, `GET /v1/bot/findings?status=open` and `GET /v1/bot/audit/verify` with the same token. `security()` turns the three answers into a lead, facts and rows. szejod never answers `/v1/bot/*`.
- `console-worker` `console/worker.js` serves the same files as szejod from a Cloudflare Worker and fills `<meta name="szejo-api">` with the `SZEJO_API` tailnet origin, adding it to `connect-src`. With `console_origin` set in `daemon.json`, szejod answers that origin's preflight for GET routes with 204 and no chain event, and adds `Access-Control-Allow-Origin` to its GET answers. Any other origin or method gets no CORS headers. Check it with `wrangler dev --var SZEJO_API:https://box.example.ts.net` in `console/` and curl: `/`, assets 200; `/index.html`, `/szejo-ui/MANIFEST`, `/v1/build/apps` 404; `POST /` 405; without the var the meta reads `none`.
- `console-ui-sync` `make ui-sync` copies the pinned szejo-ui commit. `make check-ui` compares `ui/szejo-ui/MANIFEST` with that commit over the network. `tests/test_ui_sync.py` compares the files on disk with `MANIFEST` offline.

## How to get to it (user POV)

- sy opens `console.sz3yan.com` on Tailscale, which Envoy routes to szejod. The page reads a Mainframe token from `sessionStorage['szejo.token']` and shows "Sign in through Mainframe" when there is none.
- Pick an app with its pill. A row opens to show the log tail and its links.

## Driving it with szb and curl

Preconditions:

- `szb up <name>` ready, `szb seed <name>` printed `seeded app shop`, `szb doctor <name>` clean, `run.env` sourced.

- **Page.** `curl -s -D "$SZB_EVIDENCE/index.headers" -o "$SZB_EVIDENCE/index.html" "$SZB_URL/"`. 200, `text/html`, the CSP above, and `cmp` with `ui/index.html` is silent. Repeat for each asset and for `HEAD /` (200, empty body).
- **No way out of `ui/`.** `curl --path-as-is` on `/index.html`, `/szejo-ui/MANIFEST`, `/../Makefile`, `/%2e%2e/Makefile` and `/ui/console.js`. Each is 404. `POST /` is 404.
- **Apps read.** No token: 401 `missing_token`. `$(szb token build:deploy)`: 403 `insufficient_scope`, "missing scope build:read". `$(szb token --person build:read)`: 200 with an `X-Szejo-Audit-Event` id. Validate the body against `components.schemas.ConsoleApps` with jsonschema and a `$ref` resolver over the contract. Seeded values: live `a1b2c3d`, up true, kept `9f8e7d6`, 1370 requests, p95 225 ms. Branch order is main, fix-cart, local-config, new-login.
- **View.** `node --input-type=module -e "import { view } from '<repo>/ui/console.js'; ..."` on the saved JSON. Expect the lead "shop is up on a1b2c3d. new-login is ready to promote, fix-cart is waiting to build, and local-config was refused by the secret scan." and rows Waiting to build, Ready, Live, Kept, Refused. A row whose commit build checked out is titled by its commit message, with the branch and author after the short commit.
- **Types.** `tsc --noEmit --allowJs --checkJs --strict --target es2022 --module es2022 --lib es2022,dom,dom.iterable ui/console.js` gives 0 errors.
- **Look.** `make check-ui` prints that the MANIFEST matches the pin. To prove the guard, append a rule to `ui/szejo-ui/szejo.css` and run `pytest tests/test_ui_sync.py`: it fails with "differs from its MANIFEST". Restore the file afterwards.
- **Chain.** `szb doctor <name>` counts one event per apps call and none for files.
- **Security against a real bot.** This needs a szejo-bot checkout and its `drive.py` (`.szejo/verify/drive.py`, or `.claude/skills/verify-szejo-bot/drive.py` in an older checkout). Run `drive.py launch` in that checkout, then a Python script that loads `drive.py` and calls `journey_signin(run)`. The script asks for an approval with `szejo-bot approvals request`, makes six reads with a bad token, runs `szejo-bot watch --once` (that raises a repeated-denials finding), and reads the three routes with `run.access`. Save the bodies and validate them against `ApprovalList`, `FindingList` and `AuditVerified` (or `Error`). Then run `security()` from `ui/console.js` in node on them. Run `drive.py cleanup` afterwards. On szejod, the same three paths with `$(szb token --person bot:approval bot:finding)` are 404.

## Gotchas

- Screenshots: `scripts/pr-shots` (see [the verify guide](../README.md)) renders the seeded console in Chromium at phone and desktop size; attach them to any PR that changes how the page looks. `paint()` still only runs in that browser, never in node. `tests/test_console.py` checks statically that every template, slot and id the module uses exists in `index.html`, and that every class is defined in `szejo.css` or `console.css`.
- Node and tsc are in this workspace only. The box has no Node, so they are evidence tools, never build steps.
- `up` probes `http://<listen>:<port>/health` with the app's host header through the router. In the scratch run the stub Mainframe answers it, so `szb seed` sets the port to the stub's.
- szejo-bot serves `botAuditVerify` over HTTP since bot #41 (`GET /v1/bot/audit/verify`, scope `bot:audit:read`; 401 with no token, not 404). Its person tokens still do not carry `bot:audit:read`, so a person sign-in gets 403 and the audit check reads "Not checked" until bot grants the scope. `test_security_reads_only_bot_routes_the_contract_lists` keeps the page's paths, scopes and handled statuses in step with the contract.
- szejo-bot does not know `build:read` yet, and person tokens carry no build scopes. Until bot adds them and the console sign-in lands, a real sign-in gets 403 from this route.
