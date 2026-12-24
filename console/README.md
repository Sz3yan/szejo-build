# Console on a Cloudflare Worker

`worker.js` serves `ui/` at a public address (console.example.com here) with the same files and
headers szejod gives it. The page holds no data. Your browser reads build and bot straight from your
machine over Tailscale, with your Mainframe token, so nothing passes through Cloudflare and nothing
at home is opened to the internet. Off the tailnet the page loads but says build can't be reached.

## Setting it up

1. Give the router an https tailnet address, for example `tailscale serve --bg --https=443
   http://127.0.0.1:<router port>`, which answers as `https://box.example.ts.net`. The router must
   send that host's `/v1/build/*` to szejod and `/v1/bot/*` to bot.
2. Let the console's origin read szejod: add `"console_origin": "https://console.example.com"` to
   `.szejo/daemon.json` and restart szejod. Bot needs the same for `/v1/bot/*`, or the Security part
   says bot can't be reached.
3. Deploy: `cd console && npx wrangler deploy`. The production page is off `workers.dev`, but preview
   links (`<branch>-szejo-console.<subdomain>.workers.dev`) are on so a PR's page can be seen from a
   phone. Cloudflare Access must cover them before this is deployed.
4. In the Cloudflare dashboard, on the `szejo-console` Worker: add the custom domain, and set the
   variable `SZEJO_API` to the tailnet address from step 1. Without it the page says it has no build
   address.

`wrangler dev --var SZEJO_API:https://box.example.ts.net` runs it locally.
