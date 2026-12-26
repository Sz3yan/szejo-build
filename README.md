# szejo-build

Push to GitHub, and a preview is running on your own network in under a minute. Promote it when it looks right. Nothing is open to the internet.

szejo-build is a self-hosted take on the Cloudflare Workers flow (repo, build on push, preview per branch, production, observability) for Docker Compose apps on hardware you own, with security choices made up front: no inbound ports, a secret scan before every build, the same image from preview to production, signed releases and a tamper-evident deploy history.

> Status: this README is the spec, written before the code. Each step says whether it works today. Commands marked *planned* do not exist yet.

## The story

### 1. Set up once on your box *(works today: `szejo init`)*

Run szejo from a clone of this repo. It keeps its settings and state in the clone's `.szejo/` folder, so `szejo init` stops with "no .szejo/ directory found" anywhere else. The box needs Python 3.12+, Docker with Compose, and `gitleaks` on `PATH`.

```
$ git clone https://github.com/Sz3yan/szejo-build.git && cd szejo-build
$ python3 -m venv .venv && . .venv/bin/activate && pip install -e .
```

Then, from that folder:

```
$ szejo init
name suffix [build.example.internal]:
addresses on this host you can listen on:
  192.0.2.10
listen address [192.0.2.10]:
wrote .szejo/build.json

add this DNS record in your router, Pi-hole or Tailscale split DNS:
  *.build.example.internal  A  192.0.2.10

checks
  listen address is LAN or tailnet only  ✓
  listen address is on this host         ✓
  *.build.example.internal resolves      ✓

production  http://<app>.build.example.internal
previews    http://<branch>.<app>.build.example.internal
keep no router port forwards to this host
```

`szejo init` refuses a public address or every interface (`0.0.0.0`), so apps can only be served on your LAN or tailnet. Run it again any time to recheck. `--suffix`, `--listen` and `--port` skip the questions. Build polls GitHub, so nothing ever needs to reach in.

### 2. Add an app *(works today: `szejo add`, `szejo watch`; public repos only)*

```
$ szejo add Sz3yan/demo
production  http://demo.build.example.internal      (main)
previews    http://<branch>.demo.build.example.internal
watching    every branch while szejo watch runs
```

The repo needs a compose file at its root with exactly one service that has a `build:` section and lists its port under `expose:` or `ports:`. That service should answer `GET /health`. Private repos come later.

Keep `szejo watch` running on the box (a systemd service, tmux, or a terminal you leave open). It asks GitHub for every app's branches every 30 seconds and builds each new commit:

```
$ szejo watch
watching 1 app(s) every 30s
demo  main       a1b2c3d  new
demo  new-login  f9e8d7c  new
demo  main  a1b2c3d  built szejo-demo:a1b2c3d4e5f6 in 41s
demo  new-login  f9e8d7c  built szejo-demo:f9e8d7c6b5a4 in 38s
```

### 3. Push a branch *(works today while `szejo watch` runs)*

You just `git push`. Within a minute:

```
$ szejo status
demo  live       a1b2c3d  from main  → http://demo.build.example.internal
      main       a1b2c3d  secrets ✓ build ✓ 41s  healthy ✓  → http://main.demo.build.example.internal
      new-login  f9e8d7c  secrets ✓ build ✓ 38s  healthy ✓  → http://new-login.demo.build.example.internal
```

Each commit is fetched fresh, scanned for secrets, then built with `docker build` into `szejo-<app>:<commit>`. The build log is kept in `.szejo/state/<app>/builds/` until `szejo logs --build` exists. Builds run with the network on, on the box's own Docker, so only add repos you trust.

The preview URL is always the branch name, so you never need a notification. Up to 3 previews run at once, newest first. The production branch gets a preview like any other. Production itself only changes when you promote.

Each preview is its own Compose project running the built image, with the repo's other services (a database, a cache) alongside it and no ports published. One router container (Envoy) listens on the address `szejo init` picked and sends each host name to its preview. New routes load without restarting it. A preview is marked healthy when `GET /health` answers 2xx through the router. Deleting a branch removes its preview within a minute.

### 4. Look on your phone

Open the URL over Tailscale or your home Wi-Fi. It's the real app, running on your box. Nobody outside your network can reach it.

### 5. Promote *(works today)*

```
$ szejo promote demo new-login
promote demo  new-login → production
  commit    f9e8d7c
  image     szejo-demo:f9e8d7c6b5a4  sha256:660629d5bef
  preview   healthy ✓
  replaces  a1b2c3d (main, live since 2026-12-12T05:10:00Z)
type demo to approve: demo
live at http://demo.build.example.internal
```

It shows what changes and asks you to type the app name at the box's own terminal. Production gets the exact image you previewed, not a rebuild. The new version starts next to the old one and is checked on `/health` first. Production switches only if that answers 2xx, then the old version stops. Every promote is written to the hash-chained audit log with who approved it.

### 6. When something breaks *(works today)*

- A failed health check during promote never takes traffic. Production stays on the old version and tells you what `/health` answered.
- `szejo rollback demo` puts the release before the live one back, after the same approval and health check. The last 5 releases are kept.
- A leaked secret stops the build before it starts and shows the file and line, with the value hidden.

### 7. Look back *(works today)*

```
$ szejo deploys demo
2026-12-12 05:12 UTC  live         f9e8d7c  /health 200
2026-12-12 05:12 UTC  approved     f9e8d7c  from new-login  by sy on this host, replacing a1b2c3d
2026-12-12 05:10 UTC  live         a1b2c3d  /health 200
2026-12-12 05:10 UTC  approved     a1b2c3d  from main  by sy on this host
history is intact ✓ (4 events in the audit log)

$ szejo logs demo                   # production
$ szejo logs demo new-login -f      # a preview, following
$ szejo logs demo new-login --build # how its last commit was built
$ szejo metrics demo                 # --since 30m, 6h or 7d
demo  production  a1b2c3d  req   1204   errors  0.4%   p50   18ms   p95   92ms   cpu 3%   mem 61 MB
      new-login   f9e8d7c  req     37   errors  0.0%   p50   21ms   p95   80ms   cpu 1%   mem 58 MB
last 1h, sampled every 30s while szejo watch runs, kept 7 days
```

`deploys` lists every release, who approved it and when, and any release the health check refused, from the hash-chained audit log, and checks that the chain is unbroken. Requests, errors and latency come from the proxy that routes every app, and CPU and memory come from Docker. Samples stay on the box for 7 days.


## Not yet

Public hosting, HTTPS, custom domains, more than one repo, pull requests from forks, runtimes other than Compose, a web dashboard, and a managed service. These come after the story above works end to end.

## Develop

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
make check
```

`sops`, `age`, Docker Compose and Java 11 or later must be on `PATH`. `make gate` installs a pinned `gitleaks`.

### Probes and verdict.json

`probes.json` lists security and gate checks, each with the edit that breaks it and the test that must then fail. `make gate` plants the probes for the files a branch touches, and all of them when `probes.json`, `scripts/probe`, a file under any `tests/` folder or a `full_on` path changed. A probe that survives, or no longer applies, fails the gate. `make probe` runs all of them.

`make gate` also writes `verdict.json` inside the git folder (`git rev-parse --git-path verdict.json`), and `make verdict` says whether it allows a merge. It holds `schema` (`szejo.verdict`), `version`, `repo`, the full `head` and `base` shas, `steps` (name and `passed`, `partial` or `failed`), `skipped`, `probes` (`total`, `caught`, `survived`, `stale`), `merge_class` (`auto-mergeable` or `sy-only`) and `verdict`: `VERIFIED`, `VERIFIED-HERE-PARTIAL`, `FAILED` or `WAITS-FOR-SY`. It is rejected if a field is missing or unknown, `skipped` is not 0, `head` is not the current `HEAD`, or the verdict claims more than the steps and probes show. It is evidence, not a signature: `gate merge` still checks the pull request itself.

`szejo --help` lists only the story's commands. The older commands (sandbox, deploy, approve, secrets, daemon and others) still run, and each is replaced or removed as its story step lands. `szejo <command> --help` shows any of them.

The HTTP contract for `szejod` is `api/openapi.json` (`szejo.api/v1`). See `api/README.md`.
