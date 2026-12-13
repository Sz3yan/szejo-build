// @ts-check
// The console's Deploys part: reads GET /v1/build/apps with the signed-in person's Mainframe token
// and shows one app at a time. Read-only. view() decides every word; paint() only fills templates.

const TOKEN_KEY = 'szejo.token';
const TINT = { good: 'tint-moss', busy: 'tint-ocean', bad: 'tint-coral', idle: 'tint-faint' };
const ORDER = { good: 0, busy: 1, bad: 2, idle: 3 };

/**
 * @typedef {{commit: string, branch: string, promoted_at: string}} Release
 * @typedef {{branch: string, commit: string, seen_at: string, build: string, build_seconds: number | null,
 *   preview: string | null, preview_address: string | null, log: string[]}} Branch
 * @typedef {{hours: number, requests: number, error_rate: number | null, p95_ms: number | null}} Health
 * @typedef {{name: string, repo: string, production_branch: string, address: string, live: Release | null,
 *   up: boolean | null, kept: Release[], health: Health | null, branches: Branch[]}} App
 * @typedef {{text: string, tone: keyof typeof TINT | null}} Chip
 * @typedef {{at: string, title: string, sha: string, meta: string, status: string, tone: keyof typeof TINT,
 *   chips: Chip[], log: string[], link: {href: string, text: string} | null}} Row
 * @typedef {{key: string, value: string, sub: string}} Pair
 */

/** @param {string} sha */
const short = (sha) => sha.slice(0, 7);

/** @param {string} address */
const host = (address) => address.replace(/^https?:\/\//, '');

/**
 * @param {string} iso
 * @param {number} now
 */
export function when(iso, now) {
  const then = new Date(iso);
  const minutes = Math.round((now - then.getTime()) / 60000);
  if (minutes < 1) return 'Just now';
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 24 * 60) return `${Math.round(minutes / 60)} h ago`;
  return then.toLocaleString('en-GB', { weekday: 'short', hour: '2-digit', minute: '2-digit' });
}

/** @param {string[]} parts */
function list(parts) {
  if (parts.length < 3) return parts.join(' and ');
  return `${parts.slice(0, -1).join(', ')}, and ${parts[parts.length - 1]}`;
}

/**
 * @param {Branch} branch
 * @returns {{status: string, tone: keyof typeof TINT, says: string | null}}
 */
function branchState(branch) {
  const seconds = branch.build_seconds === null ? '' : ` · ${branch.build_seconds}s`;
  if (branch.build === 'waiting') return { status: 'Waiting to build', tone: 'busy', says: 'is waiting to build' };
  if (branch.build === 'blocked') return { status: 'Refused · secret scan', tone: 'bad', says: 'was refused by the secret scan' };
  if (branch.build === 'failed') return { status: `Build failed${seconds}`, tone: 'bad', says: 'failed to build' };
  if (branch.preview === 'healthy') return { status: `Ready${seconds}`, tone: 'good', says: 'is ready to promote' };
  if (branch.preview === 'starting') return { status: 'Starting preview', tone: 'busy', says: 'is starting its preview' };
  if (branch.preview === 'queued') return { status: 'Waiting · 3 previews max', tone: 'busy', says: 'is waiting for a preview slot' };
  if (branch.preview === 'unhealthy') return { status: 'Failed · health check', tone: 'bad', says: 'failed its health check' };
  if (branch.preview === 'failed') return { status: 'Preview failed', tone: 'bad', says: 'could not start its preview' };
  return { status: `Built${seconds}`, tone: 'good', says: null };
}

/** @param {App} app */
function appTone(app) {
  if (app.up === false || app.branches.some((b) => branchState(b).tone === 'bad')) return 'bad';
  return app.up ? 'good' : 'idle';
}

/**
 * Everything the page says about one app.
 * @param {App} app
 * @param {number} now
 */
export function view(app, now) {
  const live = app.live;
  /** @type {Row[]} */
  const rows = [];
  if (live) {
    rows.push({
      at: live.promoted_at,
      title: live.branch,
      sha: short(live.commit),
      meta: 'production',
      status: app.up ? 'Live' : 'Live · not answering',
      tone: app.up ? 'good' : 'bad',
      chips: [{ text: 'production', tone: 'good' }],
      log: app.branches.find((b) => b.commit === live.commit)?.log ?? [],
      link: { href: app.address, text: `Open ${host(app.address)}` },
    });
  }
  /** @type {{text: string, order: number}[]} */
  const news = [];
  for (const branch of app.branches) {
    if (live && branch.commit === live.commit) continue;
    const state = branchState(branch);
    if (state.says) news.push({ text: `${branch.branch} ${state.says}`, order: ORDER[state.tone] });
    rows.push({
      at: branch.seen_at,
      title: branch.branch,
      sha: short(branch.commit),
      meta: branch.branch === app.production_branch ? 'not promoted yet' : 'branch',
      status: state.status,
      tone: state.tone,
      chips: branch.preview_address
        ? [{ text: 'preview', tone: 'busy' }, { text: host(branch.preview_address), tone: null }]
        : [],
      log: branch.log,
      link: branch.preview === 'healthy' && branch.preview_address
        ? { href: branch.preview_address, text: 'Open preview' }
        : null,
    });
  }
  for (const kept of app.kept) {
    rows.push({
      at: kept.promoted_at,
      title: kept.branch,
      sha: short(kept.commit),
      meta: 'earlier production',
      status: 'Kept',
      tone: 'idle',
      chips: [{ text: 'kept for roll back', tone: null }],
      log: [],
      link: null,
    });
  }
  rows.sort((a, b) => Date.parse(b.at) - Date.parse(a.at));

  const where = !live
    ? `${app.name} has nothing in production yet.`
    : app.up
      ? `${app.name} is up on ${short(live.commit)}.`
      : `${app.name} is on ${short(live.commit)}, but its /health did not answer just now.`;
  const more = list(news.sort((a, b) => a.order - b.order).map((item) => item.text));
  const lead = more ? `${where} ${more}.` : where;

  /** @type {Pair[]} */
  const facts = [
    { key: 'Address', value: host(app.address), sub: `${app.repo} · deploys from ${app.production_branch}` },
    live
      ? { key: 'Live version', value: short(live.commit), sub: `From ${live.branch}, promoted ${when(live.promoted_at, now).toLowerCase()}` }
      : { key: 'Live version', value: 'None yet', sub: `szejo promote ${app.name} <branch>` },
    app.kept.length
      ? { key: 'Roll back to', value: short(app.kept[0].commit), sub: `${app.kept.length} earlier ${app.kept.length === 1 ? 'release' : 'releases'} kept` }
      : { key: 'Roll back to', value: 'Nothing kept yet', sub: 'Earlier releases are kept after a promote' },
  ];

  const health = app.health;
  const none = health === null ? 'No samples yet' : '';
  /** @type {Pair[]} */
  const nums = [
    { key: 'Up', value: app.up === null ? '–' : app.up ? 'Up' : 'Down', sub: live ? '/health, just now' : 'Nothing live' },
    {
      key: 'Errors',
      value: health?.error_rate == null ? '–' : `${health.error_rate.toFixed(1)}%`,
      sub: none || `5xx of ${health?.requests.toLocaleString('en-US')} requests`,
    },
    {
      key: 'P95',
      value: health?.p95_ms == null ? '–' : `${Math.round(health.p95_ms)} ms`,
      sub: none || 'Response time',
    },
  ];
  return { lead, facts, nums, rows: rows.map((row) => ({ ...row, when: when(row.at, now) })) };
}

/** @param {string} id */
function byId(id) {
  const found = document.getElementById(id);
  if (!found) throw new Error(`#${id} is missing from the page`);
  return found;
}

/** @param {string} name */
function tpl(name) {
  const template = /** @type {HTMLTemplateElement} */ (byId(`t-${name}`));
  return /** @type {HTMLElement} */ (/** @type {Element} */ (template.content.firstElementChild).cloneNode(true));
}

/**
 * @param {HTMLElement} node
 * @param {string} name
 */
function slot(node, name) {
  const found = node.querySelector(`[data-slot="${name}"]`);
  if (!found) throw new Error(`slot ${name} is missing`);
  return /** @type {HTMLElement} */ (found);
}

/**
 * @param {HTMLElement} node
 * @param {string} name
 * @param {string} text
 */
function put(node, name, text) {
  slot(node, name).textContent = text;
}

/**
 * @param {HTMLElement} into
 * @param {Pair[]} items
 * @param {string} kind
 */
function pairs(into, items, kind) {
  into.replaceChildren(
    ...items.map((pair) => {
      const row = tpl(kind);
      put(row, 'key', pair.key);
      put(row, 'value', pair.value);
      put(row, 'sub', pair.sub);
      return row;
    }),
  );
}

/** @param {ReturnType<typeof view>['rows'][number]} row */
function deployment(row) {
  const item = tpl('dep');
  put(item, 'when', row.when);
  put(item, 'title', row.title);
  put(item, 'sha', row.sha);
  put(item, 'meta', row.meta);
  put(item, 'status', row.status);
  slot(item, 'dot').classList.add(TINT[row.tone]);
  slot(item, 'panel').classList.add(TINT[row.tone]);
  slot(item, 'chips').replaceChildren(
    ...row.chips.map((chip) => {
      const tag = tpl('chip');
      tag.textContent = chip.text;
      if (chip.tone) tag.classList.add('sz-chip--tint', TINT[chip.tone]);
      return tag;
    }),
  );
  const lines = row.log.length ? row.log : ['No build log kept for this commit.'];
  slot(item, 'log').replaceChildren(
    ...lines.map((text) => {
      const line = tpl('line');
      line.textContent = text;
      return line;
    }),
  );
  if (row.link) {
    const link = /** @type {HTMLAnchorElement} */ (tpl('link'));
    link.href = row.link.href;
    link.textContent = row.link.text;
    slot(item, 'acts').append(link);
  }
  return item;
}

/**
 * @param {App[]} apps
 * @param {string} chosen
 */
function paint(apps, chosen) {
  const app = apps.find((a) => a.name === chosen) ?? apps[0];
  const picker = byId('apps');
  picker.querySelectorAll('label').forEach((label) => label.remove());
  for (const each of apps) {
    const pill = tpl('app');
    const input = /** @type {HTMLInputElement} */ (pill.querySelector('input'));
    input.value = each.name;
    input.checked = each.name === app.name;
    input.addEventListener('change', () => {
      window.location.hash = each.name;
    });
    slot(pill, 'dot').classList.add(TINT[appTone(each)]);
    put(pill, 'name', each.name);
    picker.append(pill);
  }
  const shown = view(app, Date.now());
  byId('lead').textContent = shown.lead;
  pairs(byId('facts'), shown.facts, 'fact');
  pairs(byId('nums'), shown.nums, 'num');
  byId('deps').replaceChildren(...shown.rows.map(deployment));
  byId('body').hidden = false;
}

/** @param {string} text */
function say(text) {
  byId('lead').textContent = text;
  byId('body').hidden = true;
}

async function start() {
  const token = window.sessionStorage.getItem(TOKEN_KEY);
  if (!token) return say('Sign in through Mainframe to see your apps.');
  let response;
  try {
    response = await fetch('/v1/build/apps', { headers: { Authorization: `Bearer ${token}` }, cache: 'no-store' });
  } catch {
    return say('build could not be reached.');
  }
  if (response.status === 401) return say('Your sign-in has ended. Sign in through Mainframe again.');
  if (response.status === 403) return say('This sign-in cannot read build: it needs the build:read scope.');
  if (!response.ok) return say(`build answered ${response.status}, so nothing is shown.`);
  /** @type {{apps: App[]}} */
  const data = await response.json();
  if (!data.apps.length) return say('No apps yet. Add one with szejo add owner/repo.');
  const show = () => paint(data.apps, decodeURIComponent(window.location.hash.slice(1)));
  window.addEventListener('hashchange', show);
  show();
}

if (typeof document !== 'undefined') start();
