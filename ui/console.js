// @ts-check
// The console: Deploys reads GET /v1/build/apps, Security reads bot's approvals, findings and audit
// check, all with the signed-in person's Mainframe token. Read-only. view() and security() decide
// every word; paint() and paintSecurity() only fill templates.

const TOKEN_KEY = 'szejo.token';
// Where build's API is. Empty when szejod serves this page itself; the Worker at console.example.com
// fills in the tailnet address, or 'none' when it has none set.
const API = document.querySelector('meta[name="szejo-api"]')?.getAttribute('content') ?? '';
const TINT = { good: 'tint-moss', busy: 'tint-ocean', bad: 'tint-coral', idle: 'tint-faint' };
const ORDER = { good: 0, busy: 1, bad: 2, idle: 3 };
const BOT_READS = {
  approvals: '/v1/bot/approvals?status=pending',
  findings: '/v1/bot/findings?status=open',
  audit: '/v1/bot/audit/verify',
};
const BOT_SCOPES = { approvals: 'bot:approval', findings: 'bot:finding', audit: 'bot:audit:read' };
const REASONS = {
  0: () => 'bot could not be reached',
  401: () => 'Your sign-in has ended',
  403: (/** @type {string} */ scope) => `This sign-in lacks ${scope}`,
  404: () => 'bot does not serve this yet',
};

/**
 * @typedef {{commit: string, message: string | null, author: string | null, branch: string, promoted_at: string}} Release
 * @typedef {{branch: string, commit: string, message: string | null, author: string | null, seen_at: string, build: string, build_seconds: number | null,
 *   preview: string | null, preview_address: string | null, log: string[]}} Branch
 * @typedef {{hours: number, requests: number, error_rate: number | null, p95_ms: number | null}} Health
 * @typedef {{name: string, repo: string, production_branch: string, address: string, live: Release | null,
 *   up: boolean | null, kept: Release[], health: Health | null, branches: Branch[]}} App
 * @typedef {{text: string, tone: keyof typeof TINT | null}} Chip
 * @typedef {{at: string, title: string, sha: string, meta: string, status: string, tone: keyof typeof TINT,
 *   chips: Chip[], log: string[], link: {href: string, text: string} | null}} Row
 * @typedef {{key: string, value: string, sub: string}} Pair
 * @typedef {{status: number, body: any}} Answer
 * @typedef {{approvals: Answer, findings: Answer, audit: Answer}} Answers
 * @typedef {{id: string, action: string, target: string, summary?: string, requester: string,
 *   expires_at: string, created_at: string}} Approval
 * @typedef {{id: string, rank: number, summary: string, cited_event_ids: string[], created_at: string}} Finding
 * @typedef {{at: string, title: string, meta: string, status: string, tone: keyof typeof TINT}} Item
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

/**
 * @param {string} iso
 * @param {number} now
 */
function until(iso, now) {
  const minutes = Math.round((Date.parse(iso) - now) / 60000);
  if (minutes < 1) return 'now';
  if (minutes < 60) return `in ${minutes} min`;
  return `in ${Math.round(minutes / 60)} h`;
}

/**
 * @param {number} count
 * @param {string} one
 * @param {string} many
 */
const plural = (count, one, many) => `${count} ${count === 1 ? one : many}`;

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
 * A row's second line: what it is, its branch when the title is the commit message, and who wrote it.
 * @param {string | null} label
 * @param {{branch: string, message: string | null, author: string | null}} entry
 */
function byline(label, entry) {
  const parts = [label, entry.message ? entry.branch : label ? null : 'branch', entry.author];
  return parts.filter((part) => part).join(' · ');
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
      title: live.message ?? live.branch,
      sha: short(live.commit),
      meta: byline('production', live),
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
      title: branch.message ?? branch.branch,
      sha: short(branch.commit),
      meta: byline(branch.branch === app.production_branch ? 'not promoted yet' : null, branch),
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
      title: kept.message ?? kept.branch,
      sha: short(kept.commit),
      meta: byline('earlier production', kept),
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
      ? { key: 'Live version', value: short(live.commit), sub: `${live.message ? `${live.message} · ` : `From ${live.branch}, `}promoted ${when(live.promoted_at, now).toLowerCase()}` }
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

/**
 * Why a bot read gave no data, in a few words.
 * @param {keyof Answers} name
 * @param {Answer} answer
 */
function trouble(name, answer) {
  const reason = REASONS[/** @type {keyof typeof REASONS} */ (answer.status)];
  return reason ? reason(BOT_SCOPES[name]) : `bot answered ${answer.status}`;
}

/** @param {string} action */
const words = (action) => `${action.charAt(0).toUpperCase()}${action.slice(1).replaceAll('_', ' ')}`;

/**
 * Everything the Security part says, from bot's three answers.
 * @param {Answers} answers
 * @param {number} now
 */
export function security(answers, now) {
  /** @type {Approval[] | null} */
  const approvals = answers.approvals.status === 200 ? answers.approvals.body.approvals : null;
  /** @type {Finding[] | null} */
  const findings = answers.findings.status === 200 ? answers.findings.body.findings : null;
  const audit = answers.audit;

  /** @type {Item[]} */
  const asks = (approvals ?? [])
    .slice()
    .sort((a, b) => Date.parse(a.expires_at) - Date.parse(b.expires_at))
    .map((approval) => {
      const what = `${words(approval.action)} ${approval.target}`;
      const ask = `asked by ${approval.requester} · expires ${until(approval.expires_at, now)}`;
      return {
        at: approval.created_at,
        title: approval.summary || what,
        meta: approval.summary ? `${what} · ${ask}` : ask,
        status: 'Waiting for you',
        tone: 'busy',
      };
    });
  /** @type {Item[]} */
  const raised = (findings ?? [])
    .slice()
    .sort((a, b) => a.rank - b.rank || Date.parse(b.created_at) - Date.parse(a.created_at))
    .map((finding) => ({
      at: finding.created_at,
      title: finding.summary,
      meta: `Rank ${finding.rank} of 5 · cites ${plural(finding.cited_event_ids.length, 'audit event', 'audit events')}`,
      status: `Open · rank ${finding.rank}`,
      tone: finding.rank <= 2 ? 'bad' : 'busy',
    }));

  const needs = [];
  if (approvals?.length) needs.push(`${plural(approvals.length, 'approval waits', 'approvals wait')} for you`);
  if (findings?.length) needs.push(`${plural(findings.length, 'finding is', 'findings are')} open`);
  if (audit.status === 409) needs.push("bot's audit chain is broken");
  const calm = approvals && findings ? 'Nothing needs you.' : 'Security could not be read in full.';
  const intact = audit.status === 200 ? " bot's audit chain is intact." : '';
  const lead = `${needs.length ? `${list(needs)}.` : calm}${intact}`;

  const urgent = findings?.length ? Math.min(...findings.map((f) => f.rank)) : null;
  /** @type {Pair[]} */
  const facts = [
    approvals
      ? {
          key: 'Approvals',
          value: approvals.length ? `${approvals.length} waiting` : 'None waiting',
          sub: approvals.length ? 'Grant or deny with a passkey on Mainframe' : 'Agents ask here before a risky action',
        }
      : { key: 'Approvals', value: 'Not read', sub: trouble('approvals', answers.approvals) },
    findings
      ? {
          key: 'Findings',
          value: findings.length ? `${findings.length} open` : 'None open',
          sub: urgent === null ? 'bot raises them from the audit chain' : `Most urgent: rank ${urgent}`,
        }
      : { key: 'Findings', value: 'Not read', sub: trouble('findings', answers.findings) },
    audit.status === 200
      ? { key: 'Audit chain', value: 'Intact', sub: `${plural(audit.body.events, 'event', 'events')}, checked just now` }
      : audit.status === 409
        ? { key: 'Audit chain', value: 'Broken', sub: 'bot says the chain does not verify' }
        : { key: 'Audit chain', value: 'Not checked', sub: trouble('audit', audit) },
  ];
  const rows = [...asks, ...raised].map((item) => ({ ...item, when: when(item.at, now) }));
  return { lead, facts, rows };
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

/** @param {ReturnType<typeof security>['rows'][number]} row */
function item(row) {
  const entry = tpl('item');
  put(entry, 'when', row.when);
  put(entry, 'title', row.title);
  put(entry, 'meta', row.meta);
  put(entry, 'status', row.status);
  slot(entry, 'dot').classList.add(TINT[row.tone]);
  return entry;
}

/** @param {ReturnType<typeof security>} shown */
function paintSecurity(shown) {
  byId('sec-lead').textContent = shown.lead;
  pairs(byId('sec-facts'), shown.facts, 'fact');
  byId('sec-rows').replaceChildren(...shown.rows.map(item));
  byId('security').hidden = false;
}

/** @param {string} text */
function say(text) {
  byId('lead').textContent = text;
  byId('body').hidden = true;
}

/**
 * @param {string} path
 * @param {Record<string, string>} headers
 * @returns {Promise<Answer>}
 */
async function read(path, headers) {
  try {
    const response = await fetch(API + path, { headers, cache: 'no-store' });
    return { status: response.status, body: await response.json().catch(() => null) };
  } catch {
    return { status: 0, body: null };
  }
}

/** @param {Record<string, string>} headers */
async function loadDeploys(headers) {
  const answer = await read('/v1/build/apps', headers);
  if (answer.status === 0) {
    return say(API ? 'build could not be reached. Open this page on a device that is on your tailnet.' : 'build could not be reached.');
  }
  if (answer.status === 401) return say('Your sign-in has ended. Sign in through Mainframe again.');
  if (answer.status === 403) return say('This sign-in cannot read build: it needs the build:read scope.');
  if (answer.status !== 200) return say(`build answered ${answer.status}, so nothing is shown.`);
  /** @type {App[]} */
  const apps = answer.body.apps;
  if (!apps.length) return say('No apps yet. Add one with szejo add owner/repo.');
  const show = () => paint(apps, decodeURIComponent(window.location.hash.slice(1)));
  window.addEventListener('hashchange', show);
  show();
}

/** @param {Record<string, string>} headers */
async function loadSecurity(headers) {
  const [approvals, findings, audit] = await Promise.all(
    [BOT_READS.approvals, BOT_READS.findings, BOT_READS.audit].map((path) => read(path, headers)),
  );
  paintSecurity(security({ approvals, findings, audit }, Date.now()));
}

async function start() {
  if (API === 'none') return say('This console has no build address set yet.');
  const token = window.sessionStorage.getItem(TOKEN_KEY);
  if (!token) return say('Sign in through Mainframe to see your apps.');
  const headers = { Authorization: `Bearer ${token}` };
  await Promise.all([loadDeploys(headers), loadSecurity(headers)]);
}

if (typeof document !== 'undefined') start();
