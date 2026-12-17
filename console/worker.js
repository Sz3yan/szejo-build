// Serves the console page from ui/ with the same files and headers szejod gives it, and tells the
// page where build's API is. The API origin comes from the SZEJO_API variable (an https tailnet
// address such as https://box.example.ts.net); the page reads build and bot there with the
// signed-in person's token, so this Worker never sees a token or any data.

/** File types the page may be served, as szejod's CONSOLE_TYPES. */
export const SUFFIXES = ['.html', '.css', '.js', '.woff2', '.txt'];
const ORIGIN = /^https:\/\/[a-z0-9-]+(\.[a-z0-9-]+)+$/;

/** @param {string | undefined} value */
export function apiOrigin(value) {
  return value && ORIGIN.test(value) ? value : null;
}

/** @param {string} path */
export function servable(path) {
  if (path === '/') return true;
  if (path === '/index.html' || path.includes('..') || path.includes('//')) return false;
  return SUFFIXES.some((suffix) => path.endsWith(suffix));
}

/** @param {string | null} api */
export function policy(api) {
  const connect = api ? `'self' ${api}` : "'self'";
  return (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; " +
    `connect-src ${connect}; img-src 'self'; base-uri 'none'; form-action 'none'; ` +
    "frame-ancestors 'none'"
  );
}

export default {
  /**
   * @param {Request} request
   * @param {{ASSETS: {fetch: (request: Request) => Promise<Response>}, SZEJO_API?: string}} env
   */
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return new Response(null, { status: 405, headers: { Allow: 'GET, HEAD' } });
    }
    if (!servable(url.pathname)) return new Response('not found\n', { status: 404 });
    const found = await env.ASSETS.fetch(new Request(url, { method: request.method }));
    if (found.status !== 200) return new Response('not found\n', { status: 404 });
    const api = apiOrigin(env.SZEJO_API);
    const headers = new Headers(found.headers);
    headers.set('Cache-Control', 'no-cache');
    headers.set('Content-Security-Policy', policy(api));
    headers.set('X-Content-Type-Options', 'nosniff');
    headers.set('Referrer-Policy', 'no-referrer');
    const answer = new Response(found.body, { status: 200, headers });
    if (url.pathname !== '/') return answer;
    return new HTMLRewriter()
      .on('meta[name="szejo-api"]', { element: (meta) => void meta.setAttribute('content', api ?? 'none') })
      .transform(answer);
  },
};
