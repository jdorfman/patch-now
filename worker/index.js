// The patch-now Worker. Everything in web/ is served as static files before this code runs,
// except the paths wrangler.jsonc lists in run_worker_first: the homepage, so it can answer
// agents that ask for Markdown, the Markdown pages, the JSON API under /api/v1, and the MCP
// server at /mcp. Pages and API answers are rendered here on request and kept in Cloudflare's
// edge cache until the next deploy or the next UTC day.

import '../web/static/js/prompt.js';
import { addMonths, loadBlogPosts, loadCve, loadMeta, loadMonth } from './data.js';
import { allPage, cvePage, monthPage } from './markdown.js';
import { apiCacheKey, handleApi } from './api.js';
import { handleMcp } from './mcp.js';

const ENOUGH = 3; // with fewer CVEs with a fix, the current month also shows the previous one, as on the homepage
const CVE_ID = /^CVE-\d{4}-\d{4,}$/i;
const MD_ALTERNATE = '</index.md>; rel="alternate"; type="text/markdown"';

/** The Markdown page a homepage permalink stands for. */
function markdownPath(params) {
  const q = (params.get('q') || '').trim();
  const month = params.get('month') || '';
  if (CVE_ID.test(q)) return `/cve/${q.toUpperCase()}.md`;
  if (/^\d{4}-\d{2}$/.test(month)) return `/months/${month}.md`;
  // A search covers all 12 months, and Markdown has no search, so it gets the whole window.
  if (params.get('all') === '1' || q) return '/all.md';
  return '/index.md';
}

const markdown = (body, status = 200) =>
  new Response(body, {
    status,
    headers: { 'Content-Type': 'text/markdown; charset=utf-8', 'Cache-Control': 'public, max-age=3600' }
  });

async function render(path, env, origin) {
  const meta = await loadMeta(env, origin);
  const today = new Date().toISOString().slice(0, 10);
  const blog = await loadBlogPosts(env, origin);
  let m;
  if (path === '/index.md' || (m = path.match(/^\/months\/(\d{4}-\d{2})\.md$/))) {
    const month = m ? m[1] : meta.current;
    const rows = await loadMonth(env, origin, meta, month);
    if (!rows) return markdown(`# Not in the window\n\nPatch Now! covers ${meta.first} to ${meta.current}. See [the months](/all.md).\n`, 404);
    let spill = null;
    if (month === meta.current && rows.length < ENOUGH) {
      const prev = addMonths(month, -1);
      spill = { month: prev, rows: (await loadMonth(env, origin, meta, prev)) || [] };
    }
    return markdown(monthPage({ month, rows, spill, meta, today, blog, origin }));
  }
  if (path === '/all.md') return markdown(allPage({ meta, origin }));
  if ((m = path.match(/^\/cve\/(CVE-\d{4}-\d{4,})\.md$/i))) {
    const id = m[1].toUpperCase();
    const r = await loadCve(env, origin, id);
    if (!r) {
      return markdown(
        `# ${id} isn't on Patch Now!\n\nPatch Now! lists CVEs published since ${meta.since} with CVSS 9.0 or higher, ` +
          `plus CVEs CISA added to KEV in that time. See https://www.cve.org/CVERecord?id=${id}\n`,
        404
      );
    }
    return markdown(cvePage({ r, meta, today, blog, origin }));
  }
  return markdown('# Not found\n\nSee [llms.txt](/llms.txt) for every Markdown page.\n', 404);
}

// One cache entry per address, deploy, and UTC day: each deploy brings new data and a new version ID,
// and the day keeps "N days overdue" and "due today" right between the daily deploys.
async function cached(origin, path, env, ctx, make) {
  const v = `v=${env.CF_VERSION_METADATA?.id || 'dev'}&d=${new Date().toISOString().slice(0, 10)}`;
  const key = new Request(`${origin}${path}${path.includes('?') ? '&' : '?'}${v}`);
  let res = await caches.default.match(key);
  if (res) {
    // The zone's Browser Cache TTL rewrites Cache-Control on cache hits to 4 hours, which would
    // outlive a deploy by hours, so put back the value the response was rendered with.
    res = new Response(res.body, res);
    res.headers.set('Cache-Control', res.headers.get('X-Cache-Control'));
    res.headers.delete('X-Cache-Control');
  } else {
    res = await make();
    if (res.ok) {
      const stored = new Response(res.clone().body, res);
      stored.headers.set('X-Cache-Control', res.headers.get('Cache-Control'));
      ctx.waitUntil(caches.default.put(key, stored));
    }
  }
  return res;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    let path = url.pathname;
    if (path === '/mcp') {
      // The MCP tools read the JSON API in-process, through the same cache entries as /api/v1.
      return handleMcp(request, async (apiPath) => {
        const u = new URL(apiPath, url.origin);
        const res = await cached(url.origin, apiCacheKey(u), env, ctx, () => handleApi(new Request(u), env, u));
        return res.json();
      });
    }
    if (path === '/') {
      const wantsMarkdown = url.searchParams.get('format') === 'md' || (request.headers.get('Accept') || '').includes('text/markdown');
      if (!wantsMarkdown) {
        const page = await env.ASSETS.fetch(request);
        const res = new Response(page.body, page);
        res.headers.set('Link', MD_ALTERNATE);
        res.headers.append('Vary', 'Accept');
        return res;
      }
      path = markdownPath(url.searchParams);
    }

    // The JSON API's answers depend on the query, so its cache key keeps the parameters it reads.
    const api = path.startsWith('/api/');
    if (api) path = apiCacheKey(url);

    let res = await cached(url.origin, path, env, ctx, () => (api ? handleApi(request, env, url) : render(path, env, url.origin)));
    if (url.pathname === '/') {
      res = new Response(res.body, res);
      res.headers.append('Vary', 'Accept');
    }
    return res;
  }
};
