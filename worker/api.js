// The public JSON API under /api/v1. Each response is built from the build's data files on
// request; index.js caches it per normalized address until the next deploy.
import '../web/static/js/prompt.js';
import { loadBlogPosts, loadCve, loadMeta, loadMonth } from './data.js';

const SITE_URL = 'https://patch-now.justindorfman.com';
const SCHEMA_VERSION = 1;
const MONTH = /^\d{4}-\d{2}$/;
const CVE_ID = /^CVE-\d{4}-\d{4,}$/i;
const PARAMS = { cves: ['month', 'vendor', 'kev'], week: ['vendor', 'kev'], kev: ['vendor'] };

// The address a response is cached under: known parameters only, sorted, so ?b=1&a=2 and
// ?a=2&b=1&utm=x share one entry.
export function apiCacheKey(url) {
  const route = url.pathname.split('/')[3] || '';
  const params = new URLSearchParams();
  for (const name of (PARAMS[route] || []).toSorted()) {
    const value = url.searchParams.get(name);
    if (value) params.set(name, value);
  }
  const query = params.toString();
  return url.pathname.replace(/\/+$/, '') + (query ? `?${query}` : '');
}

export async function handleApi(request, env, url) {
  if (request.method !== 'GET' && request.method !== 'HEAD') return error(405, 'Use GET.');
  const origin = url.origin;
  const meta = await loadMeta(env, origin);
  const [, , version, route, arg] = url.pathname.replace(/\/+$/, '').split('/');
  if (version !== 'v1') return error(404, 'Unknown API version. Start at /api/v1.');
  const q = url.searchParams;

  if (!route) return json(meta, index(meta));

  if (route === 'cve' && arg) {
    if (!CVE_ID.test(arg)) return error(400, 'Give a CVE ID such as CVE-2026-149818.');
    const row = await loadCve(env, origin, arg.toUpperCase());
    if (!row) return error(404, `${arg.toUpperCase()} isn't in Patch Now's 12-month window.`);
    const blogs = await loadBlogPosts(env, origin);
    const out = shape(row, blogs);
    if (row.pkg) out.prompt = globalThis.fixPrompt(row);
    return json(meta, { cve: out });
  }

  if (route === 'cves' && !arg) {
    const month = q.get('month') || meta.current;
    if (!MONTH.test(month)) return error(400, 'month must look like 2026-12.');
    const rows = await loadMonth(env, origin, meta, month);
    if (rows === null) return error(404, `${month} is outside the window, ${meta.first} to ${meta.current}.`);
    const blogs = await loadBlogPosts(env, origin);
    return json(meta, { month, cves: filter(rows, q).map((r) => shape(r, blogs)) });
  }

  if (route === 'week' && !arg) {
    const since = daysBefore(meta.latest, 6);
    const months = [...new Set([since.slice(0, 7), meta.latest.slice(0, 7)])];
    const listed = (await Promise.all(months.map((m) => loadMonth(env, origin, meta, m)))).flat().filter(Boolean);
    const blogs = await loadBlogPosts(env, origin);
    const added = (await loadKev(env, origin)).filter((r) => r.kev_added >= since);
    return json(meta, {
      since,
      new: filter(listed.filter((r) => r.date >= since), q).map((r) => shape(r, blogs)),
      kev_added: filter(added, q, false).map((r) => shape(r, blogs)),
    });
  }

  if (route === 'kev' && !arg) {
    const blogs = await loadBlogPosts(env, origin);
    return json(meta, { cves: filter(await loadKev(env, origin), q, false).map((r) => shape(r, blogs)) });
  }

  return error(404, 'No such endpoint. See /api/v1 for the list.');
}

function index(meta) {
  return {
    window: { since: meta.since, months: meta.months, current_month: meta.current },
    endpoints: {
      cves: `${SITE_URL}/api/v1/cves?month={YYYY-MM}&vendor={vendor}&kev=1`,
      cve: `${SITE_URL}/api/v1/cve/{CVE-ID}`,
      week: `${SITE_URL}/api/v1/week`,
      kev: `${SITE_URL}/api/v1/kev`,
      feeds: [`${SITE_URL}/feeds/kev.xml`, `${SITE_URL}/feeds/cves.xml`],
    },
    notes:
      'cves lists the rows with a fix that the month view shows, in Priority order. cve finds any CVE in the window and adds the Agentic Batch Changes prompt when a dependency upgrade fixes it.',
  };
}

// The table's default order: KEV first (ransomware first, soonest due), then EPSS, then CVSS.
const tier = (r) => (r.kev_added ? 0 : (r.epss ?? 0) >= 0.1 ? 1 : 2);
export const priority = (a, b) =>
  tier(a) - tier(b) ||
  !!b.ransomware - !!a.ransomware ||
  (a.kev_due || '9').localeCompare(b.kev_due || '9') ||
  (b.epss ?? -1) - (a.epss ?? -1) ||
  (b.cvss ?? 0) - (a.cvss ?? 0);

// KEV lists stay newest first, as kev.json has them; other lists take the table's Priority order.
function filter(rows, q, sort = true) {
  const vendor = q.get('vendor')?.toLowerCase();
  const kev = q.get('kev') === '1';
  const out = rows.filter((r) => (!vendor || r.vendor?.toLowerCase() === vendor) && (!kev || r.kev_added));
  return sort ? out.sort(priority) : out;
}

function shape(row, blogs) {
  const blog = blogs[row.id]?.replace('utm_medium=markdown', 'utm_medium=api') ?? null;
  return { ...row, blog_url: blog, url: `${SITE_URL}/?q=${row.id}` };
}

async function loadKev(env, origin) {
  const res = await env.ASSETS.fetch(new URL('/data/critical/kev.json', origin));
  return res.ok ? res.json() : [];
}

function daysBefore(day, n) {
  const d = new Date(`${day}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() - n);
  return d.toISOString().slice(0, 10);
}

function json(meta, body) {
  return new Response(
    JSON.stringify({ schema_version: SCHEMA_VERSION, data_through: meta.latest, ...body }),
    { headers: HEADERS },
  );
}

function error(status, message) {
  return new Response(JSON.stringify({ schema_version: SCHEMA_VERSION, error: message }), {
    status,
    headers: { ...HEADERS, 'cache-control': 'no-store' },
  });
}

const HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'access-control-allow-origin': '*',
  'cache-control': 'public, max-age=300',
};
