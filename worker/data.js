// Loads Patch Now!'s rows from the JSON the build writes to web/data/, through the ASSETS binding.
// Each request reads one month file or one day file, never all of fixable.json, which is
// too big to parse within a free-plan Worker's 10 ms of CPU.

async function json(env, origin, path) {
  const res = await env.ASSETS.fetch(new URL(path, origin));
  return res.ok ? res.json() : null;
}

/** "2026-11" moved n months, like addMonths in templates/index.html. */
export function addMonths(month, n) {
  const t = Number(month.slice(0, 4)) * 12 + Number(month.slice(5)) - 1 + n;
  return `${Math.floor(t / 12)}-${String((t % 12) + 1).padStart(2, '0')}`;
}

/** The window: its first and current (12th) month, and the newest data date. */
export async function loadMeta(env, origin) {
  const index = await json(env, origin, '/data/critical_cves_current_year.json');
  const first = index.since.slice(0, 7);
  const current = addMonths(first, 11);
  const months = Array.from({ length: 12 }, (_, i) => addMonths(first, i));
  return { since: index.since, latest: index.latest, first, current, months };
}

/** The rows a month view shows with "Has a fix" on: [] for a month in the window with none, null outside it. */
export async function loadMonth(env, origin, meta, month) {
  if (!meta.months.includes(month)) return null;
  return (await json(env, origin, `/data/critical/months/${month}.json`)) || [];
}

/** One CVE's row, with its date, or null when the CVE isn't in the window. Includes CVEs with no fix. */
export async function loadCve(env, origin, id) {
  const day = (await json(env, origin, '/data/critical/ids.json'))?.[id];
  const row = day && (await json(env, origin, `/data/critical/${day}.json`))?.find(r => r.id === id);
  return row ? { date: day, ...row } : null;
}

/** Blog posts about a CVE, by CVE ID, from data/blog_posts.py. */
export async function loadBlogPosts(env, origin) {
  return (await json(env, origin, '/data/blog_posts.json')) || {};
}
