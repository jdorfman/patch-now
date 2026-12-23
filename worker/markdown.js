// Renders Patch Now!'s views as Markdown for agents. The rows and field names are the
// ones in web/data/critical/, and the ranking matches the homepage's default Priority sort.

import { addMonths } from './data.js';

const SG_ABC = 'https://sourcegraph.com/agentic-batch-changes?utm_source=patch-now&utm_medium=markdown';
const TIERS = ['Exploited', 'Likely', 'Severe'];
const tier = r => (r.kev_added ? 0 : (r.epss ?? 0) >= 0.1 ? 1 : 2);

// The homepage's default sort (SORTS.tier in templates/index.html): KEV first, those used in
// ransomware first, then the soonest CISA due date, then EPSS, then CVSS.
const byPriority = (a, b) =>
  tier(a) - tier(b) ||
  !!b.ransomware - !!a.ransomware ||
  (a.kev_due || '9').localeCompare(b.kev_due || '9') ||
  (b.epss ?? -1) - (a.epss ?? -1) ||
  (b.cvss ?? 0) - (a.cvss ?? 0);

const monthName = m => new Date(`${m}-01T00:00Z`).toLocaleDateString('en-US', { month: 'long', year: 'numeric', timeZone: 'UTC' });
const cell = s => String(s ?? '').replace(/\|/g, '\\|').replace(/\s+/g, ' ');
const pct = x => (x == null ? '' : `${(x * 100).toFixed(1)}%`);
const score = r => (r.cvss == null ? '' : r.cvss.toFixed(1));
const yaml = v => (v == null ? 'null' : typeof v === 'string' ? JSON.stringify(v) : String(v));
const daysBetween = (a, b) => Math.round((Date.parse(b) - Date.parse(a)) / 86400000);

function kev(r, today) {
  if (!r.kev_added) return '';
  const late = daysBetween(r.kev_due, today);
  return [
    `added ${r.kev_added}`,
    `due ${r.kev_due}`,
    late > 0 ? `${late} days overdue` : late === 0 ? 'due today' : '',
    r.ransomware ? 'ransomware' : ''
  ].filter(Boolean).join(', ');
}

function fixLinks(r, blog) {
  return [
    r.fix_url && `[${r.fix_kind === 'patch' ? 'Patch' : 'Advisory'}](${r.fix_url})`,
    blog[r.id] && `[Blog post](${blog[r.id]})`,
    r.pkg && `[Prompt](/cve/${r.id}.md#prompt)`
  ].filter(Boolean).join(' · ');
}

function table(rows, meta, today, blog) {
  const lines = [
    '| # | Priority | CVE | Vendor | Product | Listed | CVSS | EPSS | KEV | Fix |',
    '|--:|---|---|---|---|---|--:|--:|---|---|'
  ];
  rows.forEach((r, i) => {
    const listed = r.kev_added && r.date < meta.since
      ? `${r.kev_added} (added to KEV, published ${r.date.slice(0, 7)})` : r.date;
    lines.push(`| ${i + 1} | ${TIERS[tier(r)]} | [${r.id}](/cve/${r.id}.md) | ${cell(r.vendor)} | ${cell(r.product)} | ${listed} | ${score(r)} | ${pct(r.epss)} | ${kev(r, today)} | ${fixLinks(r, blog)} |`);
  });
  return lines.join('\n');
}

/** A month view: its CVEs with a fix by priority, then the ones a dependency upgrade fixes. */
export function monthPage({ month, rows, spill, meta, today, blog, origin }) {
  rows = [...rows].sort(byPriority);
  const name = monthName(month);
  const prev = meta.months.includes(addMonths(month, -1)) && addMonths(month, -1);
  const next = meta.months.includes(addMonths(month, 1)) && addMonths(month, 1);
  const prompts = [...rows, ...(spill?.rows || [])].filter(r => r.pkg).sort(byPriority);
  const out = [
    '---',
    `title: ${yaml(`Patch these now · ${name}`)}`,
    'view: month',
    `month: ${month}`,
    `rows: ${rows.length}`,
    `data_through: ${meta.latest}`,
    `url: ${origin}/${month === meta.current ? '' : `?month=${month}`}`,
    '---',
    '',
    `# Patch these now · ${name}`,
    '',
    `${rows.length} exploited or critical CVEs with a fix were published or added to CISA KEV in ${name}. ` +
      `${rows.filter(r => r.kev_added).length} are exploited (on KEV) and ${rows.filter(r => r.pkg).length} are fixable with an Agentic Batch Changes prompt.`,
    '',
    'Ranked by priority: KEV entries used in ransomware first, then by soonest CISA due date, then EPSS, then CVSS. ' +
      'Priority is Exploited (on KEV), Likely (EPSS 10% or more), or Severe (CVSS 9.0 or more).',
    '',
    `Other views: ${[prev && `[${monthName(prev)}](/months/${prev}.md)`, next && `[${monthName(next)}](/months/${next}.md)`, '[last 12 months](/all.md)', '[all views](/llms.txt)'].filter(Boolean).join(', ')}.`,
    '',
    rows.length ? table(rows, meta, today, blog) : `No CVEs with a fix yet in ${name}.`
  ];
  if (spill) {
    out.push('', `## ${name} is still cooking, take a look at ${monthName(spill.month)}`, '', table([...spill.rows].sort(byPriority), meta, today, blog));
  }
  if (prompts.length) {
    out.push('', `## One dependency upgrade away (${prompts.length})`, '',
      `Each links a prompt for [Agentic Batch Changes](${SG_ABC}), which opens the upgrade in every repository that needs it.`, '');
    for (const r of prompts) out.push(`- [${r.id}](/cve/${r.id}.md#prompt): ${r.pkg.eco} \`${r.pkg.name}\`, fixed in ${r.pkg.fixed.join(', ')} (CVSS ${score(r)})`);
  }
  return out.join('\n') + '\n';
}

/** The last 12 months: one link per month, newest first. */
export function allPage({ meta, origin }) {
  return [
    '---',
    'title: "Patch these now · last 12 months"',
    'view: all',
    `data_through: ${meta.latest}`,
    `url: ${origin}/?all=1`,
    '---',
    '',
    '# Patch these now · last 12 months',
    '',
    `Exploited and critical CVEs with a fix, from ${monthName(meta.first)} to ${monthName(meta.current)}, one page per month. ` +
      'Each month is ranked by priority. [llms.txt](/llms.txt) lists each month\'s count.',
    '',
    ...[...meta.months].reverse().map(m => `- [${monthName(m)}](/months/${m}.md)`)
  ].join('\n') + '\n';
}

const VEC = {
  AV: { N: 'network-reachable', A: 'adjacent network', L: 'local access', P: 'physical access' },
  PR: { N: 'no auth', L: 'low privileges', H: 'high privileges' },
  UI: { N: 'no click', R: 'needs a click', P: 'needs a click', A: 'needs an active click' }
};

/** One CVE: its facts as front matter, then why it ranks where it does, the fix, and the prompt. */
export function cvePage({ r, meta, today, blog, origin }) {
  const vec = Object.fromEntries((r.vector || '').split('/').map(p => p.split(':')));
  const reach = ['AV', 'PR', 'UI'].map(k => VEC[k][vec[k]]).filter(Boolean).join(', ');
  const product = r.product || r.vendor;
  const fixed = r.pkg?.fixed || [];
  const front = {
    id: r.id, date: r.date, vendor: r.vendor, product: r.product, cvss: r.cvss, cvss_version: r.cvss_version,
    vector: r.vector, epss: r.epss, epss_pct: r.epss_pct, kev_added: r.kev_added, kev_due: r.kev_due,
    ransomware: !!r.ransomware, cwe: r.cwe, cwe_name: r.cwe_name
  };
  const out = ['---', ...Object.entries(front).map(([k, v]) => `${k}: ${yaml(v)}`)];
  if (r.pkg) out.push('pkg:', `  eco: ${yaml(r.pkg.eco)}`, `  name: ${yaml(r.pkg.name)}`, `  fixed: [${fixed.map(yaml).join(', ')}]`);
  else out.push('pkg: null');
  out.push(`fix_url: ${yaml(r.fix_url)}`, `fix_kind: ${yaml(r.fix_kind)}`, `blog_url: ${yaml(blog[r.id])}`,
    `url: ${origin}/?q=${r.id}`, `data_through: ${meta.latest}`, '---', '');

  out.push(`# ${r.id}: ${r.cwe_name || r.cwe || 'Vulnerability'} in ${product}`, '');
  const facts = [`Priority: ${TIERS[tier(r)]}.`];
  facts.push(r.kev_added ? `On CISA KEV: ${kev(r, today)}.` : 'Not on CISA KEV.');
  if (r.cvss != null) facts.push(`CVSS ${score(r)} (${r.cvss_version})${reach ? `, ${reach}` : ''}.`);
  if (r.epss != null) facts.push(`EPSS ${pct(r.epss)}, higher than ${Math.min(99.9, Math.floor(r.epss_pct * 1000) / 10)}% of all CVEs.`);
  facts.push(r.kev_added && r.date < meta.since ? `Published ${r.date}, added to KEV ${r.kev_added}.` : `Published ${r.date}.`);
  out.push(facts.join(' '), '', r.description || '');
  if ((r.description || '').endsWith('…')) out.push('', `The full description is on NVD.`);

  out.push('', '## Fix', '');
  if (r.pkg) {
    const which = fixed.length > 1 ? `${fixed.slice(0, -1).join(', ')}, or ${fixed.at(-1)}, whichever matches your version line` : `${fixed[0]} or later`;
    out.push(`- Upgrade the ${r.pkg.eco} package \`${r.pkg.name}\` to ${which}.`);
  }
  if (r.fix_url) out.push(`- ${r.fix_kind === 'patch' ? 'Patch' : 'Advisory'}: ${r.fix_url}`);
  if (blog[r.id]) out.push(`- Blog post: ${blog[r.id]}`);
  if (!r.pkg && !r.fix_url) out.push('- No fix link yet. Check the vendor and NVD.');
  out.push(`- NVD: https://nvd.nist.gov/vuln/detail/${r.id}`, `- CVE record: https://www.cve.org/CVERecord?id=${r.id}`);

  if (r.pkg) {
    out.push('', '## Prompt', '',
      `Paste this into [Agentic Batch Changes](${SG_ABC}) to open the upgrade as a draft changeset in every repository that needs it.`,
      '', '```text', globalThis.fixPrompt(r), '```');
  }
  return out.join('\n') + '\n';
}
