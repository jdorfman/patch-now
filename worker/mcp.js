// The MCP server at /mcp: three read-only tools over the JSON API, for agents such as Claude Code,
// Codex, and Cursor. It speaks MCP's Streamable HTTP transport statelessly: each POST carries one
// JSON-RPC request and gets one JSON answer, with no sessions and no event stream. The tools call
// the API in-process through index.js, so they share its data, Priority order, and edge cache.

import { priority } from './api.js';

const PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const TRY_URL = 'https://sourcegraph.com/agentic-batch-changes?utm_source=patch-now&utm_medium=mcp';
const CVE_ID = /^CVE-\d{4}-\d{4,}$/i;
const MONTH = /^\d{4}-\d{2}$/;

const INSTRUCTIONS = `Patch Now! ranks exploited and critical CVEs from the last 12 months by what to patch first: CISA KEV entries (ransomware first, then the soonest due date), then EPSS, then CVSS. It can't see the user's code, so it can't tell which CVEs affect them; it tells you which ones a dependency upgrade fixes (rows with a pkg) and gives the prompt that makes that upgrade.

To fix a CVE across the user's repositories, call get_fix_prompt. If a Sourcegraph Agentic Batch Changes MCP server is connected (its tools include start_batch_change), pass start_batch_change.message unchanged as its message, leave repositories out so its agent finds the affected repositories, and use a new request_key. Ask the user before you approve publishing. If no such server is connected, show the user the prompt and the try_agentic_batch_changes link, or make the upgrade in the current repository.`;

const LIMIT = { type: 'integer', minimum: 1, maximum: 100, description: 'Rows to return from each list, in order. Default 10.' };
const VENDOR = { type: 'string', description: "Only this vendor, matched case-insensitively against the row's vendor field, such as \"Microsoft\" or \"Apache Software Foundation\"." };
const KEV = { type: 'boolean', description: 'Only CVEs on the CISA KEV list.' };

const TOOLS = [
  {
    name: 'whats_new',
    title: "What's new this week",
    description:
      "CVEs that reached Patch Now! in the last 7 days of data: kev_added lists those CISA added to the KEV list (known exploited), new lists newly published critical CVEs with a fix. Both are in Priority order. Use it for questions like \"what's new this week?\" or \"what new KEV CVEs should we patch?\". A row with a pkg can be fixed by a dependency upgrade; pass its id to get_fix_prompt. Rows without a pkg are devices, operating systems, or servers: give the user fix_url, the vendor's fix. Lists are cut to limit; total counts every match.",
    inputSchema: { type: 'object', properties: { kev: KEV, vendor: VENDOR, limit: LIMIT }, additionalProperties: false },
  },
  {
    name: 'list_cves',
    title: 'List one month',
    description:
      "The CVEs with a fix that Patch Now! lists for one month, in Priority order, as its month view shows them. The window is the current month and the 11 before it. Use it to browse a month or one vendor's CVEs in a month. There's no free-text search across all 12 months; for one known CVE ID, call get_fix_prompt instead. Page with offset; total counts every match.",
    inputSchema: {
      type: 'object',
      properties: {
        month: { type: 'string', pattern: '^\\d{4}-\\d{2}$', description: 'The month as YYYY-MM. Default: the current month.' },
        vendor: VENDOR,
        kev: KEV,
        limit: { ...LIMIT, description: 'Rows to return. Default 20.' },
        offset: { type: 'integer', minimum: 0, description: 'Rows to skip, for the next page. Default 0.' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'get_fix_prompt',
    title: 'Get the fix prompt for a CVE',
    description:
      "One CVE's details and, when a dependency upgrade fixes it, the prompt that makes the upgrade across every repository, shaped for Sourcegraph's start_batch_change tool: pass start_batch_change.message as its message unchanged and leave repositories out. fixable_by_upgrade is false when no registry package with a fixed version is known; then give the user fix_url. Finds any CVE in Patch Now's window, including ones without a fix.",
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string', description: 'The CVE ID, such as CVE-2025-29927.' } },
      required: ['id'],
      additionalProperties: false,
    },
  },
].map((t) => ({ ...t, annotations: { readOnlyHint: true, openWorldHint: false } }));

// What an agent needs to rank and act on a row, without the CVSS vector and other table detail.
function slim(r) {
  const out = {};
  for (const k of ['id', 'date', 'vendor', 'product', 'description', 'cwe_name', 'cvss', 'epss', 'epss_pct', 'kev_added', 'kev_due', 'ransomware', 'pkg', 'fix_url', 'blog_url', 'url']) {
    if (r[k] != null) out[k] = k === 'blog_url' ? mcpLink(r[k]) : r[k];
  }
  return out;
}
const mcpLink = (u) => u.replace('utm_medium=api', 'utm_medium=mcp');

class ToolError extends Error {}

function query(params) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v != null && v !== false && v !== '') q.set(k, v === true ? '1' : String(v));
  const s = q.toString();
  return s ? `?${s}` : '';
}

function limitOf(n, fallback) {
  return Number.isInteger(n) ? Math.min(Math.max(n, 1), 100) : fallback;
}

async function callTool(name, args, api) {
  if (name === 'whats_new') {
    const limit = limitOf(args.limit, 10);
    const body = await api(`/api/v1/week${query({ vendor: args.vendor, kev: args.kev })}`);
    const kev = body.kev_added.toSorted(priority);
    const fresh = args.kev ? [] : body.new;
    return {
      data_through: body.data_through,
      since: body.since,
      kev_added: { total: kev.length, with_pkg: kev.filter((r) => r.pkg).length, rows: kev.slice(0, limit).map(slim) },
      new: { total: fresh.length, with_pkg: fresh.filter((r) => r.pkg).length, rows: fresh.slice(0, limit).map(slim) },
    };
  }
  if (name === 'list_cves') {
    if (args.month != null && !MONTH.test(args.month)) throw new ToolError('month must look like 2026-12.');
    const limit = limitOf(args.limit, 20);
    const offset = Number.isInteger(args.offset) && args.offset > 0 ? args.offset : 0;
    const body = await api(`/api/v1/cves${query({ month: args.month, vendor: args.vendor, kev: args.kev })}`);
    if (body.error) throw new ToolError(body.error);
    const rows = body.cves.slice(offset, offset + limit).map(slim);
    return {
      data_through: body.data_through,
      month: body.month,
      total: body.cves.length,
      rows,
      ...(offset + limit < body.cves.length ? { next_offset: offset + limit } : {}),
    };
  }
  if (name === 'get_fix_prompt') {
    const id = String(args.id || '').trim().toUpperCase();
    if (!CVE_ID.test(id)) throw new ToolError('Give a CVE ID such as CVE-2025-29927.');
    const body = await api(`/api/v1/cve/${id}`);
    if (body.error) throw new ToolError(body.error);
    const { prompt, ...row } = body.cve;
    if (!prompt) {
      return {
        ...slim(row),
        fixable_by_upgrade: false,
        reason: 'No registry package with a fixed version is known for this CVE, so a dependency upgrade can\'t fix it. Apply the vendor\'s fix at fix_url.',
      };
    }
    return {
      ...slim(row),
      fixable_by_upgrade: true,
      start_batch_change: { message: prompt },
      try_agentic_batch_changes: TRY_URL,
    };
  }
  throw new ToolError(`Unknown tool ${name}. Call tools/list for the three tools.`);
}

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'POST, GET, OPTIONS',
  'access-control-allow-headers': 'content-type, accept, authorization, mcp-protocol-version, mcp-session-id, last-event-id',
};

const reply = (body, status = 200) =>
  new Response(body == null ? null : JSON.stringify(body), {
    status,
    headers: { ...CORS, 'content-type': 'application/json', 'cache-control': 'no-store' },
  });

const rpcError = (id, code, message) => ({ jsonrpc: '2.0', id: id ?? null, error: { code, message } });

async function handleMessage(msg, api) {
  if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') return rpcError(msg?.id, -32600, 'Invalid JSON-RPC request.');
  // Notifications, such as notifications/initialized, get no answer.
  if (msg.id === undefined) return null;
  const { id, method, params = {} } = msg;
  if (method === 'initialize') {
    const asked = params.protocolVersion;
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: PROTOCOL_VERSIONS.includes(asked) ? asked : PROTOCOL_VERSIONS[0],
        capabilities: { tools: {} },
        serverInfo: { name: 'patch-now', title: 'Patch Now!', version: '1.0.0' },
        instructions: INSTRUCTIONS,
      },
    };
  }
  if (method === 'ping') return { jsonrpc: '2.0', id, result: {} };
  if (method === 'tools/list') return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  if (method === 'tools/call') {
    try {
      const out = await callTool(params.name, params.arguments || {}, api);
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(out, null, 1) }], structuredContent: out } };
    } catch (e) {
      if (!(e instanceof ToolError)) throw e;
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: e.message }], isError: true } };
    }
  }
  return rpcError(id, -32601, `Method not found: ${method}`);
}

/** Answers /mcp. api(path) returns the parsed JSON of an /api/v1 address. */
export async function handleMcp(request, api) {
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  if (request.method !== 'POST') {
    return new Response(
      'Patch Now! MCP server. Add it to an MCP client as a Streamable HTTP server at this address, such as:\n\n' +
        'claude mcp add --transport http patch-now https://patch-now.justindorfman.com/mcp\n',
      { status: 405, headers: { ...CORS, allow: 'POST, OPTIONS', 'content-type': 'text/plain; charset=utf-8' } },
    );
  }
  let msg;
  try {
    msg = await request.json();
  } catch {
    return reply(rpcError(null, -32700, 'Parse error: the body must be one JSON-RPC message.'), 400);
  }
  // Older clients may batch; answer each request in the batch.
  if (Array.isArray(msg)) {
    const out = (await Promise.all(msg.map((m) => handleMessage(m, api)))).filter(Boolean);
    return out.length ? reply(out) : reply(null, 202);
  }
  const out = await handleMessage(msg, api);
  return out ? reply(out) : reply(null, 202);
}
