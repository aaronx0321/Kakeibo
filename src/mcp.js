// Claude connector (BUILD .65): a remote MCP server at /mcp with its own OAuth 2.1 sign-in, so Claude (claude.ai,
// Desktop, mobile, Claude Code) can add expenses without ever seeing a key.
//   /.well-known/oauth-protected-resource[/mcp]  -> where to sign in (RFC 9728)
//   /.well-known/oauth-authorization-server      -> OAuth metadata (RFC 8414)
//   POST /oauth/register  -> Dynamic Client Registration (RFC 7591); only Claude's or Muse's callback, or a loopback redirect
//   /oauth/authorize      -> Kakeibo passcode page; issues a 5-minute code (PKCE S256 required)
//   POST /oauth/token     -> code or refresh token -> 1 h access token + rotating 90-day refresh token
//   POST /mcp             -> Streamable HTTP (JSON replies). Tools: add_expenses, list_recent, edit_expense, delete_expense.
//                            Edit and delete are marked destructive and need confirmed:true, given only after Aaron says yes in chat.
// Sign-in records live in their own Durable Object ('oauth'), so a code is readable right after it is made.
// Each sign-in is a "connection" (grant). Revoking it (POST /api/keys {"action":"revoke-connector","id":"<id>|all"} with the
// main key) kills its tokens at once, without touching LOG_KEY, the passcode or the app.
import { hmac, same, b64url, addEntries, recentEntries, changeEntry } from './worker.js';

const oauth = env => env.STORE.get(env.STORE.idFromName('oauth'));
const rand = (n = 32) => b64url(crypto.getRandomValues(new Uint8Array(n)));
const th = t => hmac('kakeibo-mcp-token-v1', t);
const ACCESS_TTL = 3600, REFRESH_TTL = 90 * 86400, CODE_TTL = 300, CLIENT_TTL = 365 * 86400;
const SCOPE = 'expenses.add';
const VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Authorization, Content-Type, Mcp-Protocol-Version, Mcp-Session-Id', 'Access-Control-Expose-Headers': 'WWW-Authenticate, Mcp-Session-Id' };
const cj = (code, obj, extra = {}) => new Response(JSON.stringify(obj), { status: code, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS, ...extra } });
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

// Hosted callbacks, matched exactly: Claude, and Muse (Meta AI's agent)
const HOSTED_CALLBACKS = ['https://claude.ai/api/mcp/auth_callback', 'https://claude.com/api/mcp/auth_callback', 'https://agent.meta.ai/api/hatch/oauth/callback'];
// One of the hosted callbacks, or a loopback redirect on any port (Claude Code)
function redirectAllowed(u) {
  if (HOSTED_CALLBACKS.includes(u)) return true;
  try { const x = new URL(u); return x.protocol === 'http:' && (x.hostname === 'localhost' || x.hostname === '127.0.0.1') && !x.username && !x.password; } catch (_) { return false; }
}
function redirectMatches(registered, given) {
  if (registered.includes(given)) return true;
  try {
    const g = new URL(given);
    if (g.protocol !== 'http:' || !['localhost', '127.0.0.1'].includes(g.hostname)) return false;
    return registered.some(r => { try { const x = new URL(r); return x.protocol === 'http:' && x.hostname === g.hostname && x.pathname === g.pathname; } catch (_) { return false; } });
  } catch (_) { return false; }
}

export const isMcpPath = p => p === '/mcp' || p.startsWith('/oauth/') || p.startsWith('/.well-known/oauth-');

export async function handleMcpRoutes(req, env, ctx, url) {
  const p = url.pathname, o = url.origin;
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  if (p === '/.well-known/oauth-protected-resource' || p === '/.well-known/oauth-protected-resource/mcp')
    return cj(200, { resource: o + '/mcp', authorization_servers: [o], scopes_supported: [SCOPE], bearer_methods_supported: ['header'], resource_name: 'Orbit' });
  if (p.startsWith('/.well-known/oauth-authorization-server'))
    return cj(200, {
      issuer: o, authorization_endpoint: o + '/oauth/authorize', token_endpoint: o + '/oauth/token', registration_endpoint: o + '/oauth/register',
      response_types_supported: ['code'], grant_types_supported: ['authorization_code', 'refresh_token'], code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'], scopes_supported: [SCOPE],
    });
  if (p === '/oauth/register') return register(req);
  if (p === '/oauth/authorize') return authorize(req, env, url);
  if (p === '/oauth/token') return token(req, env);
  if (p === '/mcp') return mcp(req, env, ctx, url);
  return cj(404, { error: 'not_found' });

  async function register(req) {
    if (req.method !== 'POST') return cj(405, { error: 'invalid_request' });
    const b = await req.json().catch(() => null);
    const uris = b && Array.isArray(b.redirect_uris) ? b.redirect_uris.map(String).slice(0, 5) : [];
    if (!uris.length || !uris.every(redirectAllowed)) return cj(400, { error: 'invalid_redirect_uri', error_description: "Only Claude's or Muse's callback, or a loopback redirect, is allowed." });
    const client = { client_id: 'kc_' + rand(18), client_name: String(b.client_name || 'Claude').replace(/[\u0000-\u001f<>]/g, '').slice(0, 60), redirect_uris: uris, at: new Date().toISOString() };
    await oauth(env).kput('client:' + client.client_id, client, CLIENT_TTL);
    return cj(201, { client_id: client.client_id, client_id_issued_at: Math.floor(Date.now() / 1000), client_name: client.client_name, redirect_uris: uris,
      token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], scope: SCOPE });
  }
}

async function authorize(req, env, url) {
  const q = req.method === 'POST' ? Object.fromEntries((await req.formData().catch(() => new FormData())).entries()) : Object.fromEntries(url.searchParams);
  const client = q.client_id ? await oauth(env).kget('client:' + String(q.client_id)) : null;
  if (!client) return page('This sign-in link is not valid. Remove the connector in your assistant and add it again.', null, 400);
  const redirect = String(q.redirect_uri || (client.redirect_uris.length === 1 ? client.redirect_uris[0] : ''));
  if (!redirectMatches(client.redirect_uris, redirect)) return page('This sign-in link has an unknown return address.', null, 400);
  const back = (params) => { const u = new URL(redirect); for (const [k, v] of Object.entries(params)) if (v != null && v !== '') u.searchParams.set(k, v); u.searchParams.set('iss', url.origin); return new Response(null, { status: 302, headers: { Location: u.toString(), 'Cache-Control': 'no-store' } }); };
  if (q.response_type !== 'code') return back({ error: 'unsupported_response_type', state: q.state });
  if (!q.code_challenge || q.code_challenge_method !== 'S256') return back({ error: 'invalid_request', error_description: 'PKCE S256 required', state: q.state });
  const host = new URL(redirect).host;
  if (req.method === 'GET') return page('', { q, client, host });
  if (q.deny) return back({ error: 'access_denied', state: q.state });
  // Passcode check, rate limited like the app's own login
  const ip = req.headers.get('CF-Connecting-IP') || 'unknown', rlKey = 'rl:' + ip;
  const tries = +(await env.KV.get(rlKey)) || 0;
  if (tries >= 10) return page('Too many wrong tries. Wait 15 minutes and try again.', { q, client, host }, 429);
  const ok = env.PASSCODE && same(await hmac('cmp', String(q.passcode || '')), await hmac('cmp', env.PASSCODE));
  if (!ok) { await env.KV.put(rlKey, String(tries + 1), { expirationTtl: 900 }); return page("That passcode isn't right.", { q, client, host }, 401); }
  const code = rand();
  await oauth(env).kput('code:' + (await th(code)), { client_id: client.client_id, client_name: client.client_name, redirect_uri: redirect, challenge: String(q.code_challenge), scope: SCOPE }, CODE_TTL);
  return back({ code, state: q.state });
}

async function issue(env, grantId, clientId) {
  const st = oauth(env), access = 'kat_' + rand(), refresh = 'kar_' + rand();
  await st.kput('at:' + (await th(access)), { grant: grantId }, ACCESS_TTL);
  await st.kput('rt:' + (await th(refresh)), { grant: grantId, client_id: clientId }, REFRESH_TTL);
  return cj(200, { access_token: access, token_type: 'Bearer', expires_in: ACCESS_TTL, refresh_token: refresh, scope: SCOPE });
}
async function token(req, env) {
  if (req.method !== 'POST') return cj(405, { error: 'invalid_request' });
  const f = Object.fromEntries((await req.formData().catch(() => new FormData())).entries());
  const st = oauth(env), bad = d => cj(400, { error: 'invalid_grant', error_description: d });
  if (f.grant_type === 'authorization_code') {
    const c = f.code ? await st.ktake('code:' + (await th(String(f.code)))) : null;
    if (!c) return bad('code expired or used');
    if (f.client_id && f.client_id !== c.client_id) return bad('client mismatch');
    if (f.redirect_uri && f.redirect_uri !== c.redirect_uri) return bad('redirect mismatch');
    const digest = b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(f.code_verifier || ''))));
    if (!f.code_verifier || !same(digest, c.challenge)) return bad('PKCE check failed');
    const grantId = 'g' + rand(9);
    await st.kput('grant:' + grantId, { id: grantId, client: c.client_name, at: new Date().toISOString() });
    return issue(env, grantId, c.client_id);
  }
  if (f.grant_type === 'refresh_token') {
    const r = f.refresh_token ? await st.ktake('rt:' + (await th(String(f.refresh_token)))) : null; // rotated: each refresh token works once
    if (!r || (f.client_id && f.client_id !== r.client_id)) return bad('refresh token not valid');
    const g = await st.kget('grant:' + r.grant);
    if (!g) return bad('connection revoked');
    g.used = new Date().toISOString(); await st.kput('grant:' + r.grant, g);
    return issue(env, r.grant, r.client_id);
  }
  return cj(400, { error: 'unsupported_grant_type' });
}

// Connections (grants) for /api/keys: list and revoke with the main key
export async function listConnectors(env) { return (await oauth(env).klist('grant:')).map(([, g]) => g); }
export async function revokeConnector(env, id) {
  const st = oauth(env);
  if (id === 'all') return st.kdelPrefix('grant:');
  if (!/^g[\w-]{6,20}$/.test(String(id))) return 0;
  const had = await st.kget('grant:' + id); await st.kdel('grant:' + id); return had ? 1 : 0;
}

// ---- MCP (Streamable HTTP, stateless, JSON replies) ----
const CATS = 'Eating out, Groceries, Transport, Household supplies, Entertainment, Shopping, Bills & utilities, Other (Transfer for top-ups)';
const METHODS = 'Suica, PayPay, PayPay Credit (Visa •8158), PayPay Credit (Mastercard •6994), SMBC, au PAY, au PAY Credit Card, FamiPay, Starbucks Card, EPOS Card, Cash';
const TOOLS = [
  {
    name: 'add_expenses',
    title: 'Add expenses to Orbit',
    description: "Log one or more of Aaron's expenses or top-ups in his Orbit expense tracker (JPY, Tokyo time). Only adds; it never edits or deletes. " +
      'An entry with the same date, time, merchant and amount as an existing one is skipped, so retrying is safe. Rules: amount is whole yen actually paid by card or cash ' +
      '(store points such as Yodobashi points are not spending: log only the card/cash part). A top-up or transfer between his own accounts uses kind "transfer", ' +
      'category "Transfer", method = where the money came from (e.g. SMBC) and to = the card topped up (e.g. FamiPay); transfers are not counted as spending. ' +
      'Prepaid card balances (Suica, PayPay, FamiPay, au PAY, Starbucks Card) update by themselves. Use names that match existing ones: call list_recent first if unsure. ' +
      'After adding, reply in one short line: merchant, ¥amount, time, category, method.',
    inputSchema: {
      type: 'object', additionalProperties: false, required: ['expenses'],
      properties: {
        expenses: {
          type: 'array', minItems: 1, maxItems: 30,
          items: {
            type: 'object', additionalProperties: false, required: ['date', 'merchant', 'amount', 'category', 'method'],
            properties: {
              date: { type: 'string', pattern: '^\\d{4}-\\d{2}-\\d{2}$', description: 'YYYY-MM-DD (Tokyo date)' },
              time: { type: 'string', pattern: '^\\d{2}:\\d{2}$', description: 'HH:MM, 24-hour Tokyo time, from the receipt if there is one' },
              merchant: { type: 'string', maxLength: 80, description: 'Store or payee as it appears (e.g. FamilyMart, Torikizoku Ichigaya). For a train ride: "Suica: A → B"' },
              amount: { type: 'integer', minimum: 0, description: 'Whole yen' },
              category: { type: 'string', maxLength: 40, description: 'One of: ' + CATS },
              method: { type: 'string', maxLength: 40, description: 'Payment method, exactly one of: ' + METHODS + '. For a transfer: the source.' },
              note: { type: 'string', maxLength: 200, description: 'Optional short note (what was bought)' },
              kind: { type: 'string', enum: ['expense', 'transfer'], description: 'Default expense' },
              to: { type: 'string', maxLength: 40, description: 'Transfers only: the card or account that received the money' },
            },
          },
        },
      },
    },
    annotations: { title: 'Add expenses', readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'list_recent',
    title: 'Find Orbit entries',
    description: 'Show recent entries in Orbit (newest last) with their ids, optionally filtered by date range or a word (merchant, note, category, method). ' +
      'Also returns the category and payment-method names in use, so new entries match them. Use it to find the id before editing or deleting.',
    inputSchema: { type: 'object', additionalProperties: false, properties: {
      n: { type: 'integer', minimum: 1, maximum: 100, description: 'How many entries (default 15)' },
      from: { type: 'string', pattern: '^\\d{4}-\\d{2}-\\d{2}$', description: 'Earliest date, YYYY-MM-DD' },
      to: { type: 'string', pattern: '^\\d{4}-\\d{2}-\\d{2}$', description: 'Latest date, YYYY-MM-DD' },
      query: { type: 'string', maxLength: 60, description: 'Word to match in merchant, note, category, method or id' },
    } },
    annotations: { title: 'Find entries', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'edit_expense',
    title: 'Change a past Orbit entry',
    description: 'Change fields of one existing entry, found by id (use list_recent). BEFORE calling, show Aaron the entry as it is and the change you plan, ' +
      'and wait for him to say yes in chat; then call with confirmed: true. Never call it on your own initiative or to "fix" something he did not ask about. ' +
      'Only the fields you pass change. A backup of the previous data is kept.',
    inputSchema: { type: 'object', additionalProperties: false, required: ['id', 'changes', 'confirmed'], properties: {
      id: { type: 'string', maxLength: 40, description: 'Entry id, e.g. e20261212-05' },
      changes: { type: 'object', additionalProperties: false, minProperties: 1, properties: {
        date: { type: 'string', pattern: '^\\d{4}-\\d{2}-\\d{2}$' }, time: { type: 'string', pattern: '^\\d{2}:\\d{2}$' }, merchant: { type: 'string', maxLength: 80 },
        amount: { type: 'integer', minimum: 0 }, category: { type: 'string', maxLength: 40 }, method: { type: 'string', maxLength: 40 },
        note: { type: 'string', maxLength: 200 }, kind: { type: 'string', enum: ['expense', 'transfer'] }, to: { type: 'string', maxLength: 40 },
      } },
      confirmed: { type: 'boolean', description: 'true only after Aaron approved this exact change in the conversation' },
    } },
    annotations: { title: 'Change an entry', readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'delete_expense',
    title: 'Delete a past Orbit entry',
    description: 'Remove one entry by id (use list_recent). BEFORE calling, show Aaron the entry and wait for him to say yes in chat; then call with confirmed: true. ' +
      'Never delete on your own initiative, e.g. to remove a duplicate he has not asked about. A backup of the previous data is kept.',
    inputSchema: { type: 'object', additionalProperties: false, required: ['id', 'confirmed'], properties: {
      id: { type: 'string', maxLength: 40, description: 'Entry id' },
      confirmed: { type: 'boolean', description: 'true only after Aaron approved deleting this entry in the conversation' },
    } },
    annotations: { title: 'Delete an entry', readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
  },
];
const yen = n => '¥' + Number(n).toLocaleString('en-US');
const line = e => `${e.id} · ${e.date}${e.time ? ' ' + e.time : ''} · ${e.merchant} · ${yen(e.amount)} · ${e.category} · ${e.method}${e.kind === 'transfer' ? ' → ' + e.to : ''}${e.note ? ' (' + e.note + ')' : ''}`;

async function callTool(name, args, env, ctx) {
  const text = (t, isError = false, structured) => ({ content: [{ type: 'text', text: t }], ...(structured ? { structuredContent: structured } : {}), ...(isError ? { isError: true } : {}) });
  if (name === 'add_expenses') {
    const r = await addEntries(env, ctx, args && args.expenses);
    if (r.code !== 200) return text('Not added: ' + (r.body.error || 'error ' + r.code), true);
    const { added, skipped } = r.body;
    const parts = [];
    if (added.length) parts.push('Added:\n' + added.map(line).join('\n'));
    if (skipped.length) parts.push(`Skipped ${skipped.length} already logged (${skipped.join(', ')}).`);
    return text(parts.join('\n'), false, { added: added.map(e => ({ id: e.id, date: e.date, time: e.time, merchant: e.merchant, amount: e.amount, category: e.category, method: e.method })), skipped });
  }
  if (name === 'list_recent') {
    const n = Math.min(Math.max(parseInt(args && args.n, 10) || 15, 1), 100);
    const D = /^\d{4}-\d{2}-\d{2}$/, f = { from: D.test(args.from || '') ? args.from : '', to: D.test(args.to || '') ? args.to : '', query: String(args.query || '').slice(0, 60) };
    const r = await recentEntries(env, n, f);
    if (!r) return text('No data yet.', true);
    return text(`Last ${r.expenses.length} of ${r.matched} matching (${r.total} entries in all):\n` + r.expenses.map(line).join('\n') +
      `\n\nCategories: ${r.categories.join(', ')}\nPayment methods: ${r.methods.join(', ')}\nCards with a tracked balance: ${r.cards_with_balance.join(', ')}`);
  }
  if (name === 'edit_expense' || name === 'delete_expense') {
    if (args.confirmed !== true) return text('Not changed: show Aaron the change first, and call again with confirmed: true once he says yes.', true);
    const del = name === 'delete_expense';
    if (!del && (!args.changes || typeof args.changes !== 'object' || !Object.keys(args.changes).length)) return text('Not changed: nothing to change.', true);
    const r = await changeEntry(env, ctx, args.id, del ? null : args.changes);
    if (r.code !== 200) return text('Not changed: ' + (r.body.error || 'error ' + r.code), true);
    return text(del ? 'Deleted: ' + line(r.body.before) : 'Changed:\nwas ' + line(r.body.before) + '\nnow ' + line(r.body.after), false, { before: r.body.before, after: r.body.after });
  }
  return null;
}

async function rpc(m, env, ctx) {
  const ok = result => ({ jsonrpc: '2.0', id: m.id, result }), err = (code, message) => ({ jsonrpc: '2.0', id: m.id ?? null, error: { code, message } });
  if (!m || m.jsonrpc !== '2.0' || typeof m.method !== 'string') return err(-32600, 'Invalid Request');
  if (m.id === undefined) return null; // notification (e.g. notifications/initialized)
  switch (m.method) {
    case 'initialize': {
      const want = m.params && m.params.protocolVersion;
      return ok({ protocolVersion: VERSIONS.includes(want) ? want : VERSIONS[0], capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'orbit', title: 'Orbit', version: '1.0.0' },
        instructions: "Aaron's personal expense tracker (JPY, Tokyo). Use add_expenses to log spending or top-ups he tells you about or sends receipts for; use list_recent to check names or duplicates. Edit or delete a past entry only after showing Aaron the change and getting his yes." });
    }
    case 'ping': return ok({});
    case 'tools/list': return ok({ tools: TOOLS });
    case 'tools/call': {
      const r = await callTool(m.params && m.params.name, (m.params && m.params.arguments) || {}, env, ctx).catch(e => ({ content: [{ type: 'text', text: 'Error: ' + e.message }], isError: true }));
      return r ? ok(r) : err(-32602, 'Unknown tool');
    }
    case 'resources/list': return ok({ resources: [] });
    case 'prompts/list': return ok({ prompts: [] });
    default: return err(-32601, 'Method not found');
  }
}

async function mcp(req, env, ctx, url) {
  const meta = url.origin + '/.well-known/oauth-protected-resource/mcp';
  const deny = (why) => cj(401, { error: 'invalid_token', error_description: why }, { 'WWW-Authenticate': `Bearer resource_metadata="${meta}", scope="${SCOPE}"${why ? ', error="invalid_token"' : ''}` });
  const auth = req.headers.get('Authorization') || '';
  if (!auth.startsWith('Bearer kat_')) return deny('');
  const st = oauth(env);
  const t = await st.kget('at:' + (await th(auth.slice(7))));
  if (!t || !(await st.kget('grant:' + t.grant))) return deny('token expired or connection revoked');
  if (req.method === 'GET') return new Response(null, { status: 405, headers: { Allow: 'POST', ...CORS } });
  if (req.method === 'DELETE') return new Response(null, { status: 405, headers: CORS });
  if (req.method !== 'POST') return cj(405, { error: 'POST only' });
  let body; try { body = await req.json(); } catch (_) { return cj(400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); }
  if (Array.isArray(body)) {
    const out = (await Promise.all(body.map(m => rpc(m, env, ctx)))).filter(Boolean);
    return out.length ? cj(200, out) : new Response(null, { status: 202, headers: CORS });
  }
  const r = await rpc(body, env, ctx);
  return r ? cj(200, r) : new Response(null, { status: 202, headers: CORS });
}

function page(msg, ctx, status = 200) {
  const hidden = ctx ? ['client_id', 'redirect_uri', 'response_type', 'code_challenge', 'code_challenge_method', 'state', 'scope', 'resource']
    .filter(k => ctx.q[k] != null).map(k => `<input type="hidden" name="${k}" value="${esc(ctx.q[k])}">`).join('') : '';
  const body = ctx ? `<form method="post" action="/oauth/authorize">${hidden}
<div class="brand"><img src="/favicon-dark-192.png" alt="" width="34" height="34">Connect to Orbit</div>
<p><b>${esc(ctx.client.client_name)}</b> wants to add, read and change your Orbit expenses. It will ask you before changing or deleting a past entry.</p>
<p class="small">You'll return to <b>${esc(ctx.host)}</b>.</p>
<input type="password" name="passcode" autocomplete="current-password" autofocus aria-label="Passcode" placeholder="Orbit passcode">
${msg ? `<div class="err" role="alert">${esc(msg)}</div>` : ''}
<button type="submit">Allow</button><button type="submit" name="deny" value="1" class="ghost" formnovalidate>Cancel</button>
</form>` : `<form><div class="brand">Orbit</div><div class="err" role="alert">${esc(msg)}</div></form>`;
  return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0d0d1a"><link rel="icon" type="image/png" sizes="32x32" href="/favicon-32.png"><title>Connect to Orbit</title>
<style>
:root{--bg:#0b0b16;--card:#16162a;--line:#2a2a44;--ink:#f2f1fb;--ink3:#8e8ca8;--iris:#5B4FF5;--danger:#ff7a7a}
*{box-sizing:border-box}html,body{margin:0;height:100%}
body{background:radial-gradient(60% 50% at 20% 0%,#2a2366 0%,transparent 70%),radial-gradient(50% 40% at 90% 10%,#123a55 0%,transparent 70%),var(--bg);color:var(--ink);
font:16px/1.45 -apple-system,BlinkMacSystemFont,"SF Pro Text",Inter,system-ui,sans-serif;display:grid;place-items:center;padding:16px}
form{width:100%;max-width:360px;background:var(--card);border:1px solid var(--line);border-radius:22px;padding:28px 24px;display:flex;flex-direction:column;gap:14px}
.brand{display:flex;align-items:center;gap:10px;font-weight:650;font-size:20px;letter-spacing:-.01em}.brand svg{width:28px;height:28px}.brand img{display:block;width:30px;height:30px;border-radius:8px}
p{margin:0;color:var(--ink3);font-size:15px}p b{color:var(--ink);font-weight:600}.small{font-size:13px}
input{font:inherit;font-size:17px;color:var(--ink);background:#0f0f1f;border:1px solid var(--line);border-radius:12px;padding:12px 14px;width:100%}
input:focus{outline:2px solid var(--iris);outline-offset:1px}
button{font:inherit;font-weight:600;border:0;border-radius:12px;padding:12px;background:var(--iris);color:#fff;cursor:pointer}
button.ghost{background:transparent;color:var(--ink3);padding:6px}
button:focus-visible{outline:2px solid #fff;outline-offset:2px}.err{color:var(--danger);font-size:14px}
</style></head><body>${body}</body></html>`, { status, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "frame-ancestors 'none'", 'Referrer-Policy': 'no-referrer' } });
}
