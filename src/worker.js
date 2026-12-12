// Kakeibo online: serves the app, keeps data.js in Workers KV, and asks for a passcode.
// Routes mirror server.py so index.html works the same way:
//   GET  /api/ping  -> {app:'kakeibo', where:'cloud'}
//   GET  /data.js   -> the stored data file
//   POST /api/save  -> replace the data file (previous copy kept as a backup for 90 days)
//   GET  /api/entries?n=15 -> recent entries;  POST /api/add {expenses:[...]} -> append entries (never edits or deletes)
//   /api/keys -> make, list or revoke add-only keys and Claude connector sign-ins (main LOG_KEY only)
//   /mcp, /oauth/*, /.well-known/oauth-* -> Claude connector (remote MCP server with OAuth), see mcp.js
// Secrets: PASSCODE, LOG_KEY, DEMO_PASSCODE (optional).
// Add-only keys: KV 'addkey:<hash>' -> {label, at}. Such a key reaches only /api/entries and /api/add, and is
// revoked on its own (delete its KV entry) without touching LOG_KEY or the passcode.
// Storage: one Durable Object holds the data file (strongly consistent, so saves never read a stale copy).
// Every save is also mirrored to KV ('data' + 'backup:<time>' for 90 days) as a backup.
// Demo login: a second passcode (secret DEMO_PASSCODE, 'kakeibo-demo' until one is set) opens sample data kept in its
// own Durable Object ('demo'). A demo session never reaches the real data, the KV backups or Claude's logging key.
import { DurableObject } from 'cloudflare:workers';
import { demoText } from './demo.js';
import { isMcpPath, handleMcpRoutes, listConnectors, revokeConnector } from './mcp.js';

export class Store extends DurableObject {
  async read(fromKv = true) {
    let text = await this.ctx.storage.get('text');
    let ver = (await this.ctx.storage.get('ver')) || 0;
    if (text === undefined) {
      if (!fromKv) return { text: null, ver: 0 };
      // First run: start from the copy in KV
      text = await this.env.KV.get('data');
      if (text === null) return { text: null, ver: 0 };
      ver = 1;
      await this.ctx.storage.put({ text, ver });
    }
    return { text, ver };
  }
  async write(text, ifVer, fromKv = true) {
    const cur = await this.read(fromKv);
    if (ifVer != null && ifVer !== '' && Number(ifVer) !== cur.ver) return { ok: false, ver: cur.ver };
    const ver = cur.ver + 1;
    await this.ctx.storage.put({ text, ver });
    return { ok: true, ver, prev: cur.text };
  }
  // Logos uploaded in the app: [{id, name, match:[names], at}]. The images themselves live in KV as ulogo:<id>.
  async brands() { return (await this.ctx.storage.get('brands')) || []; }
  async setBrands(list) { await this.ctx.storage.put('brands', list); return list; }
  async seedV() { return (await this.ctx.storage.get('brandsSeedV')) || 0; }
  async setSeedV(v) { await this.ctx.storage.put('brandsSeedV', v); }
  // Small key-value store with expiry, for the Claude connector's sign-in records (strongly consistent, unlike KV)
  async kget(k) { const v = await this.ctx.storage.get('kv:' + k); if (!v) return null; if (v.exp && v.exp < Date.now()) { await this.ctx.storage.delete('kv:' + k); return null; } return v.val; }
  async kput(k, val, ttlSec) { await this.ctx.storage.put('kv:' + k, { val, exp: ttlSec ? Date.now() + ttlSec * 1000 : 0 }); }
  async kdel(k) { return this.ctx.storage.delete('kv:' + k); }
  async ktake(k) { const v = await this.kget(k); if (v !== null) await this.ctx.storage.delete('kv:' + k); return v; } // read once (auth codes, refresh tokens)
  async klist(prefix) { const m = await this.ctx.storage.list({ prefix: 'kv:' + prefix }); const out = []; const now = Date.now(); for (const [k, v] of m) { if (v.exp && v.exp < now) { await this.ctx.storage.delete(k); continue; } out.push([k.slice(3), v.val]); } return out; }
  async kdelPrefix(prefix) { const m = await this.ctx.storage.list({ prefix: 'kv:' + prefix }); await this.ctx.storage.delete([...m.keys()]); return m.size; }
  // Demo only: start the day from fresh sample data (visitors' edits last until the next day, Japan time)
  async demoDay() { return (await this.ctx.storage.get('demoDay')) || ''; }
  async resetDemo(text, day) {
    const ver = ((await this.ctx.storage.get('ver')) || 0) + 1;
    await this.ctx.storage.put({ text, ver, demoDay: day, demo: true });
  }
}
// mode: 'real' | 'demo'. The demo store is a different Durable Object, so nothing in it can touch the real one.
export const store = (env, mode = 'real') => env.STORE.get(env.STORE.idFromName(mode === 'demo' ? 'demo' : 'main'));
const jstDay = () => new Date(Date.now() + 9 * 3600e3).toISOString().slice(0, 10);
async function demoStore(env) {
  const st = store(env, 'demo'), day = jstDay();
  if ((await st.demoDay()) !== day) await st.resetDemo(demoText(), day);
  return st;
}
const DEMO_DEFAULT = 'kakeibo-demo';
const demoPass = env => env.DEMO_PASSCODE || DEMO_DEFAULT;

const COOKIE = 'kk_session';
const DATA_KEY = 'data';
const MAX_BYTES = 1.5 * 1024 * 1024; // Durable Object values max out at 2 MB
const BACKUP_TTL = 60 * 60 * 24 * 90;
const LOGIN_LIMIT = 10; // wrong tries per IP per 15 minutes

const enc = new TextEncoder();
export const b64url = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64url(await crypto.subtle.sign('HMAC', key, enc.encode(msg)));
}
export function same(a, b) {
  if (a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
// Session token = HMAC of the passcode itself, so changing the passcode signs every device out.
const sessionToken = env => hmac(env.PASSCODE, 'kakeibo-session-v1');
const demoToken = env => hmac('demo:' + demoPass(env) + ':' + env.PASSCODE, 'kakeibo-demo-session-v1');

function getCookie(req, name) {
  const m = (req.headers.get('Cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? m[1] : null;
}
// Returns 'real', 'demo' or null.
async function signedIn(req, env) {
  // Claude's logging key: lets Claude read /data.js and POST /api/save without the passcode.
  const auth = req.headers.get('Authorization') || '';
  if (env.LOG_KEY && auth.startsWith('Bearer ') && same(await hmac('cmp', auth.slice(7)), await hmac('cmp', env.LOG_KEY))) return 'real';
  const c = getCookie(req, COOKIE);
  if (!c) return null;
  if (same(c, await sessionToken(env))) return 'real';
  if (same(c, await demoToken(env))) return 'demo';
  return null;
}

export const json = (code, obj) => new Response(JSON.stringify(obj), { status: code, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });

export function parseDataJs(text) {
  const k = text.indexOf('window.KAKEIBO_DATA');
  if (k < 0) throw new Error('not an Orbit data file');
  const body = text.slice(k);
  const v = JSON.parse(body.slice(body.indexOf('{'), body.lastIndexOf('}') + 1));
  if (!v || typeof v !== 'object' || !Array.isArray(v.expenses)) throw new Error('missing expenses list');
  return v;
}

// ---- Add-only keys ----
const keyHash = k => hmac('kakeibo-addkey-v1', k);
async function addOnlyKey(req, env) {
  const auth = req.headers.get('Authorization') || '';
  if (!auth.startsWith('Bearer ka_')) return null;
  const rec = await env.KV.get('addkey:' + (await keyHash(auth.slice(7))), 'json');
  return rec ? rec.label : null;
}
const isMainKey = async (req, env) => {
  const auth = req.headers.get('Authorization') || '';
  return !!env.LOG_KEY && auth.startsWith('Bearer ') && same(await hmac('cmp', auth.slice(7)), await hmac('cmp', env.LOG_KEY));
};
async function handleKeys(req, env) {
  if (!(await isMainKey(req, env))) return json(403, { error: 'main key only' });
  if (req.method === 'GET') {
    const l = await env.KV.list({ prefix: 'addkey:' });
    const keys = [];
    for (const k of l.keys) { const r = await env.KV.get(k.name, 'json'); if (r) keys.push(r); }
    return json(200, { keys, connectors: await listConnectors(env) });
  }
  if (req.method !== 'POST') return json(405, { error: 'GET or POST' });
  let b; try { b = await req.json(); } catch (_) { return json(400, { error: 'bad json' }); }
  // Claude connector sign-ins: {"action":"revoke-connector","id":"<id>"|"all"}
  if (b.action === 'revoke-connector') return json(200, { ok: true, revoked: await revokeConnector(env, b.id) });
  const label = String(b.label || '').trim().slice(0, 40);
  if (!/^[\w .-]{1,40}$/.test(label)) return json(400, { error: 'label: letters, digits, space . - _' });
  const l = await env.KV.list({ prefix: 'addkey:' });
  const mine = [];
  for (const k of l.keys) { const r = await env.KV.get(k.name, 'json'); if (r && r.label === label) mine.push(k.name); }
  if (b.action === 'revoke') { for (const n of mine) await env.KV.delete(n); return json(200, { ok: true, revoked: mine.length }); }
  if (b.action !== 'create') return json(400, { error: 'action: create or revoke' });
  if (mine.length) return json(409, { error: 'label in use; revoke it first' });
  const key = 'ka_' + b64url(crypto.getRandomValues(new Uint8Array(32)));
  await env.KV.put('addkey:' + (await keyHash(key)), JSON.stringify({ label, at: new Date().toISOString() }));
  return json(200, { ok: true, label, key });
}
// Same layout as log_expense.py: one key per line, one expense per line.
function dumpDataJs(d) {
  const lines = ['// Kakeibo data file. Saved ' + new Date().toISOString().slice(0, 19) + 'Z', 'window.KAKEIBO_DATA = {'];
  for (const k of Object.keys(d)) if (k !== 'expenses') lines.push('  ' + JSON.stringify(k) + ': ' + JSON.stringify(d[k]) + ',');
  lines.push('  "expenses": [');
  d.expenses.forEach((e, i) => lines.push('    ' + JSON.stringify(e) + (i < d.expenses.length - 1 ? ',' : '')));
  lines.push('  ]', '};');
  return lines.join('\n') + '\n';
}
const str = (v, n) => (v == null ? '' : String(v)).trim().slice(0, n);
// Cleans one entry from /api/add. Only known fields pass; the server picks the id.
export function cleanEntry(e) {
  if (!e || typeof e !== 'object') throw new Error('entry must be an object');
  const date = str(e.date, 10), time = e.time ? str(e.time, 5) : null;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new Error('date must be YYYY-MM-DD');
  if (time && !/^\d{2}:\d{2}$/.test(time)) throw new Error('time must be HH:MM');
  const amount = Number(e.amount);
  if (!Number.isInteger(amount) || amount < 0 || amount > 10000000) throw new Error('amount must be whole yen');
  const merchant = str(e.merchant, 80), category = str(e.category, 40), method = str(e.method, 40);
  if (!merchant || !category || !method) throw new Error('merchant, category and method are required');
  const kind = e.kind === 'transfer' ? 'transfer' : 'expense';
  const out = { date, time, merchant, category, amount, method, note: str(e.note, 200), kind };
  if (kind === 'transfer') { const to = str(e.to, 40); if (!to) throw new Error('a transfer needs "to"'); out.to = to; }
  return out;
}
async function handleAdd(req, env, ctx, who) {
  if (req.method !== 'POST') return json(405, { error: 'POST only' });
  let b; try { b = await req.json(); } catch (_) { return json(400, { error: 'bad json' }); }
  const r = await addEntries(env, ctx, b.expenses);
  return json(r.code, r.body);
}
// Appends entries (never edits or deletes). Shared by /api/add and the Claude connector (/mcp). Returns {code, body}.
export async function addEntries(env, ctx, list) {
  list = Array.isArray(list) ? list : [];
  if (!list.length || list.length > 30) return { code: 400, body: { error: 'send 1 to 30 expenses' } };
  let incoming;
  try { incoming = list.map(cleanEntry); } catch (e) { return { code: 400, body: { error: e.message } }; }
  for (let attempt = 0; attempt < 3; attempt++) {
    const st = store(env);
    const { text, ver } = await st.read();
    if (text === null) return { code: 404, body: { error: 'no data yet' } };
    const data = parseDataJs(text);
    const ids = new Set(data.expenses.map(x => x.id));
    const added = [], skipped = [];
    for (const e of incoming) {
      const dup = data.expenses.find(x => x.date === e.date && x.merchant === e.merchant && Number(x.amount) === e.amount && (x.time || null) === e.time);
      if (dup) { skipped.push(dup.id); continue; }
      const base = 'e' + e.date.replace(/-/g, '');
      let n = 1; while (ids.has(base + '-' + String(n).padStart(2, '0'))) n++;
      const id = base + '-' + String(n).padStart(2, '0');
      ids.add(id);
      const row = { id, ...e };
      data.expenses.push(row); added.push(row);
    }
    if (!added.length) return { code: 200, body: { ok: true, added, skipped } };
    const out = dumpDataJs(data);
    if (out.length > MAX_BYTES) return { code: 413, body: { error: 'data file full' } };
    const r = await st.write(out, String(ver));
    if (!r.ok) continue; // someone saved in between: read again
    ctx.waitUntil((async () => {
      if (r.prev) await env.KV.put('backup:' + new Date().toISOString(), r.prev, { expirationTtl: BACKUP_TTL });
      await env.KV.put(DATA_KEY, out);
    })());
    return { code: 200, body: { ok: true, added, skipped, version: r.ver } };
  }
  return { code: 409, body: { error: 'busy, try again' } };
}
// Changes or removes one past entry (Claude connector, after Aaron confirms). Returns {code, body}.
export async function changeEntry(env, ctx, id, changes) {
  id = String(id || '');
  for (let attempt = 0; attempt < 3; attempt++) {
    const st = store(env);
    const { text, ver } = await st.read();
    if (text === null) return { code: 404, body: { error: 'no data yet' } };
    const data = parseDataJs(text);
    const i = data.expenses.findIndex(x => x.id === id);
    if (i < 0) return { code: 404, body: { error: 'no entry with id ' + id } };
    const before = data.expenses[i];
    let after = null;
    if (changes) {
      try { after = { id, ...cleanEntry({ ...before, ...changes }) }; } catch (e) { return { code: 400, body: { error: e.message } }; }
      if (after.kind !== 'transfer') delete after.to;
      data.expenses[i] = after;
    } else data.expenses.splice(i, 1);
    const out = dumpDataJs(data);
    const r = await st.write(out, String(ver));
    if (!r.ok) continue;
    ctx.waitUntil((async () => {
      if (r.prev) await env.KV.put('backup:' + new Date().toISOString(), r.prev, { expirationTtl: BACKUP_TTL });
      await env.KV.put(DATA_KEY, out);
    })());
    return { code: 200, body: { ok: true, before, after, version: r.ver } };
  }
  return { code: 409, body: { error: 'busy, try again' } };
}
// Entries (newest last), optionally filtered, plus the category and payment-method names in use.
export async function recentEntries(env, n, f = {}) {
  const { text } = await store(env).read();
  if (text === null) return null;
  const d = parseDataJs(text), all = d.expenses;
  const q = String(f.query || '').toLowerCase();
  const ex = all.filter(e => (!f.from || e.date >= f.from) && (!f.to || e.date <= f.to) &&
    (!q || [e.merchant, e.note, e.category, e.method, e.id].some(v => String(v || '').toLowerCase().includes(q))));
  const count = (k) => Object.entries(all.reduce((m, e) => (e[k] ? (m[e[k]] = (m[e[k]] || 0) + 1, m) : m), {})).sort((a, b) => b[1] - a[1]).map(x => x[0]);
  const cats = [...new Set([...Object.keys((d.budget && d.budget.categories) || {}), ...count('category')])];
  return { total: all.length, matched: ex.length, expenses: ex.slice(-n), categories: cats, methods: count('method'), cards_with_balance: Object.keys(d.balances || {}) };
}
async function handleEntries(env, url) {
  const { text } = await store(env).read();
  if (text === null) return json(404, { error: 'no data yet' });
  const ex = parseDataJs(text).expenses;
  const n = Math.min(Math.max(parseInt(url.searchParams.get('n'), 10) || 15, 1), 200);
  return json(200, { total: ex.length, expenses: ex.slice(-n) });
}

function loginPage(msg = '') {
  return new Response(`<!doctype html><html lang="en" data-theme="dark"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0d0d1a"><meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent"><meta name="apple-mobile-web-app-title" content="Orbit">
<link rel="apple-touch-icon" href="/apple-touch-icon.png"><link rel="icon" type="image/png" sizes="32x32" href="/favicon-32.png"><link rel="icon" type="image/png" sizes="192x192" href="/favicon-192.png"><link rel="icon" href="/favicon.ico" sizes="any"><title>Orbit</title>
<style>
:root{--bg:#0b0b16;--card:#16162a;--line:#2a2a44;--ink:#f2f1fb;--ink3:#8e8ca8;--iris:#5B4FF5;--danger:#ff7a7a}
*{box-sizing:border-box}html,body{margin:0;height:100%}
body{background:radial-gradient(60% 50% at 20% 0%,#2a2366 0%,transparent 70%),radial-gradient(50% 40% at 90% 10%,#123a55 0%,transparent 70%),var(--bg);color:var(--ink);
font:16px/1.4 -apple-system,BlinkMacSystemFont,"SF Pro Text",Inter,system-ui,sans-serif;display:grid;place-items:center;padding:16px}
form{width:100%;max-width:340px;background:var(--card);border:1px solid var(--line);border-radius:22px;padding:28px 24px;display:flex;flex-direction:column;gap:14px}
.brand{display:flex;align-items:center;gap:10px;font-weight:650;font-size:20px;letter-spacing:-.01em}
.brand img{display:block;border-radius:8px}.brand .wordmark{display:block;color:var(--ink)}
p{margin:0;color:var(--ink3);font-size:14px}
input{font:inherit;font-size:17px;color:var(--ink);background:#0f0f1f;border:1px solid var(--line);border-radius:12px;padding:12px 14px;width:100%;letter-spacing:.08em}
input:focus{outline:2px solid var(--iris);outline-offset:1px}
button{font:inherit;font-weight:600;border:0;border-radius:12px;padding:12px;background:var(--iris);color:#fff;cursor:pointer}
button:focus-visible{outline:2px solid #fff;outline-offset:2px}
.err{color:var(--danger);font-size:14px}
</style></head><body>
<form method="post" action="/login">
<div class="brand"><img src="/favicon-dark-192.png" alt="" width="34" height="34"><svg class="wordmark" viewBox="0 30 470 190" height="24" role="img" aria-label="Orbit"><g stroke="currentColor" stroke-width="22" stroke-linecap="round" stroke-linejoin="round" fill="none"><circle cx="60" cy="150" r="50"/><path d="M140,200 V100 M140,148 C140,116 160,101 188,103"/><path d="M222,48 V200"/><circle cx="272" cy="150" r="50"/><path d="M352,104 V200"/><path d="M410,64 V178 Q410,200 432,200 H446 M388,104 H444"/></g><circle cx="352" cy="62" r="15" fill="#8B80FF"/></svg></div>
<p>Enter your passcode to open your expenses.</p>
<input type="password" name="passcode" autocomplete="current-password" inputmode="text" autofocus required aria-label="Passcode">
${msg ? `<div class="err" role="alert">${msg}</div>` : ''}
<button type="submit">Open Orbit</button>
</form></body></html>`, { status: msg ? 401 : 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}

async function handleLogin(req, env) {
  const ip = req.headers.get('CF-Connecting-IP') || 'unknown';
  const rlKey = 'rl:' + ip;
  const tries = +(await env.KV.get(rlKey)) || 0;
  if (tries >= LOGIN_LIMIT) return loginPage('Too many wrong tries. Wait 15 minutes and try again.');
  const form = await req.formData().catch(() => null);
  const given = String(form?.get('passcode') || '');
  const ok = env.PASSCODE && same(await hmac('cmp', given), await hmac('cmp', env.PASSCODE));
  const demo = !ok && env.PASSCODE && same(await hmac('cmp', given), await hmac('cmp', demoPass(env)));
  if (!ok && !demo) {
    await env.KV.put(rlKey, String(tries + 1), { expirationTtl: 900 });
    return loginPage("That passcode isn't right.");
  }
  return new Response(null, {
    status: 303,
    headers: {
      Location: '/',
      'Set-Cookie': `${COOKIE}=${demo ? await demoToken(env) : await sessionToken(env)}; Path=/; Max-Age=${demo ? 86400 : 31536000}; HttpOnly; Secure; SameSite=Lax`,
      'Cache-Control': 'no-store',
    },
  });
}

// POST /api/logos {brands:[{slug, si, lc}]}: for each brand we have no logo for, fetch its simple-icons glyph, set it in the
// brand colour on white (like the PNG logos) and keep it in KV (Wikidata/Commons is tried first) as logos/<slug>.svg. Replies {added:[slug], missed:[slug]}.
const SLUG = /^[a-z0-9-]{1,40}$/, SI = /^[a-z0-9]{1,40}$/, COLOR = /^#[0-9a-fA-F]{6}$/;
async function glyphOf(si) {
  for (const u of [`https://cdn.jsdelivr.net/npm/simple-icons@latest/icons/${si}.svg`, `https://raw.githubusercontent.com/simple-icons/simple-icons/develop/icons/${si}.svg`]) {
    try {
      const r = await fetch(u, { cf: { cacheTtl: 86400 } });
      const t = r.ok ? await r.text() : '';
      if (t.length > 0 && t.length < 20000 && /^\s*<svg[^>]*viewBox="0 0 24 24"/.test(t) && !/<script|onload|<foreignObject/i.test(t)) return t.replace(/^[\s\S]*?<svg[^>]*>/, '').replace(/<\/svg>[\s\S]*$/, '').replace(/<title>[\s\S]*?<\/title>/, '');
    } catch (_) {}
  }
  return null;
}
// Wikidata: find the entity whose label is exactly the brand name and use its logo image (P154) from Wikimedia Commons.
// (Brands of the World answers 403 to Workers.) Exact label match only, so a loose match never puts a wrong logo on a merchant.
const norm = t => String(t).toLowerCase().replace(/&amp;/g, '&').replace(/[^a-z0-9&]+/g, '');
const WD_HEADERS = { 'User-Agent': 'kakeibo-logo-sync/1.0 (personal expense tracker)', Accept: 'application/json' };
async function wikidataLogo(q) {
  try {
    const sr = await fetch('https://www.wikidata.org/w/api.php?action=wbsearchentities&format=json&language=en&uselang=en&limit=8&search=' + encodeURIComponent(q), { headers: WD_HEADERS, cf: { cacheTtl: 86400 } });
    if (!sr.ok) return { why: 'wikidata search ' + sr.status };
    const hits = ((await sr.json()).search || []).filter(h => norm(h.label || '') === norm(q) || (h.match && h.match.type === 'alias' && norm(h.match.text || '') === norm(q)));
    if (!hits.length) return { why: 'wikidata: no entity named ' + q };
    let why = 'wikidata: no logo image on ' + hits.map(h => h.id).join(',');
    for (const h of hits.slice(0, 4)) {
      const cr = await fetch('https://www.wikidata.org/w/api.php?action=wbgetclaims&format=json&property=P154&entity=' + encodeURIComponent(h.id), { headers: WD_HEADERS, cf: { cacheTtl: 86400 } });
      if (!cr.ok) continue;
      const claims = (await cr.json()).claims || {}, list = claims.P154 || [];
      const pref = list.find(c => c.rank === 'preferred') || list[0];
      const file = pref && pref.mainsnak && pref.mainsnak.datavalue && pref.mainsnak.datavalue.value;
      if (!file || typeof file !== 'string') continue;
      const ir = await fetch('https://commons.wikimedia.org/wiki/Special:FilePath/' + encodeURIComponent(file) + '?width=192', { headers: { 'User-Agent': WD_HEADERS['User-Agent'] }, redirect: 'follow' });
      const type = (ir.headers.get('Content-Type') || '').split(';')[0];
      if (!ir.ok || !/^image\/(png|gif|jpeg|webp)$/.test(type)) { why = 'logo file ' + ir.status + ' ' + type; continue; }
      const buf = await ir.arrayBuffer();
      if (buf.byteLength > 0 && buf.byteLength < 400000) return { buf, type, from: h.id };
      why = 'logo file size ' + buf.byteLength;
    }
    return { why };
  } catch (e) { return { why: 'error ' + e.message }; }
}
async function handleLogos(req, env, url, mode) {
  if (req.method !== 'POST') return json(405, { error: 'POST only' });
  const origin = req.headers.get('Origin');
  if (req.headers.get('X-Kakeibo') !== '1' || (origin && origin !== url.origin)) return json(403, { error: 'forbidden' });
  const body = await req.json().catch(() => null);
  const list = body && Array.isArray(body.brands) ? body.brands.slice(0, 12) : [];
  const added = [], missed = [], why = {};
  for (const b of list) {
    if (!b || !SLUG.test(b.slug || '') || !COLOR.test(b.lc || '#000000') || (b.si && !SI.test(b.si)) || (b.q && !/^[\x20-\x7e]{2,60}$/.test(b.q))) continue;
    if ((await env.KV.get('logo:' + b.slug)) || (await env.KV.get('logoimg:' + b.slug, 'arrayBuffer'))) { added.push(b.slug); continue; }
    if (mode === 'demo' || (await env.KV.get('logomiss:' + b.slug))) { missed.push(b.slug); continue; }
    const bw = b.q ? await wikidataLogo(b.q) : null;
    if (bw && bw.why) why[b.slug] = bw.why;
    if (bw && bw.buf) { await env.KV.put('logoimg:' + b.slug, bw.buf, { metadata: { type: bw.type } }); added.push(b.slug); continue; }
    const g = b.si ? await glyphOf(b.si) : null;
    if (!g) { await env.KV.put('logomiss:' + b.slug, '1', { expirationTtl: 86400 }); missed.push(b.slug); continue; }
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" fill="#fff"/><g fill="${b.lc || '#000000'}" transform="translate(4.32 4.32) scale(.64)">${g}</g></svg>`;
    await env.KV.put('logo:' + b.slug, svg);
    added.push(b.slug);
  }
  return json(200, { added, missed, why });
}

// The brand list: every merchant brand the app knows, with the icon it wears, its logo and how the logo badge is cut.
// Entry: {id, name, match:[names], re?, icon?, logo?: KV image id (ulogos/<id>.png), file?: built-in image (logos/<file>.png),
//         badge?: {crop, bgc, raw, url}, seed?: built-in slug, edited?, si?, q?, lc?, at}
// Built-in brands live in public/brands.json and seed this list whenever its version goes up; entries edited in the app
// (edited: true) are left alone, so the app is the one place a logo or icon is changed. Lives in the Durable Object.
const LOGO_MAX = 200 * 1024;
const cleanName = t => String(t || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, 40);
const ICON = /^[a-z0-9-]{1,24}$/;
async function seedsOf(env, url) {
  try { const r = await env.ASSETS.fetch(new Request(url.origin + '/brands.json')); if (r.ok) return await r.json(); } catch (_) {}
  return null;
}
const seedEntry = sd => ({ id: 'seed-' + sd.seed, seed: sd.seed, match: [], name: sd.name, re: sd.re, icon: sd.icon, file: sd.file, badge: sd.badge, si: sd.si, q: sd.q, lc: sd.lc });
async function brandList(env, url, mode) {
  const st = store(env, mode);
  let list = await st.brands();
  const have = await st.seedV();
  const seeds = await seedsOf(env, url);
  if (!seeds || !(seeds.version > have)) return list;
  // Older uploads kept their image under the entry id; give them the logo field
  list = list.map(b => (b.logo === undefined && !b.icon && !b.seed ? { ...b, logo: b.id } : b));
  for (const sd of seeds.brands || []) {
    const i = list.findIndex(b => b.seed === sd.seed);
    if (i < 0) list.push(seedEntry(sd));
    else if (!list[i].edited) list[i] = { ...list[i], ...seedEntry(sd), id: list[i].id };
  }
  await st.setBrands(list); await st.setSeedV(seeds.version);
  return list;
}
async function handleBrands(req, env, url, mode) {
  const st = store(env, mode);
  if (req.method === 'GET') return json(200, { brands: await brandList(env, url, mode) });
  if (req.method !== 'POST') return json(405, { error: 'GET or POST only' });
  const origin = req.headers.get('Origin');
  if (req.headers.get('X-Kakeibo') !== '1' || (origin && origin !== url.origin)) return json(403, { error: 'forbidden' });
  const body = await req.json().catch(() => null);
  if (!body) return json(400, { error: 'bad request' });
  let list = await brandList(env, url, mode);
  if (body.remove) {
    const gone = list.find(b => b.id === body.remove);
    if (gone) {
      // A built-in brand is reset to its defaults rather than removed
      const sd = gone.seed && ((await seedsOf(env, url)) || {}).brands?.find(x => x.seed === gone.seed);
      list = list.map(b => (b === gone ? (sd ? seedEntry(sd) : null) : b)).filter(Boolean);
      await st.setBrands(list); if (gone.logo && (mode !== 'demo' || gone.logo.startsWith('demo-'))) await env.KV.delete('ulogo:' + gone.logo);
    }
    return json(200, { brands: list });
  }
  const name = cleanName(body.name);
  const match = [...new Set([name, ...(Array.isArray(body.match) ? body.match : [])].map(cleanName).filter(t => t.length >= 2))].slice(0, 12);
  if (!name || !match.length) return json(400, { error: 'Give the brand a name.' });
  if (body.icon != null && body.icon !== '' && !ICON.test(String(body.icon))) return json(400, { error: 'Pick an icon from the list.' });
  const old = list.find(b => b.id === body.replace) || list.find(b => b.name && b.name.toLowerCase() === name.toLowerCase());
  const base = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 24) || 'brand';
  const slug = mode === 'demo' ? 'demo-' + base : base.replace(/^demo-/, 'b-demo-'); // only demo uploads get demo- ids
  // The logo image: a new PNG replaces the old one; keepImage keeps what there is (an upload or the built-in file); otherwise none
  let logo = null, file = null;
  if (body.png) {
    const m = /^data:image\/png;base64,([A-Za-z0-9+/=]+)$/.exec(String(body.png));
    if (!m) return json(400, { error: 'The logo must be a PNG.' });
    const bin = Uint8Array.from(atob(m[1]), c => c.charCodeAt(0));
    if (bin.length > LOGO_MAX || bin[0] !== 0x89 || bin[1] !== 0x50 || bin[2] !== 0x4e || bin[3] !== 0x47) return json(400, { error: 'That image is too large or not a PNG.' });
    logo = slug + '-' + Date.now().toString(36);
    await env.KV.put('ulogo:' + logo, bin.buffer, { metadata: { type: 'image/png' } });
    if (old && old.logo && (mode !== 'demo' || old.logo.startsWith('demo-'))) await env.KV.delete('ulogo:' + old.logo);
  } else if (body.keepImage && old) { logo = old.logo || null; file = old.file || null; }
  else if (old && old.logo && (mode !== 'demo' || old.logo.startsWith('demo-'))) await env.KV.delete('ulogo:' + old.logo);
  const entry = {
    ...(old || {}), id: old ? old.id : slug + '-' + Date.now().toString(36), name, match,
    icon: body.icon || null, logo, file, badge: body.png ? null : (file ? old && old.badge : null), edited: true, at: new Date().toISOString(),
  };
  delete entry.color;
  list = [entry, ...list.filter(b => b !== old)].slice(0, 400);
  await st.setBrands(list);
  return json(200, { brands: list, id: entry.id });
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    const path = url.pathname;

    // Public: the login page and the home-screen icon.
    if (['/apple-touch-icon.png', '/icon-512.png', '/favicon.ico', '/favicon-32.png', '/favicon-192.png', '/favicon-dark-32.png', '/favicon-dark-192.png'].includes(path)) return env.ASSETS.fetch(req);
    if (path === '/login') return req.method === 'POST' ? handleLogin(req, env) : loginPage();
    if (path === '/logout') return new Response(null, { status: 303, headers: { Location: '/login', 'Set-Cookie': `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax` } });

    if (!env.PASSCODE) return new Response('Orbit has no passcode set yet.', { status: 503 });
    // Claude connector: its own OAuth sign-in and the /mcp endpoint (see mcp.js)
    if (isMcpPath(path)) return handleMcpRoutes(req, env, ctx, url);
    // An add-only key reaches these two routes and nothing else.
    const addKey = await addOnlyKey(req, env);
    if (addKey) {
      if (path === '/api/entries') return handleEntries(env, url);
      if (path === '/api/add') return handleAdd(req, env, ctx, addKey);
      return json(403, { error: 'this key can only add and show entries' });
    }
    const mode = await signedIn(req, env);
    if (!mode) {
      if (path.startsWith('/api/') || path === '/data.js') return json(401, { error: 'sign in first' });
      return Response.redirect(url.origin + '/login', 303);
    }

    if (path === '/api/keys') return handleKeys(req, env);
    if ((path === '/api/entries' || path === '/api/add') && mode === 'demo') return json(403, { error: 'demo session' });
    if (path === '/api/entries') return handleEntries(env, url);
    if (path === '/api/add') {
      if (!(await isMainKey(req, env))) return json(403, { error: 'key only' });
      return handleAdd(req, env, ctx, null);
    }

    if (path === '/api/ping') return json(200, { ok: true, app: 'kakeibo', where: 'cloud', ...(mode === 'demo' ? { demo: true } : {}) });

    if (path === '/data.js') {
      const { text, ver } = mode === 'demo' ? await (await demoStore(env)).read(false) : await store(env).read();
      if (text === null) return new Response('not found', { status: 404 });
      return new Response(text, { headers: { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store', 'X-Kakeibo-Version': String(ver) } });
    }

    if (path === '/api/save') {
      if (req.method !== 'POST') return json(405, { error: 'POST only' });
      const origin = req.headers.get('Origin');
      if (req.headers.get('X-Kakeibo') !== '1' || (origin && origin !== url.origin)) return json(403, { error: 'forbidden' });
      const text = await req.text();
      if (!text || text.length > MAX_BYTES) return json(413, { error: 'bad size' });
      let data;
      try { data = parseDataJs(text); } catch (e) { return json(400, { error: 'rejected: ' + e.message }); }
      // A file marked demo never goes into the real data, and the demo store only takes demo files.
      if (!!data.demo !== (mode === 'demo')) return json(409, { error: mode === 'demo' ? 'demo session: real data refused' : 'demo data refused', reload: true });
      if (mode === 'demo') {
        const r = await (await demoStore(env)).write(text, req.headers.get('If-Match'), false);
        if (!r.ok) return json(409, { error: 'changed since you read it', version: r.ver });
        return json(200, { ok: true, expenses: data.expenses.length, version: r.ver, demo: true });
      }
      // Optional If-Match: the version from GET /data.js. A mismatch means someone saved in between.
      const r = await store(env).write(text, req.headers.get('If-Match'));
      if (!r.ok) return json(409, { error: 'changed since you read it', version: r.ver });
      ctx.waitUntil((async () => {
        if (r.prev) await env.KV.put('backup:' + new Date().toISOString(), r.prev, { expirationTtl: BACKUP_TTL });
        await env.KV.put(DATA_KEY, text);
      })());
      return json(200, { ok: true, expenses: data.expenses.length, version: r.ver });
    }

    // Brand logos fetched on Refresh are kept in KV and served next to the logos shipped with the app.
    const lm = path.match(/^\/logos\/([a-z0-9-]{1,40})\.svg$/);
    if (lm) {
      const svg = await env.KV.get('logo:' + lm[1]);
      if (svg) return new Response(svg, { headers: { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public, max-age=86400' } });
      const img = await env.KV.getWithMetadata('logoimg:' + lm[1], 'arrayBuffer');
      return img.value ? new Response(img.value, { headers: { 'Content-Type': (img.metadata && img.metadata.type) || 'image/png', 'Cache-Control': 'public, max-age=86400' } }) : new Response('not found', { status: 404 });
    }
    if (path === '/api/logos') return handleLogos(req, env, url, mode);
    if (path === '/api/brands') return handleBrands(req, env, url, mode);
    const um = path.match(/^\/ulogos\/([a-z0-9-]{1,60})\.png$/);
    if (um) {
      // A demo session only sees images uploaded in the demo
      if (mode === 'demo' && !um[1].startsWith('demo-')) return new Response('not found', { status: 404 });
      const img = await env.KV.get('ulogo:' + um[1], 'arrayBuffer');
      // Each upload gets a new id, so the image at a given id never changes.
      return img ? new Response(img, { headers: { 'Content-Type': 'image/png', 'Cache-Control': 'private, max-age=31536000, immutable' } }) : new Response('not found', { status: 404 });
    }

    const res = await env.ASSETS.fetch(req);
    if (path === '/' || path.endsWith('.html')) {
      const h = new Headers(res.headers); h.set('Cache-Control', 'no-store');
      return new Response(res.body, { status: res.status, headers: h });
    }
    return res;
  },
};
