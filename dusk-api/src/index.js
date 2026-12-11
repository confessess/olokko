import { handle as discord } from './discord.js';

const enc = new TextEncoder();
let cachedKey = null;

async function signingKey(env) {
  if (cachedKey) return cachedKey;
  const clean = String(env.SIGNING_KEY || '').replace(/\s+/g, '');
  if (clean.length % 4 !== 0) throw new Error(`key length ${clean.length}`);
  const der = Uint8Array.from(atob(clean), c => c.charCodeAt(0));
  cachedKey = await crypto.subtle.importKey(
    'pkcs8', der, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  return cachedKey;
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });
}

function b64(bytes) {
  const a = new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
  return btoa(s);
}

// --- rate limiting -------------------------------------------------------
const WINDOW = 60;
const LIMIT_KEY = 10;
const LIMIT_IP = 30;

async function bump(env, bucket, limit, now) {
  const w = Math.floor(now / WINDOW);
  const row = await env.dusk.prepare(
    `INSERT INTO throttle (bucket, window_start, hits) VALUES (?, ?, 1)
     ON CONFLICT(bucket, window_start) DO UPDATE SET hits = hits + 1
     RETURNING hits`).bind(bucket, w).first();
  return (row?.hits ?? 0) > limit;
}

function sweep(env, ctx, now) {
  if (Math.random() > 0.02) return;
  const cutoff = Math.floor(now / WINDOW) - 60;
  ctx.waitUntil(
    env.dusk.prepare('DELETE FROM throttle WHERE window_start < ?').bind(cutoff).run()
      .catch(() => {}));
}

// --- key gate ------------------------------------------------------------
function keyFrom(request, url) {
  const auth = request.headers.get('Authorization') || '';
  if (auth.startsWith('Bearer ')) {
    const parts = auth.slice(7).trim().split('|');
    if (parts.length === 5 && parts[0]) return parts[0];
  }
  return (url.searchParams.get('key') || '').trim();
}

async function gate(request, env, url) {
  const k = keyFrom(request, url);
  if (!k || k.length > 64) return { resp: json({ ok: false, err: 'key' }, 401) };

  const now = Math.floor(Date.now() / 1000);
  const row = await env.dusk.prepare(
    'SELECT expires_at, revoked FROM keys WHERE key = ?').bind(k).first();
  if (!row || row.revoked || row.expires_at < now)
    return { resp: json({ ok: false, err: 'denied' }, 401) };

  return { key: k };
}

async function gatedBlob(request, env, url, keyName) {
  const g = await gate(request, env, url);
  if (g.resp) return g.resp;

  const bytes = await env.LAUNCHER.get(keyName, 'arrayBuffer');
  if (!bytes) return json({ ok: false, err: 'missing' }, 404);
  return new Response(bytes, {
    headers: {
      'content-type': 'application/zip',
      'content-disposition': `attachment; filename="${keyName}"`,
      'cache-control': 'no-store',
    },
  });
}

async function resolveUser(env, id) {
  const ck = `u:${id}`;
  try {
    const hit = await env.LAUNCHER.get(ck);
    if (hit) return JSON.parse(hit);
  } catch {}
  try {
    const r = await fetch(`https://discord.com/api/v10/users/${id}`, {
      headers: { authorization: `Bot ${env.DISCORD_TOKEN}` },
    });
    if (!r.ok) return { id, name: '', avatar: null };
    const u = await r.json();
    const out = { id, name: u.global_name || u.username || '', avatar: u.avatar || null };
    try { await env.LAUNCHER.put(ck, JSON.stringify(out), { expirationTtl: 600 }); } catch {}
    return out;
  } catch {
    return { id, name: '', avatar: null };
  }
}

async function validate(request, env, ctx) {
  let body;
  try { body = await request.json(); }
  catch { return json({ ok: false, err: 'bad json' }, 400); }

  const key = String(body.key || '').trim();
  const hwid = String(body.hwid || '').trim();
  const nonce = String(body.nonce || '').trim();
  if (!key || !hwid || !nonce) return json({ ok: false, err: 'missing fields' }, 400);
  if (key.length > 64 || hwid.length > 128 || nonce.length > 64)
    return json({ ok: false, err: 'bad fields' }, 400);

  const now = Math.floor(Date.now() / 1000);

  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  if (await bump(env, `i:${ip}`, LIMIT_IP, now))
    return json({ ok: false, err: 'rate limited' }, 429);
  if (await bump(env, `k:${key}`, LIMIT_KEY, now))
    return json({ ok: false, err: 'rate limited' }, 429);
  sweep(env, ctx, now);

  const row = await env.dusk.prepare(
    'SELECT key, hwid, expires_at, revoked, owner_id FROM keys WHERE key = ?')
    .bind(key).first();

  if (!row) return json({ ok: false, err: 'unknown key' });
  if (row.revoked) return json({ ok: false, err: 'revoked' });
  if (row.expires_at < now) return json({ ok: false, err: 'expired' });

  if (!row.hwid) {
    await env.dusk.prepare('UPDATE keys SET hwid = ? WHERE key = ?').bind(hwid, key).run();
  } else if (row.hwid !== hwid) {
    return json({ ok: false, err: 'hwid mismatch' });
  }

  const exp = now + 86400;
  await env.dusk.prepare('UPDATE keys SET last_seen = ? WHERE key = ?').bind(now, key).run();

  let sig;
  try {
    const payload = enc.encode(`${key}|${hwid}|${nonce}|${exp}`);
    sig = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' }, await signingKey(env), payload);
  } catch (e) {
    return json({ ok: false, err: `sign: ${e?.message || e}` });
  }

  let user = null;
  if (row.owner_id) user = await resolveUser(env, String(row.owner_id));
  return json({ ok: true, exp, expires_at: row.expires_at, sig: b64(sig), user });
}

async function session(request, env) {
  const auth = request.headers.get('Authorization') || '';
  if (!auth.startsWith('Bearer ')) return json({ ok: false, err: 'key' }, 401);

  const parts = auth.slice(7).trim().split('|');
  if (parts.length !== 5) return json({ ok: false, err: 'bad token' }, 401);

  const key = parts[0];
  const hwid = parts[1];
  const now = Math.floor(Date.now() / 1000);

  const row = await env.dusk.prepare(
    'SELECT hwid, expires_at, revoked FROM keys WHERE key = ?').bind(key).first();
  if (!row || row.revoked) return json({ ok: false, err: 'revoked' }, 401);
  if (row.expires_at < now) return json({ ok: false, err: 'expired' }, 401);
  if (row.hwid !== hwid) return json({ ok: false, err: 'hwid' }, 401);

  await env.dusk.prepare('UPDATE keys SET last_seen = ? WHERE key = ?').bind(now, key).run();
  return json({ ok: true, exp: now + 86400 });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === '/v1/ping') return json({ ok: true, v: 1 });

    if (url.pathname === '/v1/version') {
      const row = await env.dusk.prepare(
        "SELECT v, sha256 FROM meta WHERE k = 'latest'").first();
      if (!row) return json({ ok: false, err: 'missing' }, 404);
      return json({ ok: true, v: row.v, sha256: row.sha256 });
    }

    if (url.pathname === '/v1/validate') {
      if (request.method !== 'POST') return json({ ok: false, err: 'method' }, 405);
      return validate(request, env, ctx);
    }

    if (url.pathname === '/v1/session') {
      if (request.method !== 'POST') return json({ ok: false, err: 'method' }, 405);
      return session(request, env);
    }

    if (url.pathname === '/v1/download')
      return gatedBlob(request, env, url, 'launcher.zip');
    if (url.pathname === '/v1/package')
      return gatedBlob(request, env, url, 'package.zip');

    if (url.pathname === '/discord') {
      if (request.method !== 'POST') return json({ ok: false, err: 'method' }, 405);
      return discord(request, env, ctx);
    }

    return json({ ok: false, err: 'not found' }, 404);
  },
};