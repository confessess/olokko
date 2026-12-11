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
    headers: { 'content-type': 'application/json' },
  });
}

function b64(bytes) {
  const a = new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
  return btoa(s);
}

async function gatedBlob(env, url, keyName) {
  const k = String(url.searchParams.get('key') || '').trim();
  if (!k) return json({ ok: false, err: 'key' }, 401);

  const now = Math.floor(Date.now() / 1000);
  const row = await env.dusk.prepare(
    'SELECT expires_at, revoked FROM keys WHERE key = ?').bind(k).first();
  if (!row || row.revoked || row.expires_at < now)
    return json({ ok: false, err: 'denied' }, 401);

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
async function validate(request, env) {
  let body;
  try { body = await request.json(); }
  catch { return json({ ok: false, err: 'bad json' }, 400); }

  const key = String(body.key || '').trim();
  const hwid = String(body.hwid || '').trim();
  const nonce = String(body.nonce || '').trim();
  if (!key || !hwid || !nonce) return json({ ok: false, err: 'missing fields' }, 400);

  const row = await env.dusk
    .prepare('SELECT key, hwid, expires_at, revoked, owner_id FROM keys WHERE key = ?')
    .bind(key).first();

  if (!row) return json({ ok: false, err: 'unknown key' });
  if (row.revoked) return json({ ok: false, err: 'revoked' });

  const now = Math.floor(Date.now() / 1000);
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

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === '/v1/ping') return json({ ok: true, v: 1 });

    if (url.pathname === '/v1/version') {
      const row = await env.dusk.prepare(
        "SELECT v, sha256 FROM meta WHERE k = 'latest'").first();
      if (!row) return json({ ok: false, err: 'missing' }, 404);
      return new Response(JSON.stringify({ ok: true, v: row.v, sha256: row.sha256 }), {
        headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
      });
    }

    if (url.pathname === '/v1/validate') {
      if (request.method !== 'POST') return json({ ok: false, err: 'method' }, 405);
      return validate(request, env);
    }

    if (url.pathname === '/v1/download') return gatedBlob(env, url, 'launcher.zip');
    if (url.pathname === '/v1/package') return gatedBlob(env, url, 'package.zip');

    if (url.pathname === '/discord') {
      if (request.method !== 'POST') return json({ ok: false, err: 'method' }, 405);
      return discord(request, env, ctx);
    }

    return json({ ok: false, err: 'not found' }, 404);
  },
};