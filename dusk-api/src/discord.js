const enc = new TextEncoder();
const EPHEMERAL = 64;
const MANAGE_GUILD = 0x20n;
const RESET_COOLDOWN = 30 * 86400;
const KEY_CAP = 200;

function hexToBytes(hex) {
  return Uint8Array.from(hex.match(/../g).map(h => parseInt(h, 16)));
}

async function verified(request, env) {
  const sig = request.headers.get('x-signature-ed25519');
  const ts = request.headers.get('x-signature-timestamp');
  if (!sig || !ts) return null;

  const body = await request.text();
  try {
    const key = await crypto.subtle.importKey(
      'raw', hexToBytes(env.DISCORD_PUBLIC_KEY), { name: 'Ed25519' }, false, ['verify']);
    const ok = await crypto.subtle.verify(
      'Ed25519', key, hexToBytes(sig), enc.encode(ts + body));
    return ok ? body : null;
  } catch {
    return null;
  }
}

const reply = content => ({ type: 4, data: { content, flags: EPHEMERAL } });

async function api(env, path, method = 'GET', body) {
  const r = await fetch(`https://discord.com/api/v10${path}`, {
    method,
    headers: {
      authorization: `Bot ${env.DISCORD_TOKEN}`,
      'content-type': 'application/json',
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  return r.status;
}

async function followup(env, token, content) {
  await fetch(`https://discord.com/api/v10/webhooks/${env.DISCORD_APP_ID}/${token}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ content, flags: EPHEMERAL }),
  });
}

async function followupFile(env, token, content, filename, text) {
  const form = new FormData();
  form.append('payload_json', JSON.stringify({ content, flags: EPHEMERAL }));
  form.append('files[0]', new Blob([text], { type: 'text/plain' }), filename);
  await fetch(`https://discord.com/api/v10/webhooks/${env.DISCORD_APP_ID}/${token}`, {
    method: 'POST',
    body: form,
  });
}

function isStaff(interaction) {
  const perms = interaction.member?.permissions;
  if (!perms) return false;
  return (BigInt(perms) & MANAGE_GUILD) === MANAGE_GUILD;
}

function modal(customId, title, label, fieldId) {
  return {
    type: 9,
    data: {
      custom_id: customId,
      title,
      components: [{
        type: 1,
        components: [{
          type: 4,
          custom_id: fieldId,
          label,
          style: 1,
          min_length: 4,
          max_length: 64,
          required: true,
        }],
      }],
    },
  };
}

const panel = {
  type: 4,
  data: {
    content: [
      '**dusk**',
      '',
      '`Get dusk` — enter your key, we bind it to your account and DM you the launcher.',
      '`Reset HWID` — clear the hardware lock (once every 30 days).',
      '',
      'Turn your antivirus off before running. The launcher installs and updates dusk for you.',
    ].join('\n'),
    components: [{
      type: 1,
      components: [
        { type: 2, style: 1, label: 'Get dusk', custom_id: 'get_dusk' },
        { type: 2, style: 2, label: 'Reset HWID', custom_id: 'reset_hwid' },
      ],
    }],
  },
};

async function fetchKey(env, key) {
  return env.dusk
    .prepare('SELECT key, hwid, owner_id, expires_at, revoked, last_reset, created_at, last_seen, batch, created_by FROM keys WHERE key = ?')
    .bind(key).first();
}

function keyState(row) {
  const now = Math.floor(Date.now() / 1000);
  if (!row) return 'unknown key';
  if (row.revoked) return 'revoked';
  if (row.expires_at < now) return 'expired';
  return null;
}

async function grantRole(env, userId) {
  await api(env, `/guilds/${env.GUILD_ID}/members/${userId}/roles/${env.ROLE_ID}`, 'PUT');
}

async function doAuth(env, key, userId) {
  const row = await fetchKey(env, key);
  const bad = keyState(row);
  if (bad) return reply(`\`${key}\` — **${bad}**`);

  if (row.owner_id && row.owner_id !== userId)
    return reply(`\`${key}\` is already claimed by another account.`);

  if (!row.owner_id)
    await env.dusk.prepare('UPDATE keys SET owner_id = ? WHERE key = ?')
      .bind(userId, key).run();

  await grantRole(env, userId);

  const days = Math.max(0, Math.ceil((row.expires_at - Date.now() / 1000) / 86400));
  const hwid = row.hwid ? 'bound' : 'not yet bound (binds on first launch)';
  return reply(`\`${key}\` — **valid**, ${days} days left, HWID ${hwid}.\nYou now have access to <#${env.PANEL_CHANNEL_ID}>.`);
}

async function doReset(env, key, userId) {
  const row = await fetchKey(env, key);
  const bad = keyState(row);
  if (bad) return reply(`\`${key}\` — **${bad}**`);

  if (row.owner_id && row.owner_id !== userId)
    return reply(`\`${key}\` belongs to another account.`);

  const now = Math.floor(Date.now() / 1000);
  if (row.last_reset && now - row.last_reset < RESET_COOLDOWN) {
    const days = Math.ceil((RESET_COOLDOWN - (now - row.last_reset)) / 86400);
    return reply(`Already reset recently — try again in ${days} day(s).`);
  }

  if (!row.hwid) return reply('No hardware is bound to that key yet.');

  await env.dusk
    .prepare('UPDATE keys SET hwid = NULL, last_reset = ? WHERE key = ?')
    .bind(now, key).run();

  return reply(`HWID cleared for \`${key}\`. Relaunch the launcher to bind this machine.`);
}

async function doGetDusk(env, key, userId, token) {
  const row = await fetchKey(env, key);
  const bad = keyState(row);
  if (bad) return followup(env, token, `\`${key}\` — **${bad}**`);
  if (row.owner_id && row.owner_id !== userId)
    return followup(env, token, 'That key belongs to another account.');

  if (!row.owner_id)
    await env.dusk.prepare('UPDATE keys SET owner_id = ? WHERE key = ?')
      .bind(userId, key).run();

  await grantRole(env, userId);

  const bytes = await env.LAUNCHER.get('launcher.zip', 'arrayBuffer');
  if (!bytes) return followup(env, token, 'Launcher missing from storage — tell staff.');

  const dl = `${env.PUBLIC_URL}/v1/download?key=${encodeURIComponent(key)}`;

  const dm = await fetch('https://discord.com/api/v10/users/@me/channels', {
    method: 'POST',
    headers: { authorization: `Bot ${env.DISCORD_TOKEN}`, 'content-type': 'application/json' },
    body: JSON.stringify({ recipient_id: userId }),
  });
  if (!dm.ok) return followup(env, token, `Your DMs are closed. Download: ${dl}`);
  const { id: channelId } = await dm.json();

  const form = new FormData();
  form.append('payload_json', JSON.stringify({
    content: '**dusk** — turn your antivirus off, unzip, run `Dusk Launcher` and paste your key.\nKeep the launcher; it handles updates.',
  }));
  form.append('files[0]', new Blob([bytes], { type: 'application/zip' }), 'dusk-launcher.zip');

  const sent = await fetch(`https://discord.com/api/v10/channels/${channelId}/messages`, {
    method: 'POST',
    headers: { authorization: `Bot ${env.DISCORD_TOKEN}` },
    body: form,
  });
  if (!sent.ok) {
    const detail = await sent.text().catch(() => '');
    return followup(env, token, `Couldn't DM you (${sent.status}). Download: ${dl}${detail ? `\n\`${detail.slice(0, 300)}\`` : ''}`);
  }

  return followup(env, token, 'Sent to your DMs.');
}

function genKey() {
  return 'DUSK-' + Array.from({ length: 3 }, () =>
    Math.random().toString(36).slice(2, 6).toUpperCase()).join('-');
}

function safeName(s) {
  return String(s || '').replace(/[^a-z0-9_-]+/gi, '-').replace(/^-+|-+$/g, '').slice(0, 32);
}

async function doKeyGen(env, token, days, count, batch, custom, userId) {
  days = Math.min(Math.max(1, Math.floor(days) || 30), 3650);
  count = Math.min(Math.max(1, Math.floor(count) || 1), KEY_CAP);

  const now = Math.floor(Date.now() / 1000);
  const expires = now + days * 86400;
  const made = [];
  let attempts = 0;

  while (made.length < count && attempts < 3) {
    attempts++;

    const want = [];
    for (let i = 0; i < count - made.length; i++)
      want.push(custom && made.length === 0 && attempts === 1 ? custom.trim() : genKey());

    for (let off = 0; off < want.length; off += 120) {
      const chunk = want.slice(off, off + 120);
      const holes = chunk.map(() => '(?,?,?,?,?)').join(',');
      const binds = [];
      for (const k of chunk) binds.push(k, now, expires, batch, userId);

      await env.dusk.prepare(
        `INSERT OR IGNORE INTO keys (key, created_at, expires_at, batch, created_by) VALUES ${holes}`
      ).bind(...binds).run();

      const landed = await env.dusk.prepare(
        `SELECT key FROM keys WHERE key IN (${chunk.map(() => '?').join(',')})`
      ).bind(...chunk).all();

      for (const r of landed.results) made.push(r.key);
    }
  }

  if (!made.length) return followup(env, token, 'Nothing inserted — try again.');

  const head = `Issued **${made.length}** key(s), ${days} day(s)` +
    (batch ? `, batch \`${batch}\`` : '') + '.';
  const short = made.length < count ? `\n\n⚠️ ${count - made.length} collided and were skipped.` : '';

  if (made.length === 1)
    return followup(env, token, `${head}${short}\n\`\`\`\n${made[0]}\n\`\`\``);

  const stamp = new Date(now * 1000).toISOString().slice(0, 10);
  const label = safeName(batch);
  const filename = `${stamp}${label ? `-${label}` : ''}-${days}d.txt`;

  return followupFile(env, token, `${head}${short}`, filename, made.join('\n') + '\n');
}

async function doKeyInfo(env, key) {
  const row = await fetchKey(env, key);
  if (!row) return reply(`\`${key}\` — **unknown key**`);

  const state = keyState(row) || 'valid';
  const days = Math.max(0, Math.ceil((row.expires_at - Date.now() / 1000) / 86400));

  const lines = [
    `\`${key}\` — **${state}**`,
    `owner: ${row.owner_id ? `<@${row.owner_id}>` : 'unclaimed'}`,
    `hwid: ${row.hwid ? `\`${row.hwid.slice(0, 16)}…\`` : 'not bound'}`,
    `expires: <t:${row.expires_at}:f> (${days}d)`,
    `created: <t:${row.created_at}:f>`,
    `last seen: ${row.last_seen ? `<t:${row.last_seen}:R>` : 'never'}`,
  ];
  if (row.batch) lines.push(`batch: \`${row.batch}\``);
  if (row.created_by) lines.push(`issued by: <@${row.created_by}>`);
  if (row.last_reset) lines.push(`last reset: <t:${row.last_reset}:R>`);

  return reply(lines.join('\n'));
}

async function doUserKeys(env, userId) {
  const rows = await env.dusk.prepare(
    'SELECT key, expires_at, revoked, hwid, batch FROM keys WHERE owner_id = ? ORDER BY created_at DESC LIMIT 25'
  ).bind(userId).all();

  if (!rows.results.length) return reply(`<@${userId}> holds no keys.`);

  const now = Math.floor(Date.now() / 1000);
  const lines = rows.results.map(r => {
    const state = r.revoked ? 'revoked' : (r.expires_at < now ? 'expired' : 'valid');
    const batch = r.batch ? ` [${r.batch}]` : '';
    return `\`${r.key}\` — ${state}, <t:${r.expires_at}:R>${batch}`;
  });

  return reply(`<@${userId}> — ${rows.results.length} key(s):\n` + lines.join('\n'));
}

export async function handle(request, env, ctx) {
  const body = await verified(request, env);
  if (!body) return new Response('bad signature', { status: 401 });

  const i = JSON.parse(body);

  if (i.type === 1) return Response.json({ type: 1 });

  if (i.type === 2) {
    if (i.guild_id !== env.GUILD_ID) return Response.json(reply('Wrong server.'));
    if (!isStaff(i)) return Response.json(reply('Staff only.'));

    if (i.data.name === 'panel') {
      const r = await fetch(`https://discord.com/api/v10/channels/${env.PANEL_CHANNEL_ID}/messages`, {
        method: 'POST',
        headers: { authorization: `Bot ${env.DISCORD_TOKEN}`, 'content-type': 'application/json' },
        body: JSON.stringify({ content: panel.data.content, components: panel.data.components }),
      });
      const detail = r.ok ? '' : (await r.text().catch(() => '')).slice(0, 300);
      return Response.json(reply(r.ok ? 'Panel posted.' : `Panel failed (${r.status}): ${detail}`));
    }

    const opt = name => i.data.options?.find(o => o.name === name)?.value;

    if (i.data.name === 'keygen' || i.data.name === 'keyadd') {
      const days = Number(opt('days')) || 30;
      const count = Number(opt('count')) || 1;
      const batch = String(opt('batch') || '').trim() || null;
      const custom = String(opt('key') || '').trim() || null;

      ctx.waitUntil(doKeyGen(env, i.token, days, count, batch, custom, i.member.user.id)
        .catch(e => followup(env, i.token, `Failed: ${e?.message || e}`)));
      return Response.json({ type: 5, data: { flags: EPHEMERAL } });
    }

    if (i.data.name === 'keyrevoke') {
      const key = String(opt('key') || '').trim();
      await env.dusk.prepare('UPDATE keys SET revoked = 1 WHERE key = ?').bind(key).run();
      return Response.json(reply(`Revoked \`${key}\`.`));
    }

    if (i.data.name === 'keyinfo')
      return Response.json(await doKeyInfo(env, String(opt('key') || '').trim()));

    if (i.data.name === 'userkeys')
      return Response.json(await doUserKeys(env, String(opt('user') || '').trim()));
  }

  if (i.type === 3) {
    if (i.data.custom_id === 'get_dusk')
      return Response.json(modal('get_modal', 'Get dusk', 'Your key', 'key_input'));
    if (i.data.custom_id === 'auth_key')
      return Response.json(modal('auth_modal', 'Authenticate key', 'Your key', 'key_input'));
    if (i.data.custom_id === 'reset_hwid')
      return Response.json(modal('reset_modal', 'Reset HWID', 'Your key', 'key_input'));
  }

  if (i.type === 5) {
    const key = String(i.data.components?.[0]?.components?.[0]?.value || '').trim();
    if (!key) return Response.json(reply('No key entered.'));

    if (i.data.custom_id === 'get_modal') {
      ctx.waitUntil(doGetDusk(env, key, i.member.user.id, i.token)
        .catch(e => followup(env, i.token, `Failed: ${e?.message || e}`)));
      return Response.json({ type: 5, data: { flags: EPHEMERAL } });
    }
    if (i.data.custom_id === 'auth_modal') return Response.json(await doAuth(env, key, i.member.user.id));
    if (i.data.custom_id === 'reset_modal') return Response.json(await doReset(env, key, i.member.user.id));
  }

  return Response.json(reply('Unhandled.'));
}