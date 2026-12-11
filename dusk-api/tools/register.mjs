const [app, guild, token] = process.argv.slice(2);

const STAFF = '32';

const commands = [
  { name: 'panel', description: 'Post the dusk panel', default_member_permissions: STAFF },

  { name: 'keygen', description: 'Issue one or many keys', default_member_permissions: STAFF,
    options: [
      { name: 'days', description: 'Days of validity', type: 4, required: true, min_value: 1, max_value: 3650 },
      { name: 'count', description: 'How many to generate (default 1, max 200)', type: 4, required: false, min_value: 1, max_value: 200 },
      { name: 'batch', description: 'Batch label, e.g. sellauth-dec', type: 3, required: false, max_length: 32 },
      { name: 'key', description: 'Custom text for the first key (optional)', type: 3, required: false, max_length: 64 },
    ] },

  { name: 'keyrevoke', description: 'Revoke a key', default_member_permissions: STAFF,
    options: [{ name: 'key', description: 'Key to revoke', type: 3, required: true }] },

  { name: 'keyinfo', description: 'Inspect a key', default_member_permissions: STAFF,
    options: [{ name: 'key', description: 'Key to inspect', type: 3, required: true }] },

  { name: 'userkeys', description: 'List every key a member holds', default_member_permissions: STAFF,
    options: [{ name: 'user', description: 'Member to look up', type: 6, required: true }] },
];

const r = await fetch(
  `https://discord.com/api/v10/applications/${app}/guilds/${guild}/commands`,
  { method: 'PUT',
    headers: { authorization: `Bot ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify(commands) });

console.log(r.status, await r.text());