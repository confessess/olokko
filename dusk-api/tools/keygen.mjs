import { webcrypto as c } from 'node:crypto';

const { privateKey, publicKey } = await c.subtle.generateKey(
  { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);

const pkcs8 = Buffer.from(await c.subtle.exportKey('pkcs8', privateKey));
const raw = Buffer.from(await c.subtle.exportKey('raw', publicKey));

console.log('PRIVATE_B64=' + pkcs8.toString('base64'));
console.log('PUBLIC_HEX=' + raw.toString('hex'));