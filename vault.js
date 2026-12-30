import { privateFiles } from './config.js';
// Post-quantum vault: ML-KEM-768 + X25519 wraps a fresh AES-256-GCM key per record; ML-DSA-65 signs the log.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { ml_kem768_x25519 as kem } from '@noble/post-quantum/hybrid.js';
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';

const b64 = u => Buffer.from(u).toString('base64');
const un = s => new Uint8Array(Buffer.from(s, 'base64'));
const { keys: KEYFILE, db } = privateFiles(); // private keys live OUTSIDE the database

if (!fs.existsSync(KEYFILE)) {
  if (fs.existsSync(db)) throw Error('Missing key file for existing data');
  const k = kem.keygen(), d = dsa.keygen();
  fs.writeFileSync(KEYFILE, JSON.stringify({ kemPub: b64(k.publicKey), kemSec: b64(k.secretKey), dsaPub: b64(d.publicKey), dsaSec: b64(d.secretKey) }), { mode:0o600, flag:'wx' });
}
const K = Object.fromEntries(Object.entries(JSON.parse(fs.readFileSync(KEYFILE))).map(([n, v]) => [n, un(v)]));

export function seal(obj) {
  const { cipherText, sharedSecret } = kem.encapsulate(K.kemPub);
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', sharedSecret, iv);
  const data = Buffer.concat([c.update(JSON.stringify(obj)), c.final()]);
  return { kem: b64(cipherText), iv: b64(iv), tag: b64(c.getAuthTag()), data: b64(data) };
}
export function open(box) {
  const d = crypto.createDecipheriv('aes-256-gcm', kem.decapsulate(un(box.kem), K.kemSec), un(box.iv));
  d.setAuthTag(un(box.tag));
  return JSON.parse(Buffer.concat([d.update(un(box.data)), d.final()]));
}
export const sign = text => b64(dsa.sign(new TextEncoder().encode(text), K.dsaSec));
export const verify = (text, sig) => dsa.verify(un(sig), new TextEncoder().encode(text), K.dsaPub);
