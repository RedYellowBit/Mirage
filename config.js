import fs from 'node:fs';
import path from 'node:path';

export function options(env, cwd = process.cwd()) {
  const hosted = Boolean(env.MIRAGE_ORIGIN) || env.NODE_ENV === 'production';
  const port = Number(env.PORT || 3000);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error('Invalid port');
  const url = new URL(hosted ? env.MIRAGE_ORIGIN : 'http://localhost:' + port);
  if (hosted && (url.protocol !== 'https:' || url.origin !== env.MIRAGE_ORIGIN ||
      !url.hostname.includes('.') || !path.isAbsolute(env.MIRAGE_DATA_DIR || ''))) {
    throw Error('Set a canonical HTTPS origin and absolute private data directory');
  }
  const dir = hosted ? path.resolve(env.MIRAGE_DATA_DIR) : cwd;
  if (hosted && (dir === import.meta.dirname || dir.startsWith(import.meta.dirname + path.sep))) {
    throw Error('Use private storage outside the application');
  }
  return { hosted, dir, port, host: hosted ? env.IP || env.HOST || '127.0.0.1' : '127.0.0.1',
    origin:url.origin, rp:url.hostname };
}

export const config = options(process.env);
export function privateFiles() {
  fs.mkdirSync(config.dir, {recursive:true,mode:0o700});
  if (config.hosted && (fs.statSync(config.dir).mode & 0o077)) throw Error('Private directory must be mode 0700');
  return {db:path.join(config.dir,'db.json'), keys:path.join(config.dir,'keys.json')};
}
