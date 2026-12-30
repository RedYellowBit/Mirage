import { test } from 'node:test';
import assert from 'node:assert/strict';
import { options } from './config.js';
import os from 'node:os';

test('hosted WebAuthn uses only the configured HTTPS origin', () => {
  const vars = {NODE_ENV:'production', MIRAGE_DATA_DIR:os.tmpdir(), PORT:'8000'};
  for (const origin of [undefined,'http://example.org','https://example.org/a','https://example.org/']) {
    assert.throws(() => options({...vars,MIRAGE_ORIGIN:origin}));
  }
  const cfg=options({...vars,MIRAGE_ORIGIN:'https://demo.example.org'});
  assert.equal(cfg.rp,'demo.example.org');
  assert.equal(cfg.port,8000);
  assert.equal(options({}).host,'127.0.0.1');
});
