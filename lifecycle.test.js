import test from 'node:test';
import assert from 'node:assert/strict';
import { ExpiringStore, acceptOnce } from './lifecycle.js';

test('challenges are purpose scoped, single use and expire', () => {
  let time = 0;
  const store = new ExpiringStore(100, 1, () => time);
  store.set('register:a', 'first');
  assert.throws(() => store.take('login:a'));
  assert.equal(store.take('register:a'), 'first');
  assert.throws(() => store.take('register:a'));
  store.set('login:a', 'second');
  assert.equal(store.set('login:b', 'third'), false);
  time = 100;
  assert.throws(() => store.take('login:a'));
  assert.ok(store.set('login:b', 'third'));
});

test('rotation invalidates the old token without extending the lifetime', () => {
  let time = 0;
  const store = new ExpiringStore(10, 1, () => time);
  store.set('old', 1);
  time = 5;
  assert.ok(store.rotate('old', 'new'));
  assert.equal(store.get('old'), undefined);
  assert.equal(store.get('new'), 1);
  time = 10;
  assert.equal(store.get('new'), undefined);
});

test('only one simultaneous verification consumes a nonce', async () => {
  const seen = new Map();
  const request = valid => acceptOnce(seen, 'a', 1, async () => valid, () => 1);
  assert.equal(await request(false), false);
  const results = await Promise.all(Array.from({length: 20}, () => request(true)));
  assert.equal(results.filter(Boolean).length, 1);
});

test('future timestamps stay protected and stale entries are pruned', async () => {
  const seen = new Map();
  const send = (id, ts, time) => acceptOnce(seen, id, ts, async () => true, () => time);
  assert.ok(await send('x', 29000, 0));
  assert.ok(await send('y', 31000, 31000));
  assert.equal(await send('x', 29000, 31000), false);
  assert.equal(await send('x', 29000, 59000), false);
  assert.ok(await send('z', 59000, 59000));
  assert.equal(seen.has('x'), false);
});
