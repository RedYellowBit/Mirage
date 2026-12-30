import { config, privateFiles } from './config.js';
import { ExpiringStore, acceptOnce } from './lifecycle.js';
import express from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import * as wa from '@simplewebauthn/server';
import { seal, open, sign, verify } from './vault.js';

const { port: PORT, origin: ORIGIN, rp: RP } = config;
const { db: DB } = privateFiles();
const sha = s => crypto.createHash('sha256').update(s).digest('hex');

// ---- database: a JSON file holding only encrypted records ----
const load = () => fs.existsSync(DB) ? JSON.parse(fs.readFileSync(DB)) : { users: {}, log: [] };
const save = db => {
  const payload = JSON.stringify(db);
  if (config.hosted && Buffer.byteLength(payload) > 5_000_000) throw Error('Demo storage full');
  fs.writeFileSync(DB + '.tmp', payload, { mode: 0o600, flush:true });
  fs.renameSync(DB + '.tmp', DB);
};

// ---- signed, hash-chained audit log ----
const entryHash = e => sha(e.prev + JSON.stringify(e.box));
function logEvent(user, action, detail = '') {
  const db = load();
  const e = { prev: db.log.at(-1)?.hash ?? 'start', box: seal({ time: Date.now(), user, action, detail }) };
  e.hash = entryHash(e);
  e.sig = sign(e.hash);
  db.log.push(e);
  save(db);
}
function checkLog() {
  let prev = 'start';
  for (const [i, e] of load().log.entries()) {
    try {
      if (e.prev !== prev || e.hash !== entryHash(e) || !verify(e.hash, e.sig)) return { ok: false, at: i + 1 };
    } catch { return { ok: false, at: i + 1 }; }
    prev = e.hash;
  }
  return { ok: true, count: load().log.length };
}
const eventsFor = user => load().log.flatMap(e => { try { const x = open(e.box); return x.user === user ? [x] : []; } catch { return []; } });

const app = express();
app.disable('x-powered-by');
let windowUntil = 0, remaining = 0;
app.use((req,res,next) => {
  res.set('X-Content-Type-Options','nosniff');
  res.set('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'");
  if (req.method === 'POST') {
    res.set('Cache-Control','no-store');
    if (config.hosted) {
      if (req.get('origin') !== ORIGIN) return res.sendStatus(403);
      if (Date.now() >= windowUntil) {
        windowUntil = Date.now() + 60000;
        remaining = 300;
      }
      if (--remaining < 0) return res.status(429).json({ error:'Demo busy. Retry in a minute.' });
    }
  }
  next();
});
app.get('/health', (_req,res) => res.json({ok:true}));
app.use(express.json({ verify: (req, _res, buf) => { req.raw = buf.toString(); } }));
app.use(express.static('public'));
app.use('/webauthn', express.static('node_modules/@simplewebauthn/browser/dist/bundle'));

// ---- passkey register / login ----
const challenges = new ExpiringStore(120000, 1024);
const sessions = new ExpiringStore(30 * 60000, 256);
const clean = n => String(n || '').trim().toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 20);

app.post('/auth/register-options', async (req, res) => {
  const user = clean(req.body.username);
  if (!user) return res.status(400).json({ error: 'Enter a username' });
  if (load().users[user]) return res.status(400).json({ error: 'Username taken, use Log in' });
  const options = await wa.generateRegistrationOptions({ rpName: 'Mirage Bank', rpID: RP, userName: user,
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' } });
  if (!challenges.set('register:' + user, options.challenge)) return res.status(503).json({ error: 'Try again later' });
  res.json(options);
});
app.post('/auth/register', async (req, res) => {
  const user = clean(req.body.username);
  try {
    const r = await wa.verifyRegistrationResponse({ response: req.body.response, expectedChallenge: challenges.take('register:' + user), expectedOrigin: ORIGIN, expectedRPID: RP });
    const db = load();
    if (!r.verified || db.users[user]) throw new Error();
    const c = r.registrationInfo.credential;
    db.users[user] = seal({ id: c.id, publicKey: Buffer.from(c.publicKey).toString('base64'), counter: c.counter });
    save(db);
    logEvent(user, 'Registered a passkey');
    res.json({ ok: true });
  } catch { res.status(400).json({ error: 'Registration failed' }); }
});
app.post('/auth/login-options', async (req, res) => {
  const user = clean(req.body.username), box = load().users[user];
  if (!box) return res.status(400).json({ error: 'Unknown user, register first' });
  const options = await wa.generateAuthenticationOptions({ rpID: RP, userVerification: 'required', allowCredentials: [{ id: open(box).id }] });
  if (!challenges.set('login:' + user, options.challenge)) return res.status(503).json({ error: 'Try again later' });
  res.json(options);
});
app.post('/auth/login', async (req, res) => {
  const user = clean(req.body.username);
  try {
    const original = load().users[user], c = open(original);
    const r = await wa.verifyAuthenticationResponse({ response: req.body.response, expectedChallenge: challenges.take('login:' + user), expectedOrigin: ORIGIN, expectedRPID: RP,
      credential: { id: c.id, publicKey: Buffer.from(c.publicKey, 'base64'), counter: c.counter } });
    if (!r.verified) throw new Error();
    const db = load();
    if (JSON.stringify(db.users[user]) !== JSON.stringify(original)) throw new Error();
    db.users[user] = seal({ ...c, counter: r.authenticationInfo.newCounter });
    save(db);
    // bind this session to the browser's non-exportable signing key
    const key = await crypto.webcrypto.subtle.importKey('jwk', req.body.publicKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const token = crypto.randomBytes(24).toString('hex');
    if (!sessions.set(token, { user, key, nonces: new Map() })) return res.status(503).json({ error: 'Try again later' });
    logEvent(user, 'Logged in with passkey');
    res.json({ token });
  } catch { res.status(401).json({ error: 'Login failed' }); }
});

// ---- the core: is this request signed by the browser that logged in? ----
async function guard(req, res, next) {
  const token = req.get('x-token'), s = sessions.get(token);
  if (!s) return res.status(401).json({ error: 'Session ended' });
  const ts = req.get('x-time'), nonce = req.get('x-nonce'), sig = req.get('x-sig');
  let genuine = false;
  if (sig) {
    const msg = [req.method, req.originalUrl, ts, nonce, sha(req.raw || ''), token].join('\n');
    genuine = await acceptOnce(s.nonces, nonce, ts, () =>
      crypto.webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, s.key, Buffer.from(sig, 'base64'), Buffer.from(msg)));
    if (sessions.get(token) !== s) return res.status(401).json({ error: 'Session ended' });
  }
  req.session = s; req.token = token; req.genuine = genuine;
  next();
}

// ---- "bank" API: real data for the owner, decoy data for a thief (same shape) ----
const REAL = { balance: 84250, account: 'XXXX 4821', history: ['Salary +50000', 'Rent -15000', 'Groceries -2300'] };
const FAKE = { balance: 912400, account: 'XXXX 7730', history: ['Bonus +300000', 'FD matured +500000', 'Travel -42000'] };
const DECOY_DOC = {
  name: 'admin-passwords.txt',
  content: [
    '# Mirage Internal Admin Credentials (CONFIDENTIAL)',
    'vault_master_user=svc_mirage_admin',
    'vault_master_pass=M!r4g3#Vault_2026_Decoy',
    'db_backup_pin=849201',
    'ssh_bastion=10.42.0.19 (key: decoy-only-not-real)'
  ].join('\n')
};
const trap = (req, action, detail) => { if (!req.genuine) logEvent(req.session.user, 'ATTACKER: ' + action, detail); };

app.post('/api/account', guard, (req, res) => { trap(req, 'Viewed account'); res.json(req.genuine ? REAL : FAKE); });
app.post('/api/statement', guard, (req, res) => { trap(req, 'Downloaded statement'); res.json({ lines: (req.genuine ? REAL : FAKE).history }); });
app.post('/api/doc', guard, (req, res) => { trap(req, 'Opened honeytoken', DECOY_DOC.name); res.json(DECOY_DOC); });
app.post('/api/transfer', guard, (req, res) => {
  const detail = `to "${String(req.body.to).slice(0, 30)}" amount ${Number(req.body.amount) || 0}`;
  trap(req, 'Tried a transfer', detail);
  res.json({ message: 'Transfer submitted' }); // demo: no money moves for anyone
});

// ---- owner-only security console (a stolen token cannot open it) ----
const owner = (req, res, next) => req.genuine ? next() : (trap(req, 'Probed security console'), res.status(404).json({ error: 'Not found' }));
const incidents = user => eventsFor(user).filter(e => e.action.startsWith('ATTACKER'));
function assessRisk(events) {
  if (!events.length) return { level: 'LOW', score: 0, reasons: ['No unsigned requests detected'] };
  const reasons = ['Missing valid request signature (HIGH)'];
  let level = 'HIGH', score = 75;
  if (events.some(e => e.action.includes('honeytoken'))) {
    reasons.push('Honeytoken opened: admin-passwords.txt (CRITICAL)');
    level = 'CRITICAL'; score = 100;
  }
  if (events.some(e => e.action.includes('transfer'))) {
    reasons.push('Transfer attempted without signature (CRITICAL)');
    level = 'CRITICAL'; score = 100;
  }
  return { level, score, reasons };
}
app.post('/api/console', guard, owner, (req, res) => {
  const events = incidents(req.session.user);
  res.json({ events, log: checkLog(), risk: assessRisk(events) });
});
app.post('/api/report', guard, owner, async (req, res) => {
  const ev = incidents(req.session.user);
  const risk = assessRisk(ev), log = checkLog();
  if (!ev.length) {
    return res.json({
      report: 'No attacker activity yet.',
      json: { generatedAt: new Date().toISOString(), user: req.session.user, risk, log, events: [], summary: 'No attacker activity yet.' }
    });
  }
  const gaps = ev.slice(1).map((e, i) => e.time - ev[i].time);
  const speed = gaps.length && gaps.reduce((a, b) => a + b, 0) / gaps.length < 800 ? 'likely a bot' : 'likely a human';
  // only fixed action names go to the AI, never text typed by the attacker (prompt-injection defence)
  const actions = ev.map(e => e.action.replace('ATTACKER: ', ''));
  let report = `Stolen session token used ${ev.length} time(s), ${speed}.\nActions: ${[...new Set(actions)].join(', ')}.\nAdvice: kill the session, check how the token leaked, review this device.`;
  let source = 'Rule-based report';
  if (!config.hosted && process.env.GEMINI_API_KEY) {
    try {
      const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${process.env.GEMINI_MODEL || 'gemini-flash-latest'}:generateContent`, {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-goog-api-key': process.env.GEMINI_API_KEY }, signal: AbortSignal.timeout(15000),
        body: JSON.stringify({ contents: [{ parts: [{ text: `Write a 5 line plain-text incident report. A stolen session token was trapped in a decoy bank app. Speed suggests: ${speed}. Actions in order: ${actions.slice(-30).join('; ')}.` }] }] }) });
      const text = (await r.json()).candidates?.[0]?.content?.parts?.[0]?.text;
      if (text) { report = text; source = 'Gemini AI report'; } else console.log('Gemini returned no text, status', r.status);
    } catch (e) { console.log('Gemini failed:', e.message); }
  }
  const signature = sign(report);
  res.json({
    report: `[${source}]\n${report}\n\nML-DSA-65 signature: ${signature.slice(0, 48)}...`,
    json: { generatedAt: new Date().toISOString(), user: req.session.user, source, speed, risk, log, summary: report, mlDsa65Signature: signature, events: ev }
  });
});
app.post('/api/kill', guard, owner, (req, res) => {
  const token = crypto.randomBytes(24).toString('hex');
  if (!sessions.rotate(req.token, token)) return res.status(401).json({ error: 'Session ended' });
  logEvent(req.session.user, 'Owner killed the stolen session');
  res.json({ token });
});

app.use((_error, _req, res, _next) => res.status(503).json({error:'Demo unavailable'}));
app.listen(PORT, config.host, () => console.log(`Mirage running at ${ORIGIN}`));
