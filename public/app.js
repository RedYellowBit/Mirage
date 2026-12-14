const $ = id => document.getElementById(id);
const { startRegistration, startAuthentication } = SimpleWebAuthnBrowser;
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
let token, keys, timer; // private key is non-exportable and never leaves this tab

async function call(url, body = {}) {
  const raw = JSON.stringify(body), headers = { 'content-type': 'application/json' };
  if (token) {
    const ts = String(Date.now()), nonce = crypto.randomUUID();
    Object.assign(headers, { 'x-token': token, 'x-time': ts, 'x-nonce': nonce });
    if (keys) { // a thief has the token but not this key
      const hash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw)))].map(x => x.toString(16).padStart(2, '0')).join('');
      const msg = new TextEncoder().encode(['POST', url, ts, nonce, hash, token].join('\n'));
      headers['x-sig'] = b64(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, msg));
    }
  }
  const res = await fetch(url, { method: 'POST', headers, body: raw });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error);
  return data;
}
const run = fn => async () => { try { $('msg').textContent = ''; await fn(); } catch (e) { $('msg').textContent = e.message; if (e.message === 'Session ended') { clearInterval(timer); $('app').className = 'hide'; } } };
const username = () => $('user').value;

async function enter() {
  const a = await call('/api/account');
  $('auth').className = 'hide'; $('app').className = '';
  $('acc').textContent = a.account; $('bal').textContent = '₹ ' + a.balance.toLocaleString('en-IN');
}
async function refresh() {
  const c = await call('/api/console');
  $('console').className = '';
  const last = c.events.at(-1);
  $('alert').className = last && Date.now() - last.time < 120000 ? '' : 'hide';
  $('events').textContent = c.events.map(e => `${new Date(e.time).toLocaleTimeString()}  ${e.action} ${e.detail}`).join('\n') || 'No threats';
  $('risk').dataset.level = c.risk.level;
  $('risk').textContent = `Risk: ${c.risk.level} (${c.risk.score}/100) — ${c.risk.reasons.join(' | ')}`;
  $('log').textContent = c.log.ok ? `✅ Audit log verified (${c.log.count} signed entries)` : `❌ TAMPERING detected at entry ${c.log.at}`;
}
$('reg').onclick = run(async () => {
  const optionsJSON = await call('/auth/register-options', { username: username() });
  const response = await startRegistration({ optionsJSON });
  await call('/auth/register', { username: username(), response });
  $('msg').textContent = 'Registered. Now click Log in.';
});
$('login').onclick = run(async () => {
  const optionsJSON = await call('/auth/login-options', { username: username() });
  const response = await startAuthentication({ optionsJSON });
  keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const publicKey = await crypto.subtle.exportKey('jwk', keys.publicKey);
  token = (await call('/auth/login', { username: username(), response, publicKey })).token;
  await enter(); await refresh();
  timer = setInterval(run(refresh), 2000);
});
$('use').onclick = run(async () => { token = $('stolen').value.trim(); keys = null; await enter(); });
$('copy').onclick = run(async () => { await navigator.clipboard.writeText(token); $('msg').textContent = 'Token copied'; });
$('stmt').onclick = run(async () => { $('lines').textContent = (await call('/api/statement')).lines.join('\n'); });
$('doc').onclick = run(async () => { $('docContent').textContent = (await call('/api/doc')).content; });
$('send').onclick = run(async () => { const r = await call('/api/transfer', { to: $('to').value, amount: $('amt').value }); $('msg').textContent = r.message; });
$('rep').onclick = run(async () => { $('report').textContent = 'Working...'; $('report').textContent = (await call('/api/report')).report; });
$('repJson').onclick = run(async () => {
  const data = (await call('/api/report')).json;
  const a = Object.assign(document.createElement('a'), {
    href: URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })),
    download: `mirage-incident-report-${Date.now()}.json`
  });
  a.click();
  URL.revokeObjectURL(a.href);
  $('msg').textContent = 'Incident report JSON downloaded';
});
$('kill').onclick = run(async () => { token = (await call('/api/kill')).token; $('alert').className = 'hide'; $('msg').textContent = 'Stolen session killed'; });
