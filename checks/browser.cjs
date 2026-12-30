const {chromium}=require('playwright-core'),fs=require('node:fs'),path=require('node:path'),assert=require('node:assert');
(async()=>{
const root=path.resolve(__dirname,'..'),temp=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'mirage-'));
for(const dir of ['public','node_modules/@simplewebauthn/browser/dist/bundle']) fs.cpSync(path.join(root,dir),path.join(temp,dir),{recursive:true});
// Advance only the isolated server's clock, without a test endpoint.
fs.writeFileSync(path.join(temp,'clock.cjs'),`
const now = Date.now;
Date.now = () => now() + (require('node:fs').existsSync('advance') ? 1800000 : 0);
`);
const proc=require('node:child_process').spawn(process.execPath,['--require','./clock.cjs',path.join(root,'server.js')],{cwd:temp,env:{PORT:'19482',SystemRoot:process.env.SystemRoot || ''},stdio:['ignore','pipe','ignore']});
let b;
try{
await Promise.race([new Promise((resolve,reject)=>{proc.stdout.once('data',resolve);proc.once('exit',()=>reject(Error('server failed')))}),require('node:timers/promises').setTimeout(6000).then(()=>{throw Error('startup')})]);
b=await chromium.launch({channel:'chrome'});
const p=await b.newPage();p.setDefaultTimeout(6000);
const c=await p.context().newCDPSession(p);
await c.send('WebAuthn.enable');
await c.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
await p.addInitScript(() => {
  const send = window.fetch.bind(window);
  window.fetch = async (url, init) => {
    if (url === '/auth/login') {
      const pair = await Promise.all([send(url, init), send(url, init)]);
      window.loginCodes = pair.map(r => r.status).sort();
      return pair.find(r => r.ok) || pair[0];
    }
    return send(url, init);
  };
});
await p.goto('http://localhost:19482');await p.fill('#user','fixture');await p.click('#reg');
await p.waitForFunction(()=>document.querySelector('#msg').textContent.startsWith('Registered'));
await p.click('#login');await p.waitForSelector('#app:visible');
assert.deepStrictEqual(await p.evaluate(() => window.loginCodes), [200,401]);
assert(await p.evaluate(async()=>{
const old=token,account=await call('/api/account');
const send = window.fetch;
let replay;
window.fetch = async (url, init) => {
  if (url !== '/api/account' || !init.headers['x-sig']) return send(url, init);
  window.fetch = send;
  const pair = await Promise.all([send(url, init), send(url, init)]);
  replay = await Promise.all(pair.map(r => r.clone().json()));
  return pair[0];
};
await call('/api/account');
const read=()=>fetch('/api/account',{method:'POST',headers:{'x-token':old}});
const decoy=await (await read()).json();
token=(await call('/api/kill')).token;
return replay.filter(a => a.account === account.account).length === 1 &&
  replay.filter(a => a.account === decoy.account).length === 1 &&
  account.account!==decoy.account && (await read()).status===401 && (await call('/api/console')).log.ok
}));
fs.writeFileSync(path.join(temp,'advance'),'');
assert.strictEqual(await p.evaluate(async () =>
  (await fetch('/api/account',{method:'POST',headers:{'x-token':token}})).status),401);
console.log('PASS virtual passkey registration, login, signed account, decoy, rotation, revocation concurrent replay, audit log and expiry');
}finally{proc.kill();await b?.close()}
})().catch(e=>{console.log(e.name,e.message.slice(0,110));process.exitCode=1})