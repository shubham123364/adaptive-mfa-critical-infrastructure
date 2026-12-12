// End-to-end walkthrough of docs/DEMO_GUIDE.md (Demos 1-9) in a real browser.
//
// Run it only against a LAB server with LAB_MODE=true and a FRESH database in
// which `python -m scripts.seed_demo_users` has just created the three demo
// accounts with no factors. It enrols factors, locks demo_engineer for a
// minute and clears the lab rate-limit counters in Redis.
//
//   npm install playwright && npx playwright install chromium
//   export DEMO_EMPLOYEE_PASSWORD=... DEMO_ENGINEER_PASSWORD=... DEMO_ADMIN_PASSWORD=...
//   node scripts/e2e/demo_walkthrough.mjs e2e-results
//
// Optional: BASE_URL (default http://localhost:8000), CHROME_PATH, REDIS_DB (default 0),
// PLAYWRIGHT_MODULE (default "playwright"). Passwords and TOTP secrets stay in
// memory and are never printed. Screenshots hide the TOTP QR code and URI.
import fs from 'fs';
import crypto from 'crypto';
import { execSync } from 'child_process';

const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
const B = process.env.BASE_URL || 'http://localhost:8000', out = process.argv[2] || 'e2e-results';
if (!/^http:\/\/localhost(:\d+)?$/.test(B)) { console.error("BASE_URL must be http://localhost[:port] (the passkey RP ID is localhost)"); process.exit(2); }
fs.mkdirSync(out, { recursive: true });
const env = {};
for (const k of ['DEMO_EMPLOYEE_PASSWORD', 'DEMO_ENGINEER_PASSWORD', 'DEMO_ADMIN_PASSWORD']) {
  if (!process.env[k]) { console.error(`${k} is not set`); process.exit(2); }
  env[k] = process.env[k];
}
const HQ = '192.0.2.10', REMOTE = '192.0.2.200', SUSP = '198.51.100.23', THREAT = '203.0.113.50';
const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {});
const problems = [], results = [];
const check = (demo, what, ok, detail = '') => { results.push({ demo, what, ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'}  ${demo}  ${what}${detail ? '  (' + detail + ')' : ''}`); };
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const RDB = String(Number(process.env.REDIS_DB || 0));
const clearCounters = () => execSync(`redis-cli -n ${RDB} --scan --pattern 'adaptive_mfa:limit:*' | xargs -r redis-cli -n ${RDB} del`, { stdio: 'ignore' });

function b32(s) { const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = ''; for (const c of s.replace(/=+$/, '').toUpperCase()) bits += a.indexOf(c).toString(2).padStart(5, '0');
  const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2)); return Buffer.from(out); }
function totp(secret, step = Math.floor(Date.now() / 30000)) { const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', b32(secret)).update(msg).digest(); const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0'); }

async function newPage(name, { passkey = false } = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 } });
  const p = await ctx.newPage();
  p.on('console', m => { if (m.type() === 'error' && !/favicon|status of 4\d\d/.test(m.text()) || /Content Security Policy|Refused to/i.test(m.text())) problems.push(`${name}: ${m.text()}`); });
  p.on('pageerror', e => problems.push(`${name} pageerror: ${e.message}`));
  p.dialogs = []; p.on('dialog', d => { p.dialogs.push(d.message()); d.accept().catch(() => {}); });
  if (passkey) { const cdp = await ctx.newCDPSession(p); await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } }); }
  return p;
}
async function portalLogin(p, user, pw, lab) {
  if (!p.url().includes('/infrastructure-portal')) await p.goto(B + '/infrastructure-portal');
  await p.fill('#username', user); await p.fill('#password', pw); await p.selectOption('#labIp', lab ?? '');
  const resp = p.waitForResponse(r => r.url().endsWith('/auth/login'));
  await p.click('#loginBtn'); const r = await resp; let body = {}; try { body = await r.json(); } catch {}
  await sleep(500); return { status: r.status(), body };
}
const riskOf = (b) => b.risk_score ?? b.detail?.risk_score;
const levelOf = (b) => b.risk_level ?? b.detail?.risk_level;
const pts = (b, name) => ((b.risk || b.detail?.risk || {}).factors || []).find(f => f.factor === name)?.points;
async function sessionValid(p) { return p.evaluate(async () => (await fetch('/auth/me', { credentials: 'same-origin' })).status); }
const toastText = (p) => p.evaluate(() => [...document.querySelectorAll('#toasts > *')].map(t => t.textContent).join(' | '));
async function shot(p, name) { await sleep(1500); await p.screenshot({ path: `${out}/${name}.png`, fullPage: false }); }

clearCounters();

// ---------------- Preparation + Demo 5 (enrol TOTP) ----------------
const emp = await newPage('employee');
await emp.goto(B + '/infrastructure-portal');
await emp.fill('#username', 'demo_employee'); await emp.fill('#password', env.DEMO_EMPLOYEE_PASSWORD); await emp.selectOption('#labIp', HQ);
const enrollResp = emp.waitForResponse(r => r.url().endsWith('/mfa/totp/enroll'));
await emp.click('text=Start TOTP enrollment');
const secret = new URL((await (await enrollResp).json()).provisioning_uri.replace('otpauth://', 'http://')).searchParams.get('secret');
check('Demo 5', 'TOTP enrolment shows a QR code', await emp.isVisible('#qrArea img'));
await emp.evaluate(() => { for (const n of document.querySelectorAll('#qrArea p')) n.textContent = '[otpauth URI hidden in this screenshot]';
  for (const n of document.querySelectorAll('#qrArea img')) n.style.filter = 'blur(6px)'; });
await shot(emp, 'demo5a-totp-enrol');   // QR blurred and URI hidden: they contain the TOTP secret
await emp.fill('#enrollCode', '000000'); await emp.click('text=Confirm enrollment'); await sleep(500);
let t = await toastText(emp);
check('Demo 5', 'wrong confirmation code rejected', /invalid|incorrect|fail/i.test(t) && await emp.isVisible('#enrollPanel'), t);
let lastStep = Math.floor(Date.now() / 30000);
await emp.fill('#enrollCode', totp(secret, lastStep)); await emp.click('text=Confirm enrollment'); await sleep(600);
t = await toastText(emp);
check('Demo 5', 'correct code confirms enrolment', /confirm|enabled|success/i.test(t) && !(await emp.isVisible('#enrollPanel')), t.split(' | ').at(-1));

// First sign-in on this browser: needs the factor, then the browser is trusted.
async function nextCode() { while (Math.floor(Date.now() / 30000) <= lastStep) await sleep(1000); lastStep = Math.floor(Date.now() / 30000); return totp(secret, lastStep); }
let r = await portalLogin(emp, 'demo_employee', env.DEMO_EMPLOYEE_PASSWORD, HQ);
check('Prep', 'first sign-in on a new browser asks for a factor', r.status === 200 && r.body.next_step !== 'AUTHENTICATED', `score ${riskOf(r.body)} ${levelOf(r.body)}`);
await emp.click('#totpBtn'); await emp.fill('#totpCode', await nextCode()); await emp.click('text=Verify TOTP'); await sleep(800);
check('Prep', 'TOTP completes first sign-in', (await sessionValid(emp)) === 200);
await emp.click('text=Logout and revoke session'); await sleep(500);

// ---------------- Demo 1: normal login ----------------
r = await portalLogin(emp, 'demo_employee', env.DEMO_EMPLOYEE_PASSWORD, HQ);
check('Demo 1', 'trusted browser on HQ network: LOW, password only, signed in', r.body.next_step === 'AUTHENTICATED' && levelOf(r.body) === 'LOW', `score ${riskOf(r.body)}`);
check('Demo 1', 'session created', (await sessionValid(emp)) === 200);
await shot(emp, 'demo1-normal-login');
await emp.goto(B + '/dashboard'); await sleep(1200);
const evText = await emp.textContent('#events'); const histText = await emp.textContent('#history');
check('Demo 1', 'dashboard shows the evaluation, session and audit events', /LOGIN|SESSION/i.test(evText + histText));
await shot(emp, 'demo1-dashboard');

// ---------------- Demo 2: unknown device ----------------
const emp2 = await newPage('employee-new-device');
r = await portalLogin(emp2, 'demo_employee', env.DEMO_EMPLOYEE_PASSWORD, HQ);
check('Demo 2', 'new browser: device factor adds 20 points and a factor is required', r.body.next_step !== 'AUTHENTICATED' && pts(r.body, 'device') === 20, `score ${riskOf(r.body)} ${levelOf(r.body)}, device ${pts(r.body, 'device')}`);
check('Demo 2', 'no session before the factor', (await sessionValid(emp2)) === 401);
await shot(emp2, 'demo2-unknown-device');
// Demo 5 (wrong code), then the right one
await emp2.click('#totpBtn'); await emp2.fill('#totpCode', '123456'); await emp2.click('text=Verify TOTP'); await sleep(600);
check('Demo 5', 'invalid TOTP rejected, still no session', (await sessionValid(emp2)) === 401, (await toastText(emp2)).split(' | ').at(-1));
const usedCode = await nextCode();
await emp2.fill('#totpCode', usedCode); await emp2.click('text=Verify TOTP'); await sleep(800);
check('Demo 2', 'session only after the factor succeeds', (await sessionValid(emp2)) === 200);
// Demo 5: replay the same code from a third browser
const emp3 = await newPage('employee-replay');
r = await portalLogin(emp3, 'demo_employee', env.DEMO_EMPLOYEE_PASSWORD, HQ);
await emp3.click('#totpBtn'); await emp3.fill('#totpCode', usedCode); await emp3.click('text=Verify TOTP'); await sleep(600);
check('Demo 5', 'reused TOTP code rejected', (await sessionValid(emp3)) === 401, (await toastText(emp3)).split(' | ').at(-1));
await shot(emp3, 'demo5b-replay-rejected');

// ---------------- Demo 3: suspicious and threat addresses ----------------
r = await portalLogin(emp, 'demo_employee', env.DEMO_EMPLOYEE_PASSWORD, SUSP);
check('Demo 3', 'suspicious address: IP points added, step-up', r.status === 200 && r.body.next_step !== 'AUTHENTICATED' && levelOf(r.body) === 'MEDIUM' && pts(r.body, 'ip_reputation') > 0, `score ${riskOf(r.body)}, ip ${pts(r.body, 'ip_reputation')}, location ${pts(r.body, 'location')}`);
await shot(emp, 'demo3-suspicious-ip');
r = await portalLogin(emp, 'demo_employee', env.DEMO_EMPLOYEE_PASSWORD, THREAT);
check('Demo 3', 'threat address: denied, no session', r.status === 403, `score ${riskOf(r.body)}`);
await shot(emp, 'demo3-threat-ip');

// ---------------- Preparation: engineer registers a push device ----------------
const phone = await newPage('push-device');
await phone.goto(B + '/push-approval');
await phone.fill('#u', 'demo_engineer'); await phone.fill('#p', env.DEMO_ENGINEER_PASSWORD); await phone.click('text=Register device'); await sleep(1200);
check('Prep', 'push device registered', await phone.isVisible('#deviceCard'), await phone.textContent('#msg'));

// ---------------- Demo 4: excessive attempts (demo_engineer) ----------------
const eng = await newPage('engineer');
for (let i = 1; i <= 5; i++) await portalLogin(eng, 'demo_engineer', 'Wrong-Password-' + i, HQ);
r = await portalLogin(eng, 'demo_engineer', env.DEMO_ENGINEER_PASSWORD, HQ);
check('Demo 4', 'after 5 failures the frequency factor adds points', pts(r.body, 'frequency') > 0 && r.body.next_step !== 'AUTHENTICATED', `score ${riskOf(r.body)} ${levelOf(r.body)}, frequency ${pts(r.body, 'frequency')}`);
await shot(eng, 'demo4-frequency-risk');
let lockedAt = null;
for (let i = 6; i <= 15; i++) {
  r = await portalLogin(eng, 'demo_engineer', 'Wrong-Password-' + i, HQ);
  if (r.status === 429) { lockedAt = i; break; }
}
check('Demo 4', 'account locked after repeated failures (429 with retry time)', lockedAt !== null, `locked at failed attempt ${lockedAt}`);
check('Demo 4', 'portal shows the lock message', /locked|retry/i.test(await eng.textContent('#loginMsg')), await eng.textContent('#loginMsg'));
await shot(eng, 'demo4-locked');
r = await portalLogin(eng, 'demo_engineer', env.DEMO_ENGINEER_PASSWORD, HQ);
check('Demo 4', 'correct password also refused while locked', r.status === 429);
clearCounters();   // the guide says: wait 60 s, or clear the lab counters

// ---------------- Demo 6: push ----------------
r = await portalLogin(eng, 'demo_engineer', env.DEMO_ENGINEER_PASSWORD, HQ);
await eng.click('#pushBtn'); await sleep(800);
const num = ((await eng.textContent('#pushInfo')).match(/(\d{6})/) || [])[1];
check('Demo 6', 'login screen shows a 6-digit number', !!num);
await sleep(3500);
check('Demo 6', 'pending request appears on the device', (await phone.locator('.req').count()) >= 1);
await shot(phone, 'demo6-pending');
await phone.fill('.req input.code', num); await phone.click('.req button.good'); await sleep(800);
await eng.click('text=Complete approved login'); await sleep(800);
check('Demo 6', 'approved push completes sign-in', (await sessionValid(eng)) === 200);
await eng.click('text=Logout and revoke session'); await sleep(400);
r = await portalLogin(eng, 'demo_engineer', env.DEMO_ENGINEER_PASSWORD, SUSP);
for (let i = 0; i < 4; i++) { await eng.click('#pushBtn'); await sleep(500); }
t = await toastText(eng);
check('Demo 6', 'fourth pending request refused (throttle)', /too many|pending|limit|throttl/i.test(t), t.split(' | ').at(-1));
await shot(eng, 'demo6-throttled');
await sleep(63000);
await eng.click('text=Refresh status'); await sleep(800);
check('Demo 6', 'request expires after 60 s (device list empty)', (await phone.evaluate(async () => { await new Promise(r => setTimeout(r, 3500)); return document.querySelectorAll('.req').length; })) === 0);

// ---------------- Demo 7: passkey (demo_admin) ----------------
const adm = await newPage('admin', { passkey: true });
await adm.goto(B + '/infrastructure-portal');
await adm.fill('#username', 'demo_admin'); await adm.fill('#password', env.DEMO_ADMIN_PASSWORD);
await adm.click('text=Register passkey'); await sleep(1500);
check('Demo 7', 'passkey registered', /regist|success/i.test(await toastText(adm) + await adm.textContent('#activity')), (await toastText(adm)).split(' | ').at(-1));
r = await portalLogin(adm, 'demo_admin', env.DEMO_ADMIN_PASSWORD, HQ);
check('Demo 7', 'administrator always needs a factor', r.body.next_step !== 'AUTHENTICATED', `score ${riskOf(r.body)} ${levelOf(r.body)}`);
await adm.click('#passkeyBtn'); await sleep(2000);
check('Demo 7', 'passkey sign-in creates a session', (await sessionValid(adm)) === 200);
await shot(adm, 'demo7-passkey-login');
const wrong = await adm.context().newPage(); wrong.dialogs = []; wrong.on('dialog', d => { wrong.dialogs.push(d.message()); d.accept().catch(() => {}); });
await wrong.goto(B.replace('localhost', '127.0.0.1') + '/infrastructure-portal');
await wrong.fill('#username', 'demo_admin'); await wrong.fill('#password', env.DEMO_ADMIN_PASSWORD); await wrong.selectOption('#labIp', HQ);
await wrong.click('#loginBtn'); await sleep(800); await wrong.click('#passkeyBtn'); await sleep(2000);
check('Demo 7', 'wrong origin (127.0.0.1): browser refuses the passkey, no session', (await sessionValid(wrong)) === 401, (await toastText(wrong)).slice(0, 140));
await wrong.close();

// ---------------- Demo 8: session security ----------------
await emp.goto(B + '/dashboard'); await sleep(1000);
check('Demo 8', 'employee session valid, second browser session valid', (await sessionValid(emp)) === 200 && (await sessionValid(emp2)) === 200);
await emp.click('#revokeOthers'); await sleep(800);
check('Demo 8', 'revoke other sessions: second browser loses access', (await sessionValid(emp2)) === 401);
await shot(emp, 'demo8-sessions');
await emp.click('#logoutLink'); await sleep(800);
check('Demo 8', 'after logout the old session is refused', (await sessionValid(emp)) === 401);

// ---------------- Demo 9: monitoring ----------------
await adm.goto(B + '/security-monitoring'); await sleep(2500);
const kAttempts = Number((await adm.textContent('#kAttempts')).replace(/\D/g, '') || 0);
check('Demo 9', 'monitoring KPIs come from real records', kAttempts > 10, `attempts ${kAttempts}`);
check('Demo 9', 'audit log rows shown', (await adm.locator('#audit tr').count()) > 5);
check('Demo 9', 'attack simulation results shown', (await adm.locator('#simCases tr').count()) >= 30, await adm.textContent('#simRun'));
await shot(adm, 'demo9-monitoring');
await adm.locator('#simScenarios').scrollIntoViewIfNeeded(); await shot(adm, 'demo9-simulations');
const emp4 = await newPage('employee-monitoring');
await portalLogin(emp4, 'demo_employee', env.DEMO_EMPLOYEE_PASSWORD, HQ);
await emp4.click('#totpBtn'); await emp4.fill('#totpCode', await nextCode()); await emp4.click('text=Verify TOTP'); await sleep(800);
await emp4.goto(B + '/security-monitoring'); await sleep(1000);
check('Demo 9', 'employee is refused monitoring', /privileged|administrator/i.test(await emp4.textContent('#denied')));

await browser.close();
console.log('\nproblems:', problems.length ? problems : 'none');
const failed = results.filter(r => !r.ok).length;
fs.writeFileSync(`${out}/results.json`, JSON.stringify({ results, problems }, null, 2));
console.log(`${results.length - failed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
