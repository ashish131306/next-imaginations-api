// One group per point of the audit of 24 December 2026.
// Each test failed on the code as it was that day.
import test, { before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { MongoMemoryServer } from 'mongodb-memory-server-core';
import { MongoClient } from 'mongodb';
import { startApi, Browser, signUp, totp, webhook, asAdmin, newEmail, wait, until, solve, API_DIR, ADMIN } from './helpers.mjs';

const KEY = Buffer.alloc(32, 7).toString('base64'), OWNER = 'owner@example.com';
const LIVE = { BREVO_API_KEY: 'test-key', NOTIFY_EMAIL: OWNER, ENCRYPTION_KEY: KEY }; // the email service is a stand-in
let api, live; // `api` prints emails. `live` sends them through the stand-in, as the real server does.
before(async () => { [api, live] = await Promise.all([startApi(), startApi({ ...LIVE, JOBS_TICK_MS: '150' })]); });
after(async () => { await Promise.all([api.stop(), live.stop()]); });

const v = (a = api) => new Browser(a);
const enquiry = (over = {}) => ({ name: 'Asha Rao', email: newEmail('lead'), message: 'A new website please', consent: true, ...over });
const order = (a, over = {}) => v(a).post('/api/pay/order', { kind: 'custom', amount: 500, name: 'Asha Rao', email: newEmail('payer'), ...over });
const pays = (a) => a.db.collection('payments');
const daysAgo = (n) => new Date(Date.now() - n * 86400e3).toISOString().slice(0, 19).replace('T', ' ');
/** Makes every timed job due again. */
const runJobs = (a) => a.db.collection('jobs').deleteMany({});
/** Signs up on a server that really emails its codes. */
async function join(a, email = newEmail('client'), password = 'Correct-horse-9') {
  const b = v(a); await b.post('/api/auth/register', { name: 'Test User', email, password, consent: true });
  const code = await until(() => a.codeFor(email), 'no code was emailed');
  const r = await b.post('/api/auth/verify-email', { email, code }); assert.ok(r.ok, r.text);
  return { b, email, password, id: r.user.id };
}

describe('Point 2: the admin password', () => {
  test('2.1 the two old addresses are gone', async () => {
    const h = { authorization: 'Bearer ' + ADMIN };
    assert.equal((await v().get('/api/enquiries', h)).status, 404);
    assert.equal((await v().patch('/api/enquiries/' + '0'.repeat(24), { status: 'won' }, h)).status, 404);
  });
  test('2.2 the password is accepted in one place only, the sign-in page', async () => {
    assert.equal((await v().get('/api/auth/admin/stats', { authorization: 'Bearer ' + ADMIN })).status, 401);
    assert.equal((await v().get('/api/auth/admin/stats', asAdmin)).status, 200);
  });
  test('2.3 wrong passwords are blocked after ten, and the owner is told once', async () => {
    const a = await startApi(LIVE);
    try {
      const rs = await Promise.all(Array.from({ length: 200 }, () => v(a).post('/api/auth/admin/login', { password: 'guess' + Math.random() })));
      const checked = rs.filter((r) => r.status === 401).length;
      assert.ok(checked <= 10, `${checked} of 200 guesses were checked`);
      await until(() => a.mails(OWNER).some((m) => /admin password/i.test(m)), 'the owner was not told');
      await wait(200); assert.equal(a.mails(OWNER).filter((m) => /admin password/i.test(m)).length, 1);
    } finally { await a.stop(); }
  });
});

describe('Point 4: unfinished checkouts', () => {
  test('4.1 a stranger’s unpaid checkout never shows in a client’s account', async () => {
    const u = await signUp(api);
    const o = await order(api, { email: u.email, amount: 50000, note: 'Overdue balance' });
    const id = String((await pays(api).findOne({ rzp_order_id: o.orderId }))._id);
    assert.deepEqual((await u.b.get('/api/auth/me/payments')).payments, []);
    assert.equal((await u.b.get(`/api/auth/me/payments/${id}/invoice.pdf`)).status, 404);
    assert.ok((await u.b.post(`/api/auth/me/payments/${id}/rzp-order`)).status >= 400);
    await webhook(api, { order_id: o.orderId, amount: o.amount });
    assert.equal((await u.b.get('/api/auth/me/payments')).payments.length, 1, 'once it is paid, it is their receipt');
  });
  test('4.2 the owner sees it marked as unfinished, not as a bill', async () => {
    const o = await order(api), id = String((await pays(api).findOne({ rzp_order_id: o.orderId }))._id);
    const inv = (await v().post('/api/auth/admin/payments', { email: newEmail(), amount_inr: 900, status: 'pending' }, asAdmin)).id;
    const rows = (await v().get('/api/auth/admin/payments/all', asAdmin)).payments, row = (x) => rows.find((r) => r.id === x);
    assert.equal(row(id).unfinished, true); assert.ok(!row(inv).unfinished);
  });
  test('4.3 after a week it leaves the list, a late payment still counts, and a month later it is deleted', async () => {
    const old = await order(live), late = await order(live), gone = await order(live), fresh = await order(live), at = (o) => ({ rzp_order_id: o.orderId });
    for (const o of [old, late]) await pays(live).updateOne(at(o), { $set: { created_at: daysAgo(8) } });
    await pays(live).updateOne(at(gone), { $set: { created_at: daysAgo(40), status: 'abandoned' } });
    await runJobs(live);
    await until(async () => (await pays(live).findOne(at(old))).status === 'abandoned', 'a week-old checkout is still waiting');
    const listed = (await v(live).get('/api/auth/admin/payments/all', asAdmin)).payments.map((p) => p.rzp_order_id);
    assert.ok(!listed.includes(old.orderId) && listed.includes(fresh.orderId));
    await until(async () => !(await pays(live).findOne(at(gone))), 'a 40-day-old checkout was not deleted');
    await webhook(live, { order_id: late.orderId, amount: late.amount });
    assert.equal((await pays(live).findOne(at(late))).status, 'received', 'the money arrived but was not recorded');
  });
});

describe('Point 5: a script cannot use up the day’s email', () => {
  test('5.1 a form sent by a script, without the hidden check, is refused', async () => {
    for (const [url, body] of [['/api/enquiries', enquiry()], ['/api/tools/site-check', { email: newEmail(), url: 'example.com', consent: true }], ['/api/pay/order', { kind: 'custom', amount: 500, name: 'Asha', email: newEmail() }], ['/api/auth/register', { name: 'A B', email: newEmail(), password: 'Correct-horse-9', consent: true }]]) {
      const r = await v().post(url, { ...body, human: null });
      assert.equal(r.status, 400, url + ' accepted a form with no check'); assert.equal(r.code, 'human');
      assert.equal(await api.db.collection('enquiries').countDocuments({ email: body.email }), 0);
    }
  });
  test('5.2 one finished check works once, and a made-up one never does', async () => {
    const human = await solve(api); assert.ok(human, 'the server does not ask for a check');
    assert.equal((await v().post('/api/enquiries', enquiry({ human }))).status, 201);
    assert.equal((await v().post('/api/enquiries', enquiry({ human }))).status, 400);
    assert.equal((await v().post('/api/enquiries', enquiry({ human: { ...(await solve(api)), sig: 'f'.repeat(64) } }))).status, 400);
    assert.equal((await v().post('/api/enquiries', enquiry({ human: { ...(await solve(api)), bits: 0 } }))).status, 400);
  });
  test('5.3 one visitor can send only so many forms an hour', async () => {
    const a = await startApi({ LIMIT_FORMS_HOUR: '6' });
    try {
      const got = []; for (let i = 0; i < 9; i++) got.push((await v(a).post('/api/enquiries', enquiry())).status);
      assert.deepEqual(got, [201, 201, 201, 201, 201, 201, 429, 429, 429]);
    } finally { await a.stop(); }
  });
  test('5.4 part of the day’s email is kept for codes and receipts', async () => {
    const a = await startApi({ ...LIVE, MAIL_DAILY: '12', MAIL_RESERVE: '5' });
    try {
      const client = await join(a); // two emails: the code and the welcome
      for (let i = 0; i < 12; i++) await v(a).post('/api/enquiries', enquiry());
      await wait(400);
      const auto = a.allMails().filter((m) => /We have received your enquiry|New contact enquiry/.test(m)).length;
      assert.ok(auto <= 7, `${auto} automatic emails went out of a daily 12`);
      assert.equal(await a.db.collection('enquiries').countDocuments(), 12, 'every enquiry must still be saved');
      const late = newEmail('late'); await v(a).post('/api/auth/register', { name: 'A B', email: late, password: 'Correct-horse-9', consent: true }); await wait(200);
      assert.equal(a.codeFor(late), undefined, 'a flood of sign-ups could use up the emails kept for clients');
      const before = a.mails(client.email).length; await v(a).post('/api/auth/otp/request', { email: client.email }); await until(() => a.mails(client.email).length > before, 'a client could not get a sign-in code');
      assert.equal(a.mails(OWNER).filter((m) => /email limit/i.test(m)).length, 1, 'the owner should be told once');
    } finally { await a.stop(); }
  });
});

describe('Point 7: backups', () => {
  let client, u;
  const restore = (file, uri, db, key = KEY) => spawnSync(process.execPath, ['scripts/restore-backup.js', file, '--into', db], { cwd: API_DIR, encoding: 'utf8', env: { ...process.env, MONGODB_URI: uri, ENCRYPTION_KEY: key } });
  const file = path.join(os.tmpdir(), `ni-backup-${process.pid}.nibackup`);
  before(async () => {
    u = await join(live); await v(live).post('/api/enquiries', enquiry({ email: u.email, message: 'My number is 9123400099' }));
    await v(live).post('/api/auth/admin/payments', { email: u.email, amount_inr: 45000, status: 'received', method: 'upi' }, asAdmin);
    client = await MongoMemoryServer.create({ binary: { version: '7.0.14' } });
  });
  after(async () => { await client?.stop(); fs.rmSync(file, { force: true }); });
  const download = async () => { const h = { cookie: [...live.owner.jar].map((x) => x.join('=')).join('; ') }; const r = await fetch(live.base + '/api/auth/admin/backup', { headers: h }); assert.equal(r.status, 200, 'no backup to download'); return Buffer.from(await r.arrayBuffer()); };
  test('7.1 the owner can download one, nobody else can, and it cannot be read without the key', async () => {
    assert.equal((await v(live).get('/api/auth/admin/backup')).status, 401);
    const buf = await download(); fs.writeFileSync(file, buf);
    for (const secret of [u.email, 'Test User', '9123400099']) assert.ok(!buf.includes(secret));
  });
  test('7.2 a restore brings every record back exactly', async () => {
    const uri = client.getUri(), r = restore(file, uri, 'restored'); assert.equal(r.status, 0, r.stdout + r.stderr);
    const c = await new MongoClient(uri).connect(), db = c.db('restored');
    try {
      for (const name of ['users', 'enquiries', 'payments', 'orders', 'tickets', 'credits']) {
        const want = await live.db.collection(name).find().sort({ _id: 1 }).toArray(), got = await db.collection(name).find().sort({ _id: 1 }).toArray();
        assert.deepEqual(got.map((d) => d._id), want.map((d) => d._id).filter((id) => got.some((g) => g._id.equals(id)) || name === 'users'), name);
      }
      assert.deepEqual(await db.collection('users').findOne({ email: u.email }), await live.db.collection('users').findOne({ email: u.email }));
      assert.equal((await db.collection('payments').findOne({ email: u.email })).amount_inr, 45000);
      assert.equal(await db.collection('sessions').countDocuments(), 0, 'sign-ins are not part of a backup');
    } finally { await c.close(); }
  });
  test('7.3 it refuses to write over existing data, or to open with the wrong key', async () => {
    const again = restore(file, client.getUri(), 'restored'); assert.notEqual(again.status, 0); assert.match(again.stdout + again.stderr, /already has data/);
    const wrong = restore(file, client.getUri(), 'other', Buffer.alloc(32, 9).toString('base64')); assert.notEqual(wrong.status, 0); assert.match(wrong.stdout + wrong.stderr, /key/i);
  });
  test('7.4 a copy goes to the owner by itself, and only when something has changed', async () => {
    const sent = () => live.mails(OWNER).filter((m) => /subject: Backup/.test(m)).length;
    await runJobs(live); await until(() => sent() > 0, 'no backup was sent'); await wait(600);
    const n = sent(); await runJobs(live); await wait(900); assert.equal(sent(), n, 'the same backup was sent twice');
    await v(live).post('/api/enquiries', enquiry()); await runJobs(live); await until(() => sent() > n, 'a new enquiry was not backed up');
  });
});

describe('Point 9: the admin sign-in', () => {
  test('9.1 a new password ends every old sign-in', async () => {
    const a = await startApi(LIVE); let b;
    try {
      assert.equal((await a.owner.get('/api/auth/admin/stats')).status, 200);
      b = await startApi({ ...LIVE, ADMIN_TOKEN: 'a-completely-new-password-0987654321' }, a);
      const old = new Browser(b); old.jar = new Map(a.owner.jar);
      assert.equal((await old.get('/api/auth/admin/stats')).status, 401, 'the old sign-in still opens client data');
      assert.equal((await b.owner.get('/api/auth/admin/stats')).status, 200);
    } finally { await b?.stop(); await a.stop(); }
  });
  test('9.2 with an authenticator on, the password alone does not sign in', async () => {
    const a = await startApi(LIVE); let c;
    try {
      const login = (o) => { const b = v(a); return b.post('/api/auth/admin/login', { password: ADMIN, ...o }).then(async (r) => ({ ...r, inside: (await b.get('/api/auth/admin/stats')).status === 200 })); };
      assert.equal((await a.owner.post('/api/auth/admin/totp/setup', { password: 'wrong' })).status, 401);
      const s = await a.owner.post('/api/auth/admin/totp/setup', { password: ADMIN }); assert.ok(s.secret, s.text);
      assert.equal((await login({})).inside, true, 'half-finished set-up must not lock the owner out');
      const on = await a.owner.post('/api/auth/admin/totp/enable', { code: totp(s.secret, -1) }); assert.equal(on.recovery.length, 8, on.text);
      const half = await login({}); assert.equal(half.next, 'code'); assert.equal(half.inside, false, 'signed in without the second step');
      assert.equal((await login({ code: '000000' })).inside, false);
      const code = totp(s.secret); assert.equal((await login({ code })).inside, true);
      assert.equal((await login({ code })).inside, false, 'the same code worked twice');
      assert.equal((await login({ code: on.recovery[0] })).inside, true, 'a recovery code should work'); assert.equal((await login({ code: on.recovery[0] })).inside, false, 'but only once');
      const doc = JSON.stringify(await a.db.collection('settings').find().toArray()); assert.ok(!doc.includes(s.secret) && !doc.includes(on.recovery[1]), 'stored readable');
      c = await startApi({ ...LIVE, ADMIN_AUTHENTICATOR: 'off' }, a); // the way back in when the phone and the recovery codes are both lost
      assert.equal((await c.owner.get('/api/auth/admin/stats')).status, 200);
    } finally { await c?.stop(); await a.stop(); }
  });
  test('9.3 the owner can end every admin sign-in at once', async () => {
    const other = v(); await other.post('/api/auth/admin/login', { password: ADMIN });
    assert.ok((await other.post('/api/auth/admin/sign-out-everywhere')).ok);
    assert.equal((await api.owner.get('/api/auth/admin/stats')).status, 401);
    assert.equal((await other.get('/api/auth/admin/stats')).status, 200, 'the browser that asked stays signed in');
    await api.owner.post('/api/auth/admin/login', { password: ADMIN });
  });
});

describe('Point 10: nobody can find out who has an account', () => {
  const timed = async (fn) => { const t = performance.now(); const r = await fn(); return { r, ms: performance.now() - t }; };
  test('10.1 asking for a code: same answer, same time', async () => {
    const u = await join(live); live.mock({ mailDelay: 500 });
    try {
      const known = await timed(() => v(live).post('/api/auth/otp/request', { email: u.email })), unknown = await timed(() => v(live).post('/api/auth/otp/request', { email: newEmail() }));
      assert.equal(known.r.text, unknown.r.text); assert.equal(known.r.status, unknown.r.status);
      assert.ok(Math.abs(known.ms - unknown.ms) < 120, `known ${known.ms.toFixed()} ms, unknown ${unknown.ms.toFixed()} ms`);
      await until(() => live.codeFor(u.email), 'the code never arrived');
    } finally { live.mock({ mailDelay: 0 }); }
  });
  test('10.2 signing up with an address that has an account: same answer, same time, and nothing changes', async () => {
    const u = await join(live), reg = (email) => v(live).post('/api/auth/register', { name: 'Somebody', email, password: 'Another-pw-77', consent: true });
    live.mock({ mailDelay: 500 });
    try {
      await reg(newEmail()); const known = await timed(() => reg(u.email)), unknown = await timed(() => reg(newEmail()));
      assert.equal(known.r.status, unknown.r.status, `known ${known.r.status}, unknown ${unknown.r.status}`); assert.equal(known.r.text, unknown.r.text);
      assert.ok(Math.abs(known.ms - unknown.ms) < 150, `known ${known.ms.toFixed()} ms, unknown ${unknown.ms.toFixed()} ms`);
    } finally { live.mock({ mailDelay: 0 }); }
    await until(() => live.mails(u.email).some((m) => /already have an account/i.test(m)), 'the real owner was not told');
    assert.ok((await v(live).post('/api/auth/login', { email: u.email, password: u.password })).ok, 'their password was changed');
  });
  test('10.3 a wrong code gets the same answer for both, however often it is tried', async () => {
    const u = await join(live), tries = async (email) => { const b = v(live), out = []; await b.post('/api/auth/otp/request', { email }); for (let i = 0; i < 7; i++) out.push((await b.post('/api/auth/otp/verify', { email, code: 'x' + i })).text); return out; };
    const nobody = newEmail(); assert.deepEqual(await tries(u.email), await tries(nobody));
    const ask = async (email) => { const out = []; for (let i = 0; i < 10; i++) out.push((await v(live).post('/api/auth/otp/request', { email })).status); return out; };
    assert.deepEqual(await ask(u.email), await ask(nobody));
  });
  test('10.4 somebody else’s sign-up form cannot choose the password of the real owner’s account', async () => {
    const email = newEmail('real'), form = (password) => ({ name: 'N', email, password, consent: true }), real = v(live), attacker = v(live);
    await real.post('/api/auth/register', form('Real-owner-pw-1')); const mine = await until(() => live.codeFor(email));
    await attacker.post('/api/auth/register', form('Attacker-pw-1')); const theirs = await until(() => { const c = live.codeFor(email); return c !== mine && c; });
    assert.ok(!(await real.post('/api/auth/verify-email', { email, code: theirs })).ok, 'the attacker’s code was accepted in the real owner’s browser');
    assert.ok((await real.post('/api/auth/verify-email', { email, code: mine })).ok);
    assert.ok(!(await v(live).post('/api/auth/login', { email, password: 'Attacker-pw-1' })).ok, 'the attacker can sign in');
    assert.ok((await v(live).post('/api/auth/login', { email, password: 'Real-owner-pw-1' })).ok);
  });
  test('10.5 a person who closed the page before typing the code can carry on by signing in', async () => {
    const email = newEmail('later'), password = 'Correct-horse-9'; await v(live).post('/api/auth/register', { name: 'Later', email, password, consent: true });
    const first = await until(() => live.codeFor(email)), b = v(live), r = await b.post('/api/auth/login', { email, password }); assert.equal(r.next, 'verify', r.text);
    const code = await until(() => { const c = live.codeFor(email); return c !== first && c; });
    assert.ok((await b.post('/api/auth/verify-email', { email, code })).ok); assert.equal(await b.signedIn(), true);
  });
});

describe('Point 11: clients hear about changes to their security', () => {
  test('11.1 an email follows each change', async () => {
    const u = await join(live), told = (re) => until(() => live.mails(u.email).some((m) => re.test(m)), 'no email: ' + re);
    assert.ok((await u.b.post('/api/auth/me/password', { current: u.password, next: 'Brand-new-pw-7' })).ok); await told(/password was changed/i);
    const s = await u.b.post('/api/auth/me/totp/setup'); assert.ok((await u.b.post('/api/auth/me/totp/enable', { code: totp(s.secret, -1) })).ok); await told(/authenticator app was turned on/i);
    assert.ok((await u.b.post('/api/auth/me/totp/disable', { password: 'Brand-new-pw-7' })).ok); await told(/authenticator app was turned off/i);
    for (const [enable, re] of [[true, /two-step sign-in was turned on/i], [false, /two-step sign-in was turned off/i]]) {
      const n = live.mails(u.email).length; await u.b.post('/api/auth/me/mfa/request'); await until(() => live.mails(u.email).length > n);
      const r = await u.b.post('/api/auth/me/mfa', { enable, code: live.codeFor(u.email), password: 'Brand-new-pw-7' }); assert.ok(r.ok, r.text); await told(re);
    }
  });
});

describe('Point 12: limits count the real visitor', () => {
  test('12.1 on Render, each visitor has their own limit, and cannot pretend to be another', async () => {
    const a = await startApi({ RENDER: 'true', RATE_LIMIT_AUTH: '3' });
    try {
      const from = (ip, extra = {}) => v(a).post('/api/auth/login', { email: 'x@example.com', password: 'y' }, { 'x-forwarded-for': `${ip}, 172.68.1.1, 10.2.3.4`, 'cf-connecting-ip': ip, ...extra }).then((r) => r.status);
      for (let i = 0; i < 4; i++) await from('203.0.113.7');
      assert.equal(await from('203.0.113.7'), 429); assert.notEqual(await from('198.51.100.9'), 429, 'two visitors shared one limit');
      for (let i = 0; i < 4; i++) await from('2001:db8:1:2::' + i); assert.equal(await from('2001:db8:1:2:ffff::9'), 429, 'one home network counts as one visitor');
      assert.equal((await v(a).get('/api/ip', { 'cf-connecting-ip': '203.0.113.7' })).ip, '203.0.113.7');
    } finally { await a.stop(); }
  });
  test('12.2 away from Render, that header is ignored, because anyone could type it', async () => {
    assert.notEqual((await v().get('/api/ip', { 'cf-connecting-ip': '203.0.113.7' })).ip, '203.0.113.7'); assert.equal((await v().get('/api/ip')).status, 200);
  });
});

describe('Point 13: failed emails', () => {
  test('13.1 they are kept, listed, tried again, and delivered once', async () => {
    const a = await startApi({ ...LIVE, JOBS_TICK_MS: '150', MAIL_RETRY_S: '1' });
    try {
      a.mock({ mail: 'down' }); const e = enquiry();
      assert.equal((await v(a).post('/api/enquiries', e)).status, 201);
      const list = await until(async () => { const f = (await v(a).get('/api/auth/admin/system', asAdmin)).mail?.failed; return f?.length === 2 && f; }, 'the dashboard shows nothing');
      assert.ok(list.some((m) => m.to === OWNER && /New contact enquiry/.test(m.subject) && m.error));
      const raw = JSON.stringify(await a.db.collection('outbox').find().toArray()); assert.ok(!raw.includes(e.email) && !raw.includes('Asha'), 'stored readable');
      a.mock({ mail: 'up' });
      await until(() => a.mails(OWNER).some((m) => m.includes(e.email)), 'it was not sent again'); await until(() => a.mails(e.email).length === 1);
      await wait(1500); assert.equal(a.mails(e.email).length, 1, 'sent more than once');
      assert.equal((await v(a).get('/api/auth/admin/system', asAdmin)).mail.failed.length, 0);
    } finally { await a.stop(); }
  });
  test('13.2 a visitor is told when email is down, whether or not they have an account', async () => {
    const a = await startApi(LIVE);
    try {
      const u = await join(a); await until(() => a.mails(u.email).some((m) => /Welcome/.test(m))); await wait(100); a.mock({ mail: 'down' }); await v(a).post('/api/auth/otp/request', { email: u.email }); await wait(200);
      const known = await v(a).post('/api/auth/otp/request', { email: u.email }), unknown = await v(a).post('/api/auth/otp/request', { email: newEmail() });
      assert.equal(known.text, unknown.text); assert.match(known.warning || '', /trouble sending email/i);
      assert.match((await v(a).post('/api/auth/register', { name: 'A B', email: newEmail(), password: 'Correct-horse-9', consent: true })).warning || '', /trouble sending email/i);
      assert.equal(await a.db.collection('outbox').countDocuments({ kind: 'code' , payload: { $ne: null } }), 0, 'an expired code must never be sent later');
    } finally { await a.stop(); }
  });
  test('13.3 the owner can send one again, or remove it', async () => {
    const a = await startApi(LIVE);
    try {
      a.mock({ mail: 'down' }); const e = enquiry(); await v(a).post('/api/enquiries', e);
      const get = async () => (await v(a).get('/api/auth/admin/system', asAdmin)).mail.failed, list = await until(async () => { const l = await get(); return l.length === 2 && l; });
      const id = (to) => list.find((m) => m.to === to).id;
      assert.equal((await v(a).post(`/api/auth/admin/mail/${id(OWNER)}/retry`, {}, asAdmin)).ok, false, 'still down, so say so');
      a.mock({ mail: 'up' }); assert.equal((await v(a).post(`/api/auth/admin/mail/${id(OWNER)}/retry`, {}, asAdmin)).ok, true); assert.ok(a.mails(OWNER).some((m) => m.includes(e.email)));
      assert.equal((await v(a).post(`/api/auth/admin/mail/${id(e.email)}/remove`, {}, asAdmin)).ok, true); assert.equal((await get()).length, 0); assert.equal(a.mails(e.email).length, 0);
    } finally { await a.stop(); }
  });
});

describe('Point 15: refunds and unknown payments', () => {
  const paid = async (a, amount = 900) => { const email = newEmail('refund'), o = await order(a, { amount, email }), payment_id = 'pay_r' + Math.random().toString(36).slice(2); await webhook(a, { order_id: o.orderId, amount: o.amount, payment_id }); return { email, payment_id, order_id: o.orderId, amount: o.amount }; };
  const total = async (a) => (await v(a).get('/api/auth/admin/stats', asAdmin)).stats.revenue;
  const refundMail = (a, email) => a.mails(email).filter((m) => /We have sent your refund/.test(m)).length;
  test('15.1 a full refund made in Razorpay is recorded, taken off the total, and emailed once', async () => {
    const p = await paid(live), before = await total(live);
    for (let i = 0; i < 3; i++) assert.equal((await webhook(live, { ...p, event: 'refund.processed', refunded: p.amount })).status, 200);
    assert.equal((await pays(live).findOne({ rzp_order_id: p.order_id })).status, 'refunded'); assert.equal(await total(live), before - 900);
    await until(() => refundMail(live, p.email)); await wait(200); assert.equal(refundMail(live, p.email), 1);
  });
  test('15.2 a part refund keeps the payment and takes off only that part', async () => {
    const p = await paid(live), before = await total(live); await webhook(live, { ...p, event: 'refund.processed', refunded: 30000 });
    const d = await pays(live).findOne({ rzp_order_id: p.order_id }); assert.equal(d.status, 'received'); assert.equal(d.refunded_inr, 300); assert.equal(await total(live), before - 300);
    await until(() => live.mails(p.email).some((m) => /₹300/.test(m) && /refund/i.test(m)), 'the client was not told');
  });
  test('15.3 money for an unknown order is reported to the owner, once', async () => {
    const about = (id) => live.mails(OWNER).filter((m) => m.includes(id)).length;
    for (let i = 0; i < 3; i++) await webhook(live, { order_id: 'order_unknown1', payment_id: 'pay_unknown1', amount: 250000 });
    await until(() => about('pay_unknown1'), 'the owner was not told'); await wait(200); assert.equal(about('pay_unknown1'), 1);
  });
  test('15.4 with no message from Razorpay at all, the server finds payments and refunds by asking', async () => {
    const o = await order(live, { amount: 700 }), p = await paid(live), t = Math.floor(Date.now() / 1000) - 60;
    live.mock({ payments: [
      { id: 'pay_found1', order_id: o.orderId, amount: 70000, currency: 'INR', status: 'captured', amount_refunded: 0, created_at: t },
      { id: p.payment_id, order_id: p.order_id, amount: p.amount, currency: 'INR', status: 'refunded', amount_refunded: p.amount, created_at: t },
      { id: 'pay_unknown2', order_id: null, amount: 12300, currency: 'INR', status: 'captured', amount_refunded: 0, created_at: t }] });
    await runJobs(live);
    await until(async () => (await pays(live).findOne({ rzp_order_id: o.orderId })).status === 'received', 'a paid order is still waiting');
    await until(async () => (await pays(live).findOne({ rzp_order_id: p.order_id })).status === 'refunded', 'a refund was missed');
    const about = () => live.mails(OWNER).filter((m) => m.includes('pay_unknown2')).length; await until(about, 'the unknown payment was not reported');
    await runJobs(live); await wait(700); assert.equal(about(), 1, 'reported twice'); live.mock({ payments: [] });
  });
});

describe('Point 18: the owner is told when something breaks', () => {
  test('18.1 one email for the same fault, with no client details in it', async () => {
    const a = await startApi({ ...LIVE, JOBS_TICK_MS: '150' });
    try {
      await a.db.collection('subscribers').drop().catch(() => {}); await a.db.createCollection('subscribers', { viewOn: 'users' }); // a view cannot be written to, so the request fails
      for (let i = 0; i < 4; i++) assert.equal((await v(a).post('/api/newsletter/unsubscribe', { email: 'private.person@example.com' })).status, 500);
      const m = await until(() => a.mails(OWNER).find((x) => /website server/i.test(x)), 'the owner was not told'); assert.match(m, /newsletter\/unsubscribe/); assert.ok(!m.includes('private.person'));
      await wait(300); assert.equal(a.mails(OWNER).filter((x) => /website server/i.test(x)).length, 1);
      assert.ok((await v(a).get('/api/auth/admin/system', asAdmin)).errors.some((e) => e.n === 4 && /unsubscribe/.test(e.where)));
    } finally { await a.stop(); }
  });
});

describe('Points 20 to 22: receipts and invoices', () => {
  const invoice = async (a, email, over = {}) => (await v(a).post('/api/auth/admin/payments', { email, amount_inr: 45000, status: 'pending', ...over }, asAdmin)).id;
  const pdfOf = async (a, u, id) => { const r = await fetch(`${a.base}/api/auth/me/payments/${id}/invoice.pdf`, { headers: { cookie: [...u.b.jar].map((x) => x.join('=')).join('; ') } }); const f = path.join(os.tmpdir(), `ni-${id}.pdf`); fs.writeFileSync(f, Buffer.from(await r.arrayBuffer())); const t = spawnSync('pdftotext', ['-layout', f, '-'], { encoding: 'utf8' }), fonts = spawnSync('pdffonts', [f], { encoding: 'utf8' }); fs.rmSync(f); assert.equal(t.status, 0, 'pdftotext is needed for this test'); return { text: t.stdout, fonts: fonts.stdout }; };
  test('20.1 Hindi and Punjabi names are printed in letters, not symbols', async () => {
    for (const [name, font] of [['सुनीता शर्मा', /Devanagari/], ['ਗੁਰਪ੍ਰੀਤ ਕੌਰ', /MuktaMahee/]]) {
      const u = await signUp(api); await u.b.patch('/api/auth/me', { name }); const p = await pdfOf(api, u, await invoice(api, u.email));
      assert.match(p.fonts, font, 'no font for this script'); assert.ok(name.split(' ').some((w) => p.text.replace(/\s/g, '').includes(w.slice(0, 2))), p.text.slice(0, 400));
    }
  });
  test('20.2 a name in any other script never prints as symbols', async () => {
    const u = await signUp(api); await u.b.patch('/api/auth/me', { name: '山田太郎' }); const p = await pdfOf(api, u, await invoice(api, u.email)); assert.match(p.text, /Client/); assert.ok(p.text.includes(u.email));
  });
  test('21.1 a payment at 1:40 am on 1 April is dated 1 April', async () => {
    const u = await signUp(api), id = await invoice(api, u.email, { status: 'received', method: 'upi' });
    await pays(api).updateOne({ email: u.email }, { $set: { paid_at: '2026-03-31 20:10:00' } });
    const { text } = await pdfOf(api, u, id); assert.match(text, /1 April 2026/); assert.doesNotMatch(text, /2026-03-31/);
  });
  test('22.1 an unpaid invoice shows when it is due, in the PDF, the email and the account', async () => {
    const u = await signUp(api), id = await invoice(api, u.email), due = new Date(Date.now() + 5.5 * 3600e3 + 7 * 86400e3), say = `${due.getUTCDate()} ${due.toLocaleString('en-GB', { month: 'long', timeZone: 'UTC' })} ${due.getUTCFullYear()}`;
    assert.match((await pdfOf(api, u, id)).text, new RegExp('Pay by\\s*:?\\s*' + say)); await until(() => api.mails(u.email).some((m) => /subject: Invoice/.test(m) && m.includes('by ' + say)), 'the email shows no due date');
    const p = (await u.b.get('/api/auth/me/payments')).payments[0]; assert.equal(p.due_on, due.toISOString().slice(0, 10)); assert.equal(p.overdue, false);
  });
  test('22.2 the owner can send a polite reminder, once a day, for an unpaid invoice only', async () => {
    const u = await signUp(api), id = await invoice(api, u.email), send = (x = id) => v().post(`/api/auth/admin/payments/${x}/remind`, {}, asAdmin); await pays(api).updateOne({ email: u.email }, { $set: { due_on: '2026-01-05' } });
    assert.equal((await u.b.get('/api/auth/me/payments')).payments[0].overdue, true); assert.ok((await send()).ok);
    const m = await until(() => api.mails(u.email).find((x) => /subject: Reminder/.test(x)), 'no reminder'); assert.match(m, /5 January 2026/); assert.match(m, /already paid/i);
    assert.equal((await send()).status, 400, 'a second reminder on the same day'); assert.equal((await send(await invoice(api, u.email, { status: 'received', method: 'upi' }))).status, 400); assert.equal((await send(String((await pays(api).findOne({ rzp_order_id: (await order(api)).orderId }))._id))).status, 400, 'an unfinished checkout is not a bill');
  });
  test('22.3 the owner hears about an overdue invoice, once', async () => {
    const email = newEmail('late'); await invoice(live, email); await pays(live).updateOne({ email }, { $set: { due_on: '2026-01-05' } });
    const about = () => live.mails(OWNER).filter((m) => /overdue/i.test(m) && m.includes(email)).length; await runJobs(live); await until(about, 'the owner was not told'); await runJobs(live); await wait(700); assert.equal(about(), 1);
  });
});

describe('Point 23: the code keeps the promises in the privacy policy', () => {
  test('23.1 an enquiry older than 24 months is deleted, a newer one stays', async () => {
    const c = live.db.collection('enquiries'), months = (n) => { const d = new Date(); d.setMonth(d.getMonth() - n); return d; };
    await c.insertMany([{ name: 'Old', email: 'old@example.com', created_at: months(25) }, { name: 'Newer', email: 'newer@example.com', created_at: months(23) }]);
    await runJobs(live); await until(async () => !(await c.findOne({ email: 'old@example.com' })), 'still stored after 25 months'); assert.ok(await c.findOne({ email: 'newer@example.com' }));
  });
  test('23.2 the data download holds everything we keep about the client', async () => {
    const u = await signUp(api); const t = await u.b.post('/api/auth/me/tickets', { subject: 'Printer', body: 'It does not print' }); await v().post(`/api/auth/admin/tickets/${t.id}/reply`, { body: 'We will look' }, asAdmin);
    await v().post('/api/auth/admin/credits', { email: u.email, amount_inr: 700, reason: 'Thanks' }, asAdmin); await v().post('/api/enquiries', enquiry({ email: u.email }));
    const x = await u.b.get('/api/auth/me/export'); assert.equal(x.supportRequests?.[0].messages.length, 2, 'support messages are missing'); assert.equal(x.credits?.[0].amount_inr, 700); assert.ok(x.signIns?.length >= 1); assert.ok(x.consent?.version && x.consent?.givenAt);
    assert.ok(x.enquiries[0].consent_version); assert.ok(!JSON.stringify(x).includes('token_hash') && !JSON.stringify(x).includes('password_hash'));
  });
  test('23.3 newsletter sign-up is closed, as the policy says, and leaving still works', async () => {
    const email = newEmail(); assert.equal((await v().post('/api/newsletter', { email })).status, 410); assert.equal(await api.db.collection('subscribers').countDocuments({ email }), 0); assert.equal(api.mails(email).length, 0);
    await api.db.collection('subscribers').insertOne({ email }); assert.equal((await v().post('/api/newsletter/unsubscribe', { email })).status, 200); assert.equal(await api.db.collection('subscribers').countDocuments({ email }), 0);
  });
  test('23.4 a sign-in code is deleted as soon as it is used', async () => {
    const u = await signUp(api), b = v(), o = await b.post('/api/auth/otp/request', { email: u.email }); await b.post('/api/auth/otp/verify', { email: u.email, code: o.devOtp }); assert.equal(await api.db.collection('otps').countDocuments({ email: u.email }), 0);
  });
});

describe('Point 24: consent', () => {
  test('24.1 a form without consent is refused and not stored', async () => {
    for (const consent of [false, undefined, 'yes']) { const e = enquiry({ consent }); assert.equal((await v().post('/api/enquiries', e)).status, 400); assert.equal(await api.db.collection('enquiries').countDocuments({ email: e.email }), 0); assert.equal((await v().post('/api/tools/site-check', { email: newEmail(), url: 'example.com', consent })).status, 400); }
  });
  test('24.2 when and to what a person agreed is stored', async () => {
    const e = enquiry(); await v().post('/api/enquiries', e); const d = await api.db.collection('enquiries').findOne({ email: e.email }); assert.match(d.consent_version || '', /^\d{4}-\d{2}-\d{2}$/); assert.ok(d.consent_at instanceof Date && Date.now() - d.consent_at < 60000);
  });
});

describe('Point 28: page counts', () => {
  test('28.1 every public page is counted, and nothing else', async () => {
    for (const p of ['/pay', '/refunds', '/samples', '/unsubscribe', '/profile', '/made-up-page']) await v().post('/api/pv', { p });
    assert.deepEqual((await api.db.collection('pageviews').find({ path: { $in: ['/pay', '/refunds', '/samples', '/unsubscribe', '/made-up-page'] } }).toArray()).map((x) => x.path).sort(), ['/pay', '/refunds', '/samples', '/unsubscribe']);
  });
});

describe('Point 29: the dashboard', () => {
  test('29.1 newsletter addresses can be read by the owner only', async () => {
    const email = newEmail('news'); await api.db.collection('subscribers').insertOne({ email, created_at: new Date() }); assert.equal((await v().get('/api/auth/admin/subscribers')).status, 401);
    assert.ok((await v().get('/api/auth/admin/subscribers', asAdmin)).subscribers?.some((x) => x.email === email && x.created_at));
  });
  test('29.2 a project can be corrected, without emailing the client', async () => {
    const u = await signUp(api), id = (await v().post('/api/auth/admin/orders', { email: u.email, title: 'Clinc site', amount_inr: 4499, status: 'active' }, asAdmin)).id; await wait(200); const n = api.mails(u.email).length, edit = (b) => v().patch('/api/auth/admin/orders/' + id, b, asAdmin);
    assert.equal((await edit({ title: 'Clinic site', amount_inr: 44999, service: 'Website', notes: 'Two languages' })).status, 200); const o = (await u.b.get('/api/auth/me/orders')).orders[0];
    assert.deepEqual([o.title, o.amount_inr, o.service, o.notes, o.status], ['Clinic site', 44999, 'Website', 'Two languages', 'active']); assert.equal((await edit({ amount_inr: -5 })).status, 400); assert.equal((await edit({ title: ' ' })).status, 400); assert.equal((await edit({ user_id: 'x', status: 'nonsense' })).status, 400);
    await wait(200); assert.equal(api.mails(u.email).length, n); assert.equal((await v().patch('/api/auth/admin/orders/' + '0'.repeat(24), { title: 'x' }, asAdmin)).status, 404);
  });
  test('29.3 older records can be reached page by page', async () => {
    const a = await startApi();
    try {
      await a.db.collection('enquiries').insertMany(Array.from({ length: 450 }, (_, i) => ({ name: 'N' + i, email: `n${i}@example.com`, status: 'new', created_at: new Date(Date.now() - i * 1000) })));
      await pays(a).insertMany(Array.from({ length: 450 }, (_, i) => ({ email: `p${i}@example.com`, amount_inr: i, status: 'received', created_at: daysAgo(1) })));
      for (const [url, key] of [['/api/auth/admin/leads', 'leads'], ['/api/auth/admin/payments/all', 'payments']]) {
        const seen = new Set(); let next = '', pages = 0, total;
        do { const r = await v(a).get(url + (next ? '?before=' + encodeURIComponent(next) : ''), asAdmin); r[key].forEach((x) => seen.add(x.email)); next = r.next; total = r.total; pages++; } while (next && pages < 20);
        assert.equal(seen.size, 450, `${key}: only ${seen.size} of 450 can be reached`); assert.ok(pages >= 2 && pages < 20); assert.equal(total, 450);
      }
    } finally { await a.stop(); }
  });
});

describe('Point 30: sign-in cookies', () => {
  test('30.1 they stay on the server’s own address, and the old ones are removed', async () => {
    const a = await startApi({ ...LIVE, NODE_ENV: 'production' });
    try {
      const u = await join(a), adm = await v(a).post('/api/auth/admin/login', { password: ADMIN }), log = await v(a).post('/api/auth/login', { email: u.email, password: u.password });
      for (const [r, name] of [[log, 'ni_session'], [adm, 'ni_admin']]) {
        const set = r.headers.getSetCookie(), now = set.find((c) => c.startsWith(`__Host-${name}=`)); assert.ok(now, set.join('\n'));
        assert.doesNotMatch(now, /Domain=/i); for (const w of ['HttpOnly', 'Secure', 'SameSite=Lax', 'Path=/']) assert.ok(now.includes(w), w);
        assert.ok(set.some((c) => c.startsWith(`${name}=;`) && /Domain=\.nextimaginations\.com/.test(c) && /Max-Age=0/.test(c)), 'the old wide cookie is still there');
      }
      const visit = await v(a).get('/api/auth/me', { cookie: 'ni_session=abc; ni_admin=def' }); for (const n of ['ni_session', 'ni_admin']) assert.ok(visit.headers.getSetCookie().some((c) => c.startsWith(n + '=;') && /Domain=\.nextimaginations\.com/.test(c)), n + ' is not cleared on a visit');
      await a.db.collection('sessions').updateMany({}, { $unset: { v: '' } }); assert.equal(await u.b.signedIn(), false, 'a sign-in from before the change still works');
      const old = v(a); old.jar.set('ni_session', [...u.b.jar.values()][0]); assert.equal(await old.signedIn(), false, 'the old cookie name still works');
    } finally { await a.stop(); }
  });
});

describe('Point 31: old features', () => {
  test('31.1 the “spots left” counter, the discount codes and the second status list are gone', async () => {
    assert.equal((await v().get('/api/spots')).status, 404); const cfg = await v().get('/api/pay/config'); assert.ok(!('coupons' in cfg), 'discount codes are still announced');
    const o = await order(api, { coupon: 'NEWUSER5' }); assert.equal(o.amount, 50000); assert.ok(!('coupon' in o));
    const code = ['server.js', 'auth.js', 'account-db.js', 'db.js', 'settle.js', 'README.md', 'render.yaml'].map((f) => fs.readFileSync(path.join(API_DIR, f), 'utf8')).join('\n'); assert.doesNotMatch(code, /coupon|SPOTS_LEFT|in-progress/i); assert.doesNotMatch(code, /GET\s*\|\s*`\/api\/enquiries`/);
  });
});

describe('Point 32: passwords, crashes and the health check', () => {
  test('32.1 a password from a known leak is refused, and only part of its fingerprint leaves the server', async () => {
    api.mock({ leaked: ['Sunshine-2024'] }); const reg = (password) => v().post('/api/auth/register', { name: 'A B', email: newEmail(), password, consent: true }); const r = await reg('Sunshine-2024'); assert.equal(r.status, 400); assert.match(r.error, /leak/i);
    assert.equal((await reg('Not-in-any-leak-91')).ok, true); const u = await signUp(api); assert.equal((await u.b.post('/api/auth/me/password', { current: u.password, next: 'Sunshine-2024' })).status, 400);
    api.mock({ leakList: 'down' }); assert.equal((await reg('Sunshine-2024')).ok, true, 'sign-up must still work when the list cannot be reached'); api.mock({ leakList: 'up', leaked: [] });
  });
  test('32.2 after an unexpected crash the server stops, so Render starts a clean one', async () => {
    const a = await startApi(LIVE); a.mock({ crash: true });
    try { await until(() => a.child.exitCode !== null, 'it kept running after a crash'); assert.notEqual(a.child.exitCode, 0); assert.match(a.log(), /test crash/); } finally { await a.stop(); }
  });
  test('32.3 the health check asks the database a question that costs nothing', async () => {
    await api.db.command({ profile: 2 }); assert.equal((await v().get('/api/health')).status, 200); await api.db.command({ profile: 0 }); assert.equal(await api.db.collection('system.profile').countDocuments({ ns: 'test.enquiries' }), 0, 'it counted every enquiry');
  });
});
