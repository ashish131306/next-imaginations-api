import test, { before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { lookup } from 'node:dns/promises';
import { startApi, Browser, signUp, withAuthenticator, totp, receipt, webhook, asAdmin, newEmail, wait, SITE, ADMIN } from './helpers.mjs';

let api;
before(async () => { api = await startApi(); });
after(async () => { await api.stop(); });

async function pendingInvoice(u, amount) {
  const r = await new Browser(api).post('/api/auth/admin/payments', { email: u.email, amount_inr: amount, status: 'pending' }, asAdmin);
  assert.ok(r.ok, r.text); return r.id;
}
const statusOf = async (u, id) => (await u.b.get('/api/auth/me/payments')).payments.find((p) => p.id === id).status;
const publicOrder = (over = {}) => new Browser(api).post('/api/pay/order', { kind: 'custom', amount: 100, name: 'Asha Rao', email: newEmail('payer'), note: 'hello', ...over });
const leadsFor = (email) => api.db.collection('enquiries').countDocuments({ email });

describe('Payments', () => {
  test('P1 a ₹100 payment cannot be used to mark a ₹1,00,000 invoice as paid', async () => {
    const u = await signUp(api); const inv = await pendingInvoice(u, 100000);
    await u.b.post(`/api/auth/me/payments/${inv}/rzp-order`);
    const cheap = await publicOrder();
    const r = await u.b.post(`/api/auth/me/payments/${inv}/rzp-verify`, receipt(cheap.orderId));
    assert.equal(await statusOf(u, inv), 'pending', 'the ₹1,00,000 invoice was marked paid with a ₹100 payment');
    assert.equal(r.status, 400);
  });
  test('P2 one payment cannot settle two invoices', async () => {
    const u = await signUp(api); const a = await pendingInvoice(u, 5000), b = await pendingInvoice(u, 5000);
    const o = await u.b.post(`/api/auth/me/payments/${a}/rzp-order`); const rc = receipt(o.orderId);
    assert.ok((await u.b.post(`/api/auth/me/payments/${a}/rzp-verify`, rc)).ok);
    await u.b.post(`/api/auth/me/payments/${b}/rzp-verify`, rc);
    assert.equal(await statusOf(u, b), 'pending');
  });
  test('P3 paying an invoice normally still works', async () => {
    const u = await signUp(api); const inv = await pendingInvoice(u, 7500);
    const o = await u.b.post(`/api/auth/me/payments/${inv}/rzp-order`);
    assert.equal(o.amount, 750000);
    assert.ok((await u.b.post(`/api/auth/me/payments/${inv}/rzp-verify`, receipt(o.orderId))).ok);
    assert.equal(await statusOf(u, inv), 'received');
  });
  test('P4 opening checkout twice and paying the first window is still recorded', async () => {
    const u = await signUp(api); const inv = await pendingInvoice(u, 7500);
    const first = await u.b.post(`/api/auth/me/payments/${inv}/rzp-order`);
    await u.b.post(`/api/auth/me/payments/${inv}/rzp-order`);
    await webhook(api, { order_id: first.orderId, amount: 750000 });
    assert.equal(await statusOf(u, inv), 'received', 'customer paid but the invoice still says pending');
  });
  test('P5 if Razorpay confirms before the browser does, the booking and email still happen, once', async () => {
    const email = newEmail('consult'); const o = await publicOrder({ kind: 'consultation', email });
    await webhook(api, { order_id: o.orderId, amount: o.amount });
    assert.ok((await new Browser(api).post('/api/pay/verify', receipt(o.orderId))).ok);
    await wait(200);
    assert.equal(await leadsFor(email), 1, 'paid consultation has no lead in the dashboard');
    assert.equal(api.mails(email).length, 1, 'customer paid and got no confirmation email');
  });
  test('P6 browser and Razorpay confirming at the same moment records one booking', async () => {
    let worst = 0;
    for (let i = 0; i < 12; i++) {
      const email = newEmail('race'); const o = await publicOrder({ email }); const rc = receipt(o.orderId);
      await Promise.all([1, 2, 3, 4].map(() => new Browser(api).post('/api/pay/verify', rc)));
      worst = Math.max(worst, await leadsFor(email));
    }
    assert.equal(worst, 1, `one payment was recorded ${worst} times`);
  });
  test('P7 a confirmation for the wrong amount is not accepted', async () => {
    const o = await publicOrder({ amount: 9000 });
    await webhook(api, { order_id: o.orderId, amount: 100 });
    assert.equal((await api.db.collection('payments').findOne({ rzp_order_id: o.orderId })).status, 'pending');
  });
  test('P8 a refunded payment stays refunded when Razorpay repeats an old message', async () => {
    const o = await publicOrder(); const c = api.db.collection('payments');
    await c.updateOne({ rzp_order_id: o.orderId }, { $set: { status: 'refunded' } });
    await webhook(api, { order_id: o.orderId, amount: o.amount });
    assert.equal((await c.findOne({ rzp_order_id: o.orderId })).status, 'refunded');
  });
  test('P9 a payment cannot be started without a valid email', async () => {
    assert.equal((await publicOrder({ email: 'nope' })).status, 400);
  });
});

describe('Accounts', () => {
  test('A1 an authenticator code without the password does not sign in', async () => {
    const u = await withAuthenticator(api); const stranger = new Browser(api);
    await stranger.post('/api/auth/login/totp', { email: u.email, code: totp(u.secret) });
    assert.equal(await stranger.signedIn(), false, 'signed in with no password at all');
  });
  test('A2 password then authenticator code signs in', async () => {
    const u = await withAuthenticator(api); const b = new Browser(api);
    assert.equal((await b.post('/api/auth/login', { email: u.email, password: u.password })).next, 'totp');
    assert.equal(await b.signedIn(), false);
    assert.ok((await b.post('/api/auth/login/totp', { email: u.email, code: totp(u.secret) })).ok);
    assert.equal(await b.signedIn(), true);
  });
  test('A3 guessing authenticator codes gets blocked', async () => {
    const u = await withAuthenticator(api); const b = new Browser(api);
    await b.post('/api/auth/login', { email: u.email, password: u.password });
    let tried = 0;
    for (; tried < 60; tried++) if ((await b.post('/api/auth/login/totp', { email: u.email, code: '000000' })).status === 429) break;
    assert.ok(tried <= 10, `${tried} guesses allowed with no block`);
  });
  test('A4 the same authenticator code cannot be used twice', async () => {
    const u = await withAuthenticator(api); const code = totp(u.secret);
    const a = new Browser(api); await a.post('/api/auth/login', { email: u.email, password: u.password }); await a.post('/api/auth/login/totp', { email: u.email, code });
    const b = new Browser(api); await b.post('/api/auth/login', { email: u.email, password: u.password }); await b.post('/api/auth/login/totp', { email: u.email, code });
    assert.deepEqual([await a.signedIn(), await b.signedIn()], [true, false]);
  });
  test('A5 signing in by email code still asks for the authenticator', async () => {
    const u = await withAuthenticator(api); const b = new Browser(api);
    const o = await b.post('/api/auth/otp/request', { email: u.email });
    const r = await b.post('/api/auth/otp/verify', { email: u.email, code: o.devOtp });
    assert.equal(await b.signedIn(), false, 'the authenticator was skipped');
    assert.equal(r.next, 'totp');
    assert.ok((await b.post('/api/auth/login/totp', { email: u.email, code: totp(u.secret) })).ok);
    assert.equal(await b.signedIn(), true);
  });
  test('A6 opening the authenticator set-up does not switch off protection already on', async () => {
    const u = await withAuthenticator(api);
    await u.b.post('/api/auth/me/totp/setup');
    assert.equal((await new Browser(api).post('/api/auth/login', { email: u.email, password: u.password })).next, 'totp');
  });
  test('A7 someone who registers your email first cannot get into your account later', async () => {
    const email = newEmail('victim');
    await new Browser(api).post('/api/auth/register', { name: 'Attacker', email, password: 'Attacker-pw-1', consent: true });
    const owner = new Browser(api); const o = await owner.post('/api/auth/otp/request', { email });
    await owner.post('/api/auth/otp/verify', { email, code: o.devOtp });
    assert.equal(await owner.signedIn(), true);
    const attacker = new Browser(api); await attacker.post('/api/auth/login', { email, password: 'Attacker-pw-1' });
    assert.equal(await attacker.signedIn(), false, 'the attacker is inside the real owner’s account');
  });
  test('A8 forgotten password: email code, then set a new one', async () => {
    const u = await signUp(api); const b = new Browser(api);
    const o = await b.post('/api/auth/otp/request', { email: u.email }); await b.post('/api/auth/otp/verify', { email: u.email, code: o.devOtp });
    const r = await b.post('/api/auth/me/password', { current: '', next: 'Brand-new-pw-7' });
    assert.ok(r.ok, 'the account page promises this, but the server says: ' + r.error);
    assert.ok((await new Browser(api).post('/api/auth/login', { email: u.email, password: 'Brand-new-pw-7' })).ok);
  });
  test('A9 a normal session still needs the current password to change it', async () => {
    const u = await signUp(api); const b = new Browser(api); await b.post('/api/auth/login', { email: u.email, password: u.password });
    assert.equal((await b.post('/api/auth/me/password', { current: '', next: 'Brand-new-pw-7' })).status, 401);
  });
  test('A10 an email code allows five guesses, even when sent all at once', async () => {
    const u = await signUp(api); await new Browser(api).post('/api/auth/otp/request', { email: u.email });
    const rs = await Promise.all(Array.from({ length: 60 }, () => new Browser(api).post('/api/auth/otp/verify', { email: u.email, code: 'x' })));
    const n = rs.filter((r) => r.error === 'Incorrect code.').length;
    assert.ok(n <= 5, `${n} guesses were checked`);
  });
  test('A11 two sign-ups at the same moment both get an answer', async () => {
    for (let i = 0; i < 5; i++) {
      const body = { name: 'Twin', email: newEmail('twin'), password: 'Correct-horse-9', consent: true };
      const rs = await Promise.allSettled([1, 2, 3].map(() => new Browser(api).post('/api/auth/register', body)));
      assert.equal(rs.filter((r) => r.status === 'rejected').length, 0, 'a request hung with no reply');
      assert.equal(rs.filter((r) => r.value?.ok).length, 1);
    }
  });
  test('A12 sign-up, profile, ticket, export and sign-out all work', async () => {
    const u = await signUp(api);
    assert.ok((await u.b.req('PATCH', '/api/auth/me', { name: 'New Name', phone: '9876543210' })).ok);
    const t = await u.b.post('/api/auth/me/tickets', { subject: 'Help', body: 'Please' }); assert.ok(t.ok);
    assert.ok((await u.b.post(`/api/auth/me/tickets/${t.id}/reply`, { body: 'More' })).ok);
    assert.equal((await u.b.get('/api/auth/me/tickets')).tickets[0].replies.length, 2);
    assert.equal((await u.b.get('/api/auth/me/export')).account.name, 'New Name');
    await u.b.post('/api/auth/logout'); assert.equal(await u.b.signedIn(), false);
  });
  test('A14 emailed two-step code: works after the password, useless without it', async () => {
    const u = await signUp(api); const on = await u.b.post('/api/auth/me/mfa/request');
    assert.ok((await u.b.post('/api/auth/me/mfa', { enable: true, code: on.devOtp })).ok);
    const b = new Browser(api); const r = await b.post('/api/auth/login', { email: u.email, password: u.password });
    assert.equal(r.next, 'mfa'); assert.equal(await b.signedIn(), false);
    const stranger = new Browser(api); await stranger.post('/api/auth/login/mfa', { email: u.email, code: r.devOtp });
    assert.equal(await stranger.signedIn(), false, 'the emailed code worked in a browser that never gave the password');
    assert.ok((await b.post('/api/auth/login/mfa', { email: u.email, code: r.devOtp })).ok); assert.equal(await b.signedIn(), true);
  });
  test('A13 one client cannot see another client’s invoice', async () => {
    const a = await signUp(api), b = await signUp(api); const inv = await pendingInvoice(a, 5000);
    assert.equal((await a.b.get(`/api/auth/me/payments/${inv}/invoice.pdf`)).status, 200);
    assert.equal((await b.b.get(`/api/auth/me/payments/${inv}/invoice.pdf`)).status, 404);
  });
});

describe('Other websites', () => {
  test('W1 a stranger’s vercel.app site cannot read a signed-in client’s data', async () => {
    const u = await signUp(api);
    const r = await u.b.get('/api/auth/me/export', { origin: 'https://attacker-page.vercel.app' });
    const readable = r.headers.get('access-control-allow-origin') === 'https://attacker-page.vercel.app' && r.headers.get('access-control-allow-credentials') === 'true';
    assert.equal(readable, false, 'browser would hand the full data export to attacker-page.vercel.app');
  });
  test('W2 a stranger’s vercel.app site cannot act as the signed-in client or the admin', async () => {
    const u = await signUp(api);
    assert.equal((await u.b.post('/api/auth/me/tickets', { subject: 'x', body: 'y' }, { origin: 'https://attacker-page.vercel.app' })).status, 403);
    const adm = new Browser(api); await adm.post('/api/auth/admin/login', { password: asAdmin.authorization.slice(7) });
    assert.equal((await adm.post('/api/auth/admin/credits', { email: u.email, amount_inr: 5000 }, { origin: 'https://attacker-page.vercel.app' })).status, 403);
  });
  test('W3 nextimaginations.com itself is still allowed', async () => {
    const u = await signUp(api); const r = await u.b.get('/api/auth/me', { origin: SITE });
    assert.equal(r.headers.get('access-control-allow-origin'), SITE); assert.equal(r.headers.get('access-control-allow-credentials'), 'true');
  });
});

describe('Abuse', () => {
  test('S1 the free site check cannot be pointed at internal machines', async (t) => {
    const a = await lookup('internal.test').catch(() => null);
    if (a?.address !== '::ffff:127.0.0.1') return t.skip('add "::ffff:127.0.0.1 internal.test" to the hosts file to run this one');
    let hit = false; const srv = http.createServer((_q, r) => { hit = true; r.end('<title>internal secret page</title>'); });
    await new Promise((r) => srv.listen(80, '0.0.0.0', r));
    const r = await new Browser(api).post('/api/tools/site-check', { url: 'http://internal.test/', email: newEmail() });
    srv.closeAllConnections(); srv.close();
    assert.equal(hit, false, 'the scanner fetched a page from inside the server’s own network');
    assert.equal(r.status, 400);
  });
  test('S2 nobody can use the contact form to flood someone’s inbox', async () => {
    const victim = newEmail('flood');
    for (let i = 0; i < 12; i++) await new Browser(api).post('/api/enquiries', { name: 'A B', email: victim, message: 'hello there' });
    await wait(300);
    assert.equal(await leadsFor(victim), 12, 'every enquiry must still be saved');
    assert.ok(api.mails(victim).length <= 3, `${api.mails(victim).length} emails sent to one address`);
  });
  test('S3 links typed as a name are not emailed out under your brand', async () => {
    const victim = newEmail('phish');
    await new Browser(api).post('/api/enquiries', { name: 'https://evil.example/claim-prize now', email: victim, message: 'hello there' });
    await wait(200); assert.ok(!api.mails(victim).join('').includes('evil.example'));
  });
  test('S4 made-up page names do not fill the database', async () => {
    await Promise.all(Array.from({ length: 200 }, (_, i) => new Browser(api).post('/api/pv', { p: '/junk-' + i })));
    assert.ok(await api.db.collection('pageviews').countDocuments({ path: /junk/ }) <= 1);
    await new Browser(api).post('/api/pv', { p: '/services/ai-solutions' });
    assert.equal(await api.db.collection('pageviews').countDocuments({ path: '/services/ai-solutions' }), 1);
  });
  test('S5 a normal enquiry is saved, with estimate, and both emails go out', async () => {
    const email = newEmail('lead');
    const r = await new Browser(api).post('/api/enquiries', { name: 'Asha Rao', email, message: 'Need a website', services: ['Website Development'], estimate: { once: 35099, monthly: 0 }, budget: 'Not sure yet' });
    assert.equal(r.status, 201); await wait(200);
    const d = await api.db.collection('enquiries').findOne({ email }); assert.equal(d.estimate.once, 35099);
    assert.equal(api.mails(email).length, 1); assert.ok(api.mails(email)[0].includes('Hello Asha'));
  });
});

describe('Privacy', () => {
  test('D1 deleting an account really removes the personal details', async () => {
    const u = await signUp(api);
    await new Browser(api).post('/api/enquiries', { name: 'Secret Person', email: u.email, message: 'My phone is 9123400077' });
    await new Browser(api).post('/api/newsletter', { email: u.email });
    await new Browser(api).post('/api/pay/order', { kind: 'custom', amount: 500, name: 'Secret Person', email: u.email, note: 'call 9123400077' });
    const o = await u.b.post('/api/auth/me/delete/request');
    assert.ok((await u.b.post('/api/auth/me/delete', { password: u.password, code: o.devOtp })).ok);
    const left = [];
    for (const { name } of await api.db.listCollections().toArray()) for (const doc of await api.db.collection(name).find().toArray()) {
      const s = JSON.stringify(doc); if (s.includes(u.email) || s.includes('Secret Person') || s.includes('9123400077')) left.push(name);
    }
    assert.deepEqual(left, [], 'still stored after "Your personal data has been deleted"');
  });
});

describe('Leaving the newsletter, and GST', () => {
  test('N1 one request removes an address, and never reveals who is on the list', async () => {
    const email = newEmail(), v = new Browser(api);
    await v.post('/api/newsletter', { email });
    assert.equal(await api.db.collection('subscribers').countDocuments({ email }), 1);
    const gone = await v.post('/api/newsletter/unsubscribe', { email: ' ' + email.toUpperCase() });
    const never = await v.post('/api/newsletter/unsubscribe', { email: newEmail() });
    assert.equal(gone.status, 200); assert.equal(await api.db.collection('subscribers').countDocuments({ email }), 0);
    assert.equal(never.text, gone.text, 'the answer shows whether an address was subscribed');
    assert.equal((await v.post('/api/newsletter/unsubscribe', { email: { $ne: null } })).status, 400);
  });
  test('N2 the welcome email shows how to leave', async () => {
    const email = newEmail();
    await new Browser(api).post('/api/newsletter', { email });
    await new Promise((r) => setTimeout(r, 200));
    assert.match(api.mails(email).join(''), /nextimaginations\.com\/unsubscribe/);
  });
  const projectMail = async (a) => {
    const u = await signUp(a);
    await new Browser(a).post('/api/auth/admin/orders', { email: u.email, title: 'Site', amount_inr: 38999, status: 'active' }, { authorization: 'Bearer ' + ADMIN });
    await new Promise((r) => setTimeout(r, 200));
    return a.mails(u.email).filter((m) => m.includes('38,999')).join('');
  };
  test('G1 GST is not mentioned to clients until a GST number is set', async () => {
    const m = await projectMail(api);
    assert.ok(m, 'no email about the project'); assert.doesNotMatch(m, /GST/);
  });
  test('G2 once the GST number is set, clients are told GST is extra', async () => {
    const a = await startApi({ GSTIN: '04ABCDE1234F1Z5' });
    try { assert.match(await projectMail(a), /plus 18% GST/); } finally { await a.stop(); }
  });
});

describe('The words our clients read', () => {
  test('W1 no email uses a long dash', async () => {
    const u = await signUp(api), admin = { authorization: 'Bearer ' + ADMIN }, v = new Browser(api), p = await publicOrder({ kind: 'consultation', email: newEmail() });
    await webhook(api, { order_id: p.orderId, amount: p.amount });
    const order = await v.post('/api/auth/admin/orders', { email: u.email, title: 'Site', service: 'Website', amount_inr: 44999, status: 'active' }, admin);
    await v.post(`/api/auth/admin/orders/${order.id}/stage`, { stage: 2, status: 'active' }, admin);
    await v.post('/api/auth/admin/payments', { email: u.email, amount_inr: 500, status: 'received', method: 'upi' }, admin);
    await v.post('/api/auth/admin/credits', { email: u.email, amount_inr: 500 }, admin);
    await v.post('/api/newsletter', { email: newEmail() });
    await v.post('/api/enquiries', { name: 'Asha', email: newEmail(), message: 'A new website please', source: 'bundle', consent: true });
    await new Promise((r) => setTimeout(r, 400));
    const mails = api.allMails(); assert.ok(mails.length > 20, `only ${mails.length} emails were checked`);
    for (const words of ['stage', 'credit added', 'written plan', 'Receipt', 'fixed quote for the services']) assert.ok(mails.some((m) => m.includes(words)), `no email with "${words}" was checked`);
    assert.deepEqual(mails.filter((m) => /[\u2013\u2014]/.test(m)).map((m) => m.slice(0, 160)), []);
  });
  test('W3 the alert to the owner carries the budget, the timeline and the estimate', async () => {
    const email = newEmail();
    await new Browser(api).post('/api/enquiries', { name: 'Asha Rao', email, message: 'A new website please', interest: 'Website development', budget: '\u20B950,000 to \u20B91,00,000', timeline: 'Within a month', estimate: { once: 44999, monthly: 0 }, services: ['Website'], consent: true });
    await new Promise((r) => setTimeout(r, 300));
    const m = api.allMails().find((x) => x.includes('New contact enquiry from Asha Rao') && x.includes(email)); assert.ok(m, 'no alert was sent');
    for (const w of ['Budget: \u20B950,000 to \u20B91,00,000', 'Timeline: Within a month', '44,999', 'Services: Website']) assert.ok(m.includes(w), `the alert does not show "${w}"`);
  });
  test('W2 no discount codes are on offer', async () => {
    const v = new Browser(api);
    assert.deepEqual((await v.get('/api/pay/config')).coupons, []);
    assert.equal((await v.post('/api/pay/quote', { kind: 'consultation', coupon: 'NEWUSER5' })).status, 400);
  });
});

describe('What clients are told about projects and money', () => {
  const admin = { authorization: 'Bearer ' + ADMIN }, v = () => new Browser(api), wait = () => new Promise((r) => setTimeout(r, 400));
  const about = (m, re) => m.filter((x) => re.test(x)).join('');
  test('M1 a quote is announced as a quote, not as a confirmed project', async () => {
    const u = await signUp(api);
    await v().post('/api/auth/admin/orders', { email: u.email, title: 'Clinic site', amount_inr: 44999, status: 'quoted' }, admin);
    await v().post('/api/auth/admin/orders', { email: u.email, title: 'Old job', amount_inr: 100, status: 'closed' }, admin);
    await wait(); const m = api.mails(u.email).join('');
    assert.match(m, /Your quote is ready: Clinic site/); assert.match(m, /nothing to pay until you accept/); assert.doesNotMatch(m, /project is confirmed/); assert.doesNotMatch(m, /Old job/);
  });
  test('M2 a client without an account still gets the email', async () => {
    const email = newEmail('new');
    await v().post('/api/auth/admin/orders', { email, title: 'First site', amount_inr: 44999, status: 'active' }, admin);
    await v().post('/api/auth/admin/payments', { email, amount_inr: 10000, status: 'received', method: 'upi' }, admin);
    await wait(); const m = api.mails(email); assert.equal(m.length, 2); assert.match(m.join(''), /create an account with this email address/); assert.match(m.join(''), /NI-[0-9A-F]{6}\.pdf/);
  });
  test('M3 a refund is called a refund', async () => {
    const u = await signUp(api);
    await v().post('/api/auth/admin/payments', { email: u.email, amount_inr: 500, status: 'refunded', method: 'upi' }, admin);
    await wait(); const m = about(api.mails(u.email), /NI-[0-9A-F]{6}/); assert.match(m, /We have sent your refund/); assert.doesNotMatch(m, /invoice/i);
  });
  test('M4 paying for a written plan brings one email with the PDF receipt', async () => {
    const email = newEmail('plan'), p = await publicOrder({ kind: 'consultation', email });
    await webhook(api, { order_id: p.orderId, amount: p.amount }); await webhook(api, { order_id: p.orderId, amount: p.amount });
    await wait(); const m = api.mails(email); assert.equal(m.length, 1); assert.match(m[0], /attachment\(s\): NI-[0-9A-F]{6}\.pdf/);
  });
  test('M5 paying an invoice online brings the client a receipt', async () => {
    const u = await signUp(api), inv = (await v().post('/api/auth/admin/payments', { email: u.email, amount_inr: 100, status: 'pending' }, admin)).id;
    const o = await u.b.post(`/api/auth/me/payments/${inv}/rzp-order`, {}); await webhook(api, { order_id: o.orderId, amount: o.amount });
    await wait(); const m = about(api.mails(u.email), /subject: Receipt/); assert.match(m, /thank you for your payment of ₹100/); assert.match(m, /attachment\(s\): NI-[0-9A-F]{6}\.pdf/);
  });
  test('M7 an accepted quote becomes an active project, and only known statuses are saved', async () => {
    const u = await signUp(api), id = (await v().post('/api/auth/admin/orders', { email: u.email, title: 'Shop site', amount_inr: 44999, status: 'quoted' }, admin)).id;
    const set = (b) => v().post(`/api/auth/admin/orders/${id}/stage`, b, admin);
    assert.equal((await set({ status: 'whatever' })).status, 400);
    await set({ status: 'active' }); await set({ status: 'active' }); await wait();
    assert.equal(about(api.mails(u.email), /Your project is confirmed: Shop site/).split('subject: Your project is confirmed').length, 2, 'the confirmation should go out once');
    assert.equal((await u.b.get('/api/auth/me/orders')).orders[0].status, 'active');
    const id2 = (await v().post('/api/auth/admin/orders', { email: u.email, title: 'Second', amount_inr: 100, status: 'quoted' }, admin)).id;
    const r = await v().post(`/api/auth/admin/orders/${id2}/stage`, { stage: 1 }, admin);
    assert.equal(r.orderStatus, 'active', 'work has started, so it is no longer only a quote');
  });
  test('M8 a client without an account is told when the project moves on', async () => {
    const email = newEmail('stage'), id = (await v().post('/api/auth/admin/orders', { email, title: 'Clinic app', amount_inr: 100, status: 'active' }, admin)).id;
    await v().post(`/api/auth/admin/orders/${id}/stage`, { stage: 2 }, admin); await wait();
    assert.match(api.mails(email).join(''), /Project update: Clinic app/);
  });
  test('M9 an invoice paid by bank transfer can be marked as paid, so nobody pays it twice', async () => {
    const u = await signUp(api), inv = (await v().post('/api/auth/admin/payments', { email: u.email, amount_inr: 100, status: 'pending' }, admin)).id;
    const o = await u.b.post(`/api/auth/me/payments/${inv}/rzp-order`, {});
    const set = (b) => v().patch(`/api/auth/admin/payments/${inv}`, b, admin);
    assert.equal((await set({ status: 'refunded' })).status, 400, 'an unpaid invoice cannot be refunded');
    assert.equal((await set({ status: 'received', method: 'bank' })).status, 200);
    assert.equal((await set({ status: 'received', method: 'bank' })).status, 400, 'a second click must change nothing');
    assert.equal((await u.b.get('/api/auth/me/payments')).payments[0].status, 'received');
    assert.equal((await u.b.post(`/api/auth/me/payments/${inv}/rzp-order`, {})).status, 400, 'the Pay button must stop working');
    await wait(); assert.equal(about(api.mails(u.email), /subject: Receipt/).split('subject: Receipt').length, 2, 'one receipt');
    await webhook(api, { order_id: o.orderId, amount: o.amount }); await wait(); // a checkout that was still open
    assert.ok(api.allMails().some((m) => m.includes('PAID TWICE') && m.includes(u.email)), 'the owner was not warned');
    assert.equal((await set({ status: 'refunded' })).status, 200); await wait();
    assert.match(api.mails(u.email).join(''), /We have sent your refund/);
  });
  test('M10 an invoice raised by mistake can be cancelled', async () => {
    const u = await signUp(api), inv = (await v().post('/api/auth/admin/payments', { email: u.email, amount_inr: 100, status: 'pending' }, admin)).id;
    const o = await u.b.post(`/api/auth/me/payments/${inv}/rzp-order`, {});
    assert.equal((await v().patch(`/api/auth/admin/payments/${inv}`, { status: 'cancelled' }, admin)).status, 200);
    assert.equal((await u.b.post(`/api/auth/me/payments/${inv}/rzp-order`, {})).status, 400);
    await webhook(api, { order_id: o.orderId, amount: o.amount }); await wait();
    assert.ok(api.allMails().some((m) => m.includes('PAID AFTER CANCELLING') && m.includes(u.email)), 'the owner was not warned');
  });
  test('M11 an invoice says how to pay it', async () => {
    const u = await signUp(api), email = newEmail('inv');
    for (const to of [u.email, email]) await v().post('/api/auth/admin/payments', { email: to, amount_inr: 45000, status: 'pending' }, admin);
    await wait();
    const has = about(api.mails(u.email), /subject: Invoice/), hasNot = about(api.mails(email), /subject: Invoice/);
    assert.match(has, /sign in at .*\/account.*Pay now/i); assert.match(hasNot, /create an account .*Pay now/i);
    for (const m of [has, hasNot]) assert.match(m, /bank transfer or UPI/i);
  });
  test('M6 an empty support reply is refused', async () => {
    const u = await signUp(api), k = await u.b.post('/api/auth/me/tickets', { subject: 'Help', body: 'Please' });
    assert.equal((await v().post(`/api/auth/admin/tickets/${k.id}/reply`, { body: '  ' }, admin)).status, 400);
  });
});

describe('When the database is down', () => {
  test('R1 Razorpay is told to retry, so no payment is lost', async () => {
    const api2 = await startApi();
    try {
      const o = await new Browser(api2).post('/api/pay/order', { kind: 'custom', amount: 100, name: 'Asha', email: newEmail() });
      await api2.mongod.stop({ doCleanup: false });
      const r = await webhook(api2, { order_id: o.orderId, amount: o.amount });
      assert.ok(r.status >= 500, `answered ${r.status}, so Razorpay will never resend this payment`);
    } finally { await api2.stop().catch(() => {}); }
  });
});
