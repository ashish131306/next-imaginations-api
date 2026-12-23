import { spawn } from 'node:child_process';
import { createHash, createHmac } from 'node:crypto';
import { once } from 'node:events';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import fs from 'node:fs';
import { MongoClient } from 'mongodb';
import { MongoMemoryServer } from 'mongodb-memory-server-core';

const here = path.dirname(fileURLToPath(import.meta.url));
// API_DIR lets the same tests run against an older copy of the code.
export const API_DIR = process.env.API_DIR ? path.resolve(process.env.API_DIR) : path.join(here, '..');
export const SECRET = 'test_key_secret', HOOK = 'test_hook_secret', ADMIN = 'admin-token-for-tests-only-0123456789';
export const SITE = 'https://www.nextimaginations.com';

/** Asks the system for a port nobody uses. A random guess sometimes hit the temporary database. */
const freePort = () => new Promise((done) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => done(port)); }); });

/** env sets the server's settings. `reuse` starts a second server on the first one's database. */
export async function startApi(env = {}, reuse = null) {
  const mongod = reuse?.mongod || await MongoMemoryServer.create({ binary: { version: '7.0.14' } });
  const port = await freePort();
  const state = path.join(os.tmpdir(), `ni-mock-${port}.json`); fs.writeFileSync(state, '{}');
  let out = '';
  const child = spawn(process.execPath, ['--import', pathToFileURL(path.join(here, 'mock-gateway.mjs')).href, 'server.js'], {
    cwd: API_DIR,
    // Blank mail and WhatsApp settings: a test must never send a real message.
    env: { ...process.env, NODE_ENV: 'test', BREVO_API_KEY: '', SMTP_HOST: '', SMTP_USER: '', NOTIFY_EMAIL: '', WHATSAPP_TOKEN: '', COOKIE_DOMAIN: '', ENCRYPTION_KEY: '', PORT: String(port), MONGODB_URI: mongod.getUri(), DB_NAME: 'test', ADMIN_TOKEN: ADMIN, ALLOW_DEV_OTP: 'true',
      RAZORPAY_KEY_ID: 'rzp_test_x', RAZORPAY_KEY_SECRET: SECRET, RAZORPAY_WEBHOOK_SECRET: HOOK,
      RATE_LIMIT_AUTH: '100000', RATE_LIMIT_GENERAL: '100000', LIMIT_FORMS_HOUR: '100000', HUMAN_BITS: '4', JOBS_TICK_MS: '3600000', RENDER: '', MOCK_STATE: state, ...env },
  });
  child.stdout.on('data', (d) => { out += d; }); child.stderr.on('data', (d) => { out += d; });
  const t0 = Date.now();
  while (!out.includes('listening on')) {
    if (child.exitCode !== null || Date.now() - t0 > 20000) { child.kill('SIGKILL'); if (!reuse) await mongod.stop(); throw new Error('API did not start:\n' + out); }
    await new Promise((r) => setTimeout(r, 50));
  }
  const base = `http://127.0.0.1:${port}`;
  const client = await new MongoClient(mongod.getUri()).connect();
  const api = {
    base, mongod, db: client.db('test'), log: () => out,
    /** What the stand-ins for Razorpay, the email service and the leaked-password list answer. */
    mock: (o) => fs.writeFileSync(state, JSON.stringify({ ...JSON.parse(fs.readFileSync(state, 'utf8')), ...o })),
    allMails: () => out.split('[mail, dev fallback]').slice(1),
    mails: (to) => out.split('[mail, dev fallback]').slice(1).filter((m) => m.startsWith(` to: ${to}`)),
    child,
    /** The newest code emailed to an address, read from the email itself. */
    codeFor: (email) => api.mails(email).reverse().map((m) => /subject: (\d{6}) is your/.exec(m)?.[1]).find(Boolean),
    async stop() { await client.close(); child.kill('SIGKILL'); if (child.exitCode === null) await once(child, 'exit').catch(() => {}); fs.rmSync(state, { force: true }); if (!reuse) await mongod.stop(); },
  };
  const owner = new Browser(api);
  await owner.post('/api/auth/admin/login', { password: env.ADMIN_TOKEN || ADMIN });
  api.owner = owner;
  return api;
}

const zeroBits = (hex) => { let n = 0; for (const c of hex) { const v = parseInt(c, 16); if (v) return n + Math.clz32(v) - 28; n += 4; } return n; };
/** Does the small sum a visitor's browser does before it sends a form. */
export async function solve(api) {
  const c = await fetch(api.base + '/api/human').then((r) => (r.ok ? r.json() : null)).catch(() => null);
  if (!c?.salt) return undefined; // older servers do not ask
  for (let n = 0; ; n++) if (zeroBits(createHash('sha256').update(`${c.salt}:${n}`).digest('hex')) >= c.bits) return { salt: c.salt, bits: c.bits, sig: c.sig, n };
}
const FORMS = ['/api/enquiries', '/api/tools/site-check', '/api/pay/order', '/api/auth/register'];

/** A tiny browser: keeps cookies, sends the site's Origin. */
export class Browser {
  constructor(api, origin = SITE) { this.api = api; this.origin = origin; this.jar = new Map(); }
  async req(method, url, body, headers = {}) {
    if (headers === asAdmin) return this.api.owner.req(method, url, body);
    if (method === 'POST' && FORMS.includes(url) && body && !('human' in body)) body = { ...body, human: await solve(this.api) };
    const h = { origin: this.origin, ...headers };
    if (body !== undefined && !Buffer.isBuffer(body)) h['content-type'] = 'application/json';
    if (this.jar.size) h.cookie = [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ');
    const r = await fetch(this.api.base + url, { method, headers: h, body: body === undefined ? undefined : Buffer.isBuffer(body) ? body : JSON.stringify(body), signal: AbortSignal.timeout(15000) });
    for (const c of r.headers.getSetCookie()) {
      const [kv] = c.split(';'); const i = kv.indexOf('='); const k = kv.slice(0, i), v = kv.slice(i + 1);
      if (!v || /max-age=0/i.test(c)) this.jar.delete(k); else this.jar.set(k, v);
    }
    const text = await r.text(); let json = {}; try { json = JSON.parse(text); } catch { /* not json */ }
    return { status: r.status, headers: r.headers, text, ...json };
  }
  get(u, h) { return this.req('GET', u, undefined, h); }
  post(u, b = {}, h) { return this.req('POST', u, b, h); }
  patch(u, b = {}, h) { return this.req('PATCH', u, b, h); }
  signedIn() { return this.get('/api/auth/me').then((r) => r.status === 200); }
}

let seq = 0;
export const newEmail = (tag = 'user') => `${tag}${++seq}.${Date.now()}@example.com`;
export async function signUp(api, email = newEmail(), password = 'Correct-horse-9') {
  const b = new Browser(api);
  const r = await b.post('/api/auth/register', { name: 'Test User', email, password, consent: true });
  const v = await b.post('/api/auth/verify-email', { email, code: r.devOtp });
  if (!v.ok) throw new Error('sign-up failed: ' + JSON.stringify(v));
  return { b, email, password, id: v.user.id };
}
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function totp(secret, offset = 0) {
  let bits = 0, val = 0; const out = [];
  for (const ch of secret) { val = (val << 5) | B32.indexOf(ch); bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } }
  const buf = Buffer.alloc(8); buf.writeUInt32BE(Math.floor(Date.now() / 30000) + offset, 4);
  const h = createHmac('sha1', Buffer.from(out)).update(buf).digest(), o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
}
export async function withAuthenticator(api) {
  const u = await signUp(api);
  const s = await u.b.post('/api/auth/me/totp/setup');
  const e = await u.b.post('/api/auth/me/totp/enable', { code: totp(s.secret, -1) });
  if (!e.ok) throw new Error('2FA enable failed: ' + JSON.stringify(e));
  return { ...u, secret: s.secret };
}
/** What Razorpay's checkout hands the browser after a real, successful payment. */
export const receipt = (order_id, payment_id = 'pay_' + Math.random().toString(36).slice(2, 12)) =>
  ({ order_id, payment_id, signature: createHmac('sha256', SECRET).update(`${order_id}|${payment_id}`).digest('hex') });
export async function webhook(api, { order_id, payment_id = 'pay_hook' + Math.random().toString(36).slice(2), amount, event = 'payment.captured', refunded = 0 }) {
  const payment = { entity: { id: payment_id, order_id, amount, currency: 'INR', status: 'captured', amount_refunded: refunded } };
  const raw = Buffer.from(JSON.stringify({ event, payload: { payment, ...(refunded ? { refund: { entity: { id: 'rfnd_' + payment_id, payment_id, amount: refunded } } } : {}) } }));
  return new Browser(api, undefined).req('POST', '/api/razorpay/webhook', raw, { 'content-type': 'application/json', 'x-razorpay-signature': createHmac('sha256', HOOK).update(raw).digest('hex') });
}
/** Pass this as the headers to send a request as the signed-in owner. */
export const asAdmin = Object.freeze({ owner: true });
/** Waits until something is true, and fails if it never is. */
export async function until(check, what = 'it never happened', ms = 6000) {
  const t0 = Date.now();
  for (;;) { const v = await check(); if (v) return v; if (Date.now() - t0 > ms) throw new Error(what); await wait(60); }
}
export const wait = (ms) => new Promise((r) => setTimeout(r, ms));
