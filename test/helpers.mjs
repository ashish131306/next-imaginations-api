import { spawn } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { once } from 'node:events';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
import { MongoClient } from 'mongodb';
import { MongoMemoryServer } from 'mongodb-memory-server-core';

const here = path.dirname(fileURLToPath(import.meta.url));
// API_DIR lets the same tests run against an older copy of the code.
export const API_DIR = process.env.API_DIR ? path.resolve(process.env.API_DIR) : path.join(here, '..');
export const SECRET = 'test_key_secret', HOOK = 'test_hook_secret', ADMIN = 'admin-token-for-tests-only-0123456789';
export const SITE = 'https://www.nextimaginations.com';

export async function startApi(env = {}) {
  const mongod = await MongoMemoryServer.create({ binary: { version: '7.0.14' } });
  const port = 20000 + Math.floor(Math.random() * 20000);
  let out = '';
  const child = spawn(process.execPath, ['--import', pathToFileURL(path.join(here, 'mock-gateway.mjs')).href, 'server.js'], {
    cwd: API_DIR,
    // Blank mail and WhatsApp settings: a test must never send a real message.
    env: { ...process.env, NODE_ENV: 'test', BREVO_API_KEY: '', SMTP_HOST: '', SMTP_USER: '', NOTIFY_EMAIL: '', WHATSAPP_TOKEN: '', COOKIE_DOMAIN: '', ENCRYPTION_KEY: '', PORT: String(port), MONGODB_URI: mongod.getUri(), DB_NAME: 'test', ADMIN_TOKEN: ADMIN, ALLOW_DEV_OTP: 'true',
      RAZORPAY_KEY_ID: 'rzp_test_x', RAZORPAY_KEY_SECRET: SECRET, RAZORPAY_WEBHOOK_SECRET: HOOK,
      RATE_LIMIT_AUTH: '100000', RATE_LIMIT_GENERAL: '100000', ...env },
  });
  child.stdout.on('data', (d) => { out += d; }); child.stderr.on('data', (d) => { out += d; });
  const t0 = Date.now();
  while (!out.includes('listening on')) {
    if (child.exitCode !== null || Date.now() - t0 > 20000) throw new Error('API did not start:\n' + out);
    await new Promise((r) => setTimeout(r, 50));
  }
  const base = `http://127.0.0.1:${port}`;
  const client = await new MongoClient(mongod.getUri()).connect();
  return {
    base, mongod, db: client.db('test'), log: () => out,
    allMails: () => out.split('[mail, dev fallback]').slice(1),
    mails: (to) => out.split('[mail, dev fallback]').slice(1).filter((m) => m.startsWith(` to: ${to}`)),
    async stop() { await client.close(); child.kill('SIGKILL'); if (child.exitCode === null) await once(child, 'exit').catch(() => {}); await mongod.stop(); },
  };
}

/** A tiny browser: keeps cookies, sends the site's Origin. */
export class Browser {
  constructor(api, origin = SITE) { this.api = api; this.origin = origin; this.jar = new Map(); }
  async req(method, url, body, headers = {}) {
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
export async function webhook(api, { order_id, payment_id = 'pay_hook' + Math.random().toString(36).slice(2), amount, event = 'payment.captured' }) {
  const raw = Buffer.from(JSON.stringify({ event, payload: { payment: { entity: { id: payment_id, order_id, amount, currency: 'INR', status: 'captured' } } } }));
  return new Browser(api, undefined).req('POST', '/api/razorpay/webhook', raw, { 'content-type': 'application/json', 'x-razorpay-signature': createHmac('sha256', HOOK).update(raw).digest('hex') });
}
export const asAdmin = { authorization: `Bearer ${ADMIN}` };
export const wait = (ms) => new Promise((r) => setTimeout(r, ms));
