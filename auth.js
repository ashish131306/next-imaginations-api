// auth.js: accounts, sessions and self-service data rights (MongoDB build).
// Ported from the v12 SQLite implementation with an identical HTTP contract:
// sign-up with explicit consent (DPDP Act, 2023) · login via password OR email
// OTP · optional email-OTP MFA · profile, orders, payments, tickets, referrals,
// data export and full account deletion.
//
// The static site lives on www.nextimaginations.com and this API on
// api.nextimaginations.com: SAME SITE (one registrable domain), so the
// httpOnly SameSite=Lax session cookie flows on fetch() as long as the
// frontend sends credentials (the api-base.js shim forces credentials:
// "include" for /api/ calls) and CORS allows credentials (server.js does).

import { Router } from 'express';
import bcrypt from 'bcryptjs';
import QRCode from 'qrcode';
import { createHash, randomBytes, randomInt, timingSafeEqual, createHmac } from 'node:crypto';
import { sendMail, sendBranded, otpMail, mailConfigured, greeting } from './mailer.js';
import { asyncRoutes } from './async-routes.js';
import { settlePayment } from './settle.js';
import { buildInvoicePDF, invNo, kindOf, howToPay } from './receipt.js';
import * as adb from './account-db.js';

// Clients see GST only once the business has a GST number (set GSTIN in Render).
const GSTIN = String(process.env.GSTIN || '').trim();
const plusGst = GSTIN ? ' plus 18% GST' : '';
export const CONSENT_VERSION = '2026-12';
const IS_PROD = process.env.NODE_ENV === 'production';
// Dev-OTP echoes the code in the HTTP response for local testing ONLY.
const DEV_OTP = !IS_PROD && !mailConfigured && process.env.ALLOW_DEV_OTP === 'true';
if (IS_PROD && !mailConfigured) {
  console.error('\n  ⚠  FATAL: NODE_ENV=production but SMTP is not configured.');
  console.error('     OTP emails cannot be sent. Set SMTP_* in the environment.\n');
  process.exit(1);
}

const router = asyncRoutes(Router());
const sha = (s) => createHash('sha256').update(String(s)).digest('hex');
const isEmail = (s) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s || '');
const clean = (s, n) => String(s || '').trim().slice(0, n);
const safeEq = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
};

/* ── shared validators ────────────────────────────────────────── */
const parseAmount = (v) => {
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 && n <= 1e12 && Number.isInteger(n) ? n : null;
};
const ORDER_STATUSES = new Set(['quoted', 'active', 'delivered', 'closed', 'cancelled']);
const PAYMENT_STATUSES = new Set(['received', 'pending', 'refunded']);
const PAYMENT_METHODS = new Set(['upi', 'bank', 'card', 'cash', 'gateway']);

const COMMON_PW = new Set(['12345678', '123456789', '1234567890', 'password', 'password1',
  'qwerty123', 'iloveyou', 'admin123', '11111111', '00000000', 'abc12345', 'password123',
  'letmein1', 'welcome1', 'monkey12', 'football', 'baseball', 'superman', 'princess1']);
function passwordProblem(pw) {
  const s = String(pw || '');
  if (s.length < 8) return 'Password must be at least 8 characters.';
  if (s.length > 200) return 'Password is too long.';
  if (COMMON_PW.has(s.toLowerCase())) return 'That password is too common. Please choose a stronger one.';
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(s)).length;
  if (classes < 2) return 'Use a mix of letters and numbers (or symbols) for a stronger password.';
  return null;
}

/* ── admin auth: constant-time bearer-token check (shared) ─────── */
export function adminAuthOk(req) {
  const token = process.env.ADMIN_TOKEN;
  if (!token) return false;
  const header = req.get('authorization') || '';
  const expected = `Bearer ${token}`;
  return header.length === expected.length && safeEq(header, expected);
}

/* ── sessions via httpOnly cookie ─────────────────────────────── */
const COOKIE = 'ni_session';
// In production the site (www.…) and API (api.…) are different origins on the
// same registrable domain. SameSite=None + Secure + an explicit parent Domain
// is the configuration every browser honours for credentialed subdomain
// fetches (Firefox is stricter than Chrome about Lax here). CSRF is covered
// by the Origin allowlist middleware in server.js.
const COOKIE_DOMAIN = process.env.COOKIE_DOMAIN || (IS_PROD ? '.nextimaginations.com' : '');
const cookieTail = () =>
  (IS_PROD ? '; SameSite=None; Secure' : '; SameSite=Lax') +
  (COOKIE_DOMAIN ? `; Domain=${COOKIE_DOMAIN}` : '');
const cookieOpts = () => `HttpOnly; Path=/; Max-Age=${30 * 86400}` + cookieTail();

function readCookie(req, name = COOKIE) {
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i > -1 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}
async function startSession(res, req, userId, via = 'password') {
  const token = randomBytes(32).toString('base64url');
  await adb.createSession(sha(token), userId, req.ip || null, clean(req.get('user-agent'), 300), via);
  res.append('Set-Cookie', `${COOKIE}=${token}; ${cookieOpts()}`);
}
async function endSession(res, req) {
  const t = readCookie(req);
  if (t) await adb.revokeSession(sha(t));
  res.append('Set-Cookie', `${COOKIE}=; HttpOnly; Path=/; Max-Age=0` + cookieTail());
}
export async function currentUser(req) {
  const t = readCookie(req);
  if (!t) return null;
  const s = await adb.sessionByHash(sha(t));
  if (!s) return null;
  const u = await adb.userById(s.user_id);
  return u ? Object.assign(u, { session: s }) : null;
}

/* ── the gap between step one and step two ────────────────────────
   Passing step one (password, or an emailed code) earns a short-lived ticket in
   an httpOnly cookie. Step two is only accepted with that ticket, and the
   account comes from the ticket, never from the email typed in the request. */
const STEP_COOKIE = 'ni_2step';
async function startTwoStep(res, userId, method, via) {
  const token = randomBytes(32).toString('base64url');
  await adb.createTwoStep(sha(token), userId, method, via);
  res.append('Set-Cookie', `${STEP_COOKIE}=${token}; HttpOnly; Path=/; Max-Age=600` + cookieTail());
}
async function twoStepTicket(req, res, method) {
  const token = readCookie(req, STEP_COOKIE);
  const { ticket, exhausted } = token ? await adb.tryTwoStep(sha(token), method) : {};
  const user = ticket ? await adb.userById(ticket.user_id) : null;
  if (user) return { user, via: ticket.via, finish: async () => { await adb.endTwoStep(sha(token)); res.append('Set-Cookie', `${STEP_COOKIE}=; HttpOnly; Path=/; Max-Age=0` + cookieTail()); } };
  if (exhausted) res.status(429).json({ ok: false, error: 'Too many attempts. Please sign in again from the start.' });
  else res.status(400).json({ ok: false, error: 'That sign-in timed out. Please enter your email and password again.' });
  return null;
}
function requireAuth(req, res, next) {
  currentUser(req).then((u) => {
    if (!u) return res.status(401).json({ ok: false, error: 'Please sign in.' });
    req.user = u;
    next();
  }).catch(next);
}

/* ── OTP issue / check ────────────────────────────────────────── */
async function issueOtp(email, purpose) {
  if ((await adb.recentOtps(email)) >= 8) {
    return { ok: false, error: 'Too many codes requested. Please try again in an hour.' };
  }
  const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
  await adb.createOtp(email, purpose, sha(code));
  const m = otpMail(code, purpose);
  const r = await sendMail({ to: email, subject: m.subject, text: m.text, html: m.html });
  const mailFailed = r && r.dev === false && r.ok === false;
  return { ok: true, mailFailed, ...(DEV_OTP ? { devOtp: code } : {}) };
}
async function checkOtp(email, purpose, code) {
  const row = await adb.freshOtp(email, purpose);
  if (!row) return { ok: false, error: 'Code expired or not found. Request a new one.' };
  if (!(await adb.takeOtpAttempt(row.id))) return { ok: false, error: 'Too many attempts. Request a new code.' };
  if (!safeEq(sha(clean(code, 6)), row.code_hash)) return { ok: false, error: 'Incorrect code.' };
  if (!(await adb.consumeOtp(row.id))) return { ok: false, error: 'Code expired or not found. Request a new one.' };
  return { ok: true };
}
const publicUser = (u) => ({
  id: u.id, name: u.name, email: u.email, phone: u.phone || '', company: u.company || '',
  emailVerified: Boolean(u.email_verified_at), mfaEnabled: Boolean(u.mfa_enabled), totpEnabled: Boolean(u.totp_enabled),
  marketingOptin: Boolean(u.marketing_optin),
  consentVersion: u.consent_version, consentAt: u.consent_at, createdAt: u.created_at,
});

/* ── TOTP two-factor (authenticator app): RFC 6238, dependency-free ──
   Free 2FA: the user scans a QR into Google Authenticator / Authy, which then
   generates 6-digit codes we verify with HMAC-SHA1 over a 30-second counter.
   No SMS, no email, no third party, no per-code cost. */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(buf) {
  let bits = 0, val = 0, out = '';
  for (const b of buf) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}
function base32Decode(s) {
  let bits = 0, val = 0; const out = [];
  for (const ch of String(s).replace(/=+$/,'').toUpperCase()) { const i = B32.indexOf(ch); if (i < 0) continue; val = (val << 5) | i; bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 0xff); bits -= 8; } }
  return Buffer.from(out);
}
function totpAt(secret, counter) {
  const key = base32Decode(secret); const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 2 ** 32), 0); buf.writeUInt32BE(counter >>> 0, 4);
  const h = createHmac('sha1', key).update(buf).digest(); const off = h[h.length - 1] & 0xf;
  const bin = ((h[off] & 0x7f) << 24) | ((h[off + 1] & 0xff) << 16) | ((h[off + 2] & 0xff) << 8) | (h[off + 3] & 0xff);
  return String(bin % 1_000_000).padStart(6, '0');
}
/** Returns the 30-second step the code belongs to, or null if it is wrong. */
function matchTotp(secret, code) {
  const c = String(code || '').replace(/\D/g, ''); if (c.length !== 6 || !secret) return null;
  const step = Math.floor(Date.now() / 1000 / 30);
  for (let w = -1; w <= 1; w++) if (safeEq(totpAt(secret, step + w), c)) return step + w; // ±30s tolerance
  return null;
}

router.post('/me/totp/setup', requireAuth, async (req, res) => {
  if (req.user.totp_enabled) return res.status(409).json({ ok: false, error: 'An authenticator is already on. Turn it off first (you’ll need your password), then set up the new one.' });
  const secret = base32Encode(randomBytes(20));
  await adb.setTotpPending(req.user.id, secret);
  const label = encodeURIComponent('Next Imaginations (' + req.user.email + ')');
  const uri = `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent('Next Imaginations')}&digits=6&period=30&algorithm=SHA1`;
  let qr = null; try { qr = await QRCode.toDataURL(uri, { margin: 1, width: 224, color: { dark: '#2A0A12', light: '#F4EDE3' } }); } catch (_) {}
  res.json({ ok: true, secret, otpauth: uri, qr });
});
router.post('/me/totp/enable', requireAuth, async (req, res) => {
  const u = await adb.userById(req.user.id);
  if (u.totp_enabled || !u.totp_pending) return res.status(400).json({ ok: false, error: 'Start the authenticator setup first.' });
  const step = matchTotp(u.totp_pending, req.body?.code);
  if (step === null) return res.status(400).json({ ok: false, error: 'That code is not right. Check your authenticator app and try again.' });
  await adb.enableTotp(req.user.id, u.totp_pending, step);
  res.json({ ok: true, user: publicUser(await adb.userById(req.user.id)) });
});
router.post('/me/totp/disable', requireAuth, async (req, res) => {
  if (!await bcrypt.compare(String(req.body?.password || ''), req.user.password_hash)) {
    return res.status(401).json({ ok: false, error: 'Enter your password to turn off the authenticator.' });
  }
  await adb.disableTotp(req.user.id);
  res.json({ ok: true, user: publicUser(await adb.userById(req.user.id)) });
});
router.post('/login/totp', async (req, res) => {
  const t = await twoStepTicket(req, res, 'totp');
  if (!t) return;
  const u = t.user, failKey = 'totp:' + u.id;
  // Counted per account as well as per ticket, so signing in again and again
  // from many addresses does not buy extra guesses.
  if (await adb.authFailCount(failKey) >= 10) return res.status(429).json({ ok: false, error: 'Too many attempts. Please try again in a few minutes.' });
  const step = u.totp_enabled ? matchTotp(u.totp_secret, req.body?.code) : null;
  if (step === null || !(await adb.useTotpStep(u.id, step))) {
    await adb.recordAuthFail(failKey);
    return res.status(400).json({ ok: false, error: step === null ? 'Incorrect code.' : 'That code was already used. Wait for the next one.' });
  }
  await adb.clearAuthFails(failKey);
  await t.finish();
  await startSession(res, req, u.id, t.via);
  res.json({ ok: true, user: publicUser(u) });
});

const notify = (to, subject, text) => sendMail({ to, subject, text }).catch(() => {});
const OWNER = () => process.env.NOTIFY_EMAIL || process.env.SMTP_USER || null;
const SITE = () => process.env.PUBLIC_URL || 'https://www.nextimaginations.com';

function sendWelcome(u) {
  return sendBranded({
    to: u.email,
    subject: 'Welcome to Next Imaginations',
    heading: `Hello ${greeting(u.name)}, your account is ready`,
    lines: [
      'We have confirmed your email address and your account is now active.',
      'In your dashboard you can follow your projects, download invoices, ask for support and update your details.',
      'If you have a question or a new project in mind, reply to this email. We answer within one business day.',
    ],
    cta: { label: 'Open your dashboard', url: `${SITE()}/profile` },
  });
}

/* ── registration (explicit consent required) ─────────────────── */
router.post('/register', async (req, res) => {
  const b = req.body || {};
  const name = clean(b.name, 120), email = clean(b.email, 200).toLowerCase();
  const password = String(b.password || '');
  if (!name) return res.status(400).json({ ok: false, error: 'Please enter your name.' });
  if (!isEmail(email)) return res.status(400).json({ ok: false, error: 'Please enter a valid email address.' });
  const pwErr = passwordProblem(password);
  if (pwErr) return res.status(400).json({ ok: false, error: pwErr });
  if (b.consent !== true) {
    return res.status(400).json({ ok: false, error: 'Please accept the Terms of Service and Privacy Policy to create an account.' });
  }
  if (await adb.userByEmail(email)) return res.status(409).json({ ok: false, error: 'An account with this email already exists. Try signing in.' });

  const refCode = clean(b.ref, 20) || null;
  const password_hash = await bcrypt.hash(password, 11);
  let newId;
  try { newId = await adb.createUser({
    name, email, phone: clean(b.phone, 30) || null, company: clean(b.company, 200) || null,
    password_hash,
    consent_version: CONSENT_VERSION,
    marketing_optin: b.marketing === true ? 1 : 0,
  }); } catch (e) { // the same form sent twice at once: the database keeps one
    if (e.code === 11000) return res.status(409).json({ ok: false, error: 'An account with this email already exists. Try signing in.' });
    throw e;
  }
  if (refCode && await adb.userByRef(refCode)) {
    await adb.setReferredBy(newId, refCode);
  }
  // Records are claimed only AFTER email verification: never here.
  const sent = await issueOtp(email, 'verify');
  console.log(`[account ${newId}] registered ${email}`);
  return res.json({ ok: true, next: 'verify',
    ...(sent.mailFailed ? { warning: 'Account created, but we couldn\'t send the verification email. Please contact us or try again shortly.' } : {}),
    ...(sent.devOtp ? { devOtp: sent.devOtp } : {}) });
});

router.post('/verify-email', async (req, res) => {
  const email = clean(req.body?.email, 200).toLowerCase();
  const r = await checkOtp(email, 'verify', req.body?.code);
  if (!r.ok) return res.status(400).json(r);
  const u = await adb.userByEmail(email);
  if (!u) return res.status(404).json({ ok: false, error: 'Account not found.' });
  await adb.verifyEmail(u.id);
  await adb.claimOrders(u.id, email);      // safe now: inbox control proven
  await adb.claimPayments(u.id, email);
  sendWelcome(u).catch(() => {});
  await startSession(res, req, u.id);
  return res.json({ ok: true, user: publicUser(await adb.userById(u.id)) });
});

router.post('/verify-email/resend', async (req, res) => {
  const email = clean(req.body?.email, 200).toLowerCase();
  if (!isEmail(email)) return res.status(400).json({ ok: false, error: 'Please enter a valid email address.' });
  const u = await adb.userByEmail(email);
  let dev = {};
  if (u && !u.email_verified_at) {
    const sent = await issueOtp(email, 'verify');
    if (!sent.ok) return res.status(429).json(sent);
    if (sent.devOtp) dev = { devOtp: sent.devOtp };
  }
  // Same response whether or not the account exists: no address probing.
  return res.json({ ok: true, message: 'If this email needs verification, a new code has been sent.', ...dev });
});

/* ── login: password (± MFA) ──────────────────────────────────── */
router.post('/login', async (req, res) => {
  const email = clean(req.body?.email, 200).toLowerCase();
  // Durable per-account lockout: 10 failed attempts in 15 minutes. Generic
  // message, and the counter lives in MongoDB so restarts don't reset it.
  if (await adb.authFailCount(email) >= 10) {
    return res.status(429).json({ ok: false, error: 'Too many attempts. Please try again in a few minutes.' });
  }
  const u = await adb.userByEmail(email);
  const hash = u ? u.password_hash : '$2a$11$bUtX5ijbXg5M96G2AAPfNulz9GkJ8t3W4iWsBqBPURZs0y7G9.qdy' /* hash of a discarded random value */;
  const good = await bcrypt.compare(String(req.body?.password || ''), hash);
  if (!u || !good) {
    await adb.recordAuthFail(email).catch(() => {});
    return res.status(401).json({ ok: false, error: 'Incorrect email or password.' });
  }
  await adb.clearAuthFails(email).catch(() => {});
  if (!u.email_verified_at) {
    const sent = await issueOtp(email, 'verify');
    return res.status(403).json({ ok: false, next: 'verify', email,
      error: 'Please verify your email address first. We\'ve sent you a new code.',
      ...(sent.devOtp ? { devOtp: sent.devOtp } : {}) });
  }
  if (u.totp_enabled) {
    await startTwoStep(res, u.id, 'totp', 'password');
    return res.json({ ok: true, next: 'totp' }); // verify via authenticator app
  }
  if (u.mfa_enabled) {
    const sent = await issueOtp(email, 'mfa');
    if (!sent.ok) return res.status(429).json(sent);
    await startTwoStep(res, u.id, 'mfa', 'password');
    return res.json({ ok: true, next: 'mfa', ...(sent.devOtp ? { devOtp: sent.devOtp } : {}) });
  }
  await startSession(res, req, u.id);
  return res.json({ ok: true, user: publicUser(u) });
});

router.post('/login/mfa', async (req, res) => {
  const t = await twoStepTicket(req, res, 'mfa');
  if (!t) return;
  const u = t.user;
  const r = await checkOtp(u.email, 'mfa', req.body?.code);
  if (!r.ok) return res.status(400).json(r);
  await t.finish();
  await startSession(res, req, u.id, t.via);
  return res.json({ ok: true, user: publicUser(u) });
});

/* ── login: email OTP (passwordless) ──────────────────────────── */
router.post('/otp/request', async (req, res) => {
  const email = clean(req.body?.email, 200).toLowerCase();
  if (!isEmail(email)) return res.status(400).json({ ok: false, error: 'Please enter a valid email address.' });
  const u = await adb.userByEmail(email);
  let dev = {};
  if (u) {
    const sent = await issueOtp(email, 'login');
    if (!sent.ok) return res.status(429).json(sent);
    if (sent.devOtp) dev = { devOtp: sent.devOtp };
  }
  return res.json({ ok: true, message: 'If an account exists for this email, a sign-in code has been sent.', ...dev });
});

router.post('/otp/verify', async (req, res) => {
  const email = clean(req.body?.email, 200).toLowerCase();
  const u = await adb.userByEmail(email);
  if (!u) return res.status(400).json({ ok: false, error: 'Incorrect code.' });
  const r = await checkOtp(email, 'login', req.body?.code);
  if (!r.ok) return res.status(400).json(r);
  if (!u.email_verified_at) {
    // Whoever filled in the sign-up form never proved this inbox was theirs, so
    // the password they chose is discarded. The inbox owner sets their own.
    await adb.setPassword(await bcrypt.hash(randomBytes(32).toString('hex'), 11), u.id);
    await adb.verifyEmail(u.id);
    await adb.claimOrders(u.id, email);
    await adb.claimPayments(u.id, email);
    sendWelcome(u).catch(() => {});
  }
  if (u.totp_enabled) { // an emailed code replaces the password, not the authenticator
    await startTwoStep(res, u.id, 'totp', 'otp');
    return res.json({ ok: true, next: 'totp' });
  }
  await startSession(res, req, u.id, 'otp');
  return res.json({ ok: true, user: publicUser(await adb.userById(u.id)) });
});

router.post('/logout', async (req, res) => { await endSession(res, req); res.json({ ok: true }); });

/* ── profile ──────────────────────────────────────────────────── */
// Signed in with an emailed code in the last 30 minutes: they have just proved
// the inbox is theirs, so a forgotten password may be replaced without knowing it.
const justUsedEmailCode = (u) => u.session?.via === 'otp' && Date.now() - new Date(u.session.created_dt).getTime() < 30 * 60_000;
router.get('/me', requireAuth, (req, res) => res.json({ ok: true, user: { ...publicUser(req.user), canSetPassword: justUsedEmailCode(req.user) } }));

router.patch('/me', requireAuth, async (req, res) => {
  const b = req.body || {};
  const name = clean(b.name ?? req.user.name, 120);
  if (!name) return res.status(400).json({ ok: false, error: 'Name cannot be empty.' });
  await adb.updateProfile({
    id: req.user.id, name,
    phone: clean(b.phone ?? req.user.phone, 30) || null,
    company: clean(b.company ?? req.user.company, 200) || null,
    marketing_optin: (b.marketing ?? Boolean(req.user.marketing_optin)) === true ? 1 : 0,
  });
  return res.json({ ok: true, user: publicUser(await adb.userById(req.user.id)) });
});

router.post('/me/password', requireAuth, async (req, res) => {
  const { current, next } = req.body || {};
  if (!justUsedEmailCode(req.user) && !await bcrypt.compare(String(current || ''), req.user.password_hash)) {
    return res.status(401).json({ ok: false, error: 'Current password is incorrect.' });
  }
  const pwErr = passwordProblem(next);
  if (pwErr) return res.status(400).json({ ok: false, error: pwErr });
  await adb.setPassword(await bcrypt.hash(String(next), 11), req.user.id);
  await adb.revokeAll(req.user.id);            // sign out other sessions
  await startSession(res, req, req.user.id);   // keep the current device signed in
  return res.json({ ok: true });
});

/* ── MFA (email-OTP second factor) ────────────────────────────── */
router.post('/me/mfa/request', requireAuth, async (req, res) => {
  const sent = await issueOtp(req.user.email, 'mfa');
  if (!sent.ok) return res.status(429).json(sent);
  return res.json({ ok: true, ...(sent.devOtp ? { devOtp: sent.devOtp } : {}) });
});
router.post('/me/mfa', requireAuth, async (req, res) => {
  const enable = req.body?.enable === true;
  if (!enable && !await bcrypt.compare(String(req.body?.password || ''), req.user.password_hash)) {
    return res.status(401).json({ ok: false, error: 'Enter your password to turn off two-step verification.' });
  }
  const r = await checkOtp(req.user.email, 'mfa', req.body?.code);
  if (!r.ok) return res.status(400).json(r);
  await adb.setMfa(enable ? 1 : 0, req.user.id);
  return res.json({ ok: true, mfaEnabled: enable });
});

/* ── orders · payments · enquiries · sessions ─────────────────── */
router.get('/me/orders', requireAuth, async (req, res) =>
  res.json({ ok: true, orders: await adb.ordersByUser(req.user.id, req.user.email) }));
router.get('/me/payments', requireAuth, async (req, res) =>
  res.json({ ok: true, payments: await adb.paymentsByUser(req.user.id, req.user.email) }));
router.get('/me/enquiries', requireAuth, async (req, res) =>
  res.json({ ok: true, enquiries: await adb.enquiriesByEmail(req.user.email) }));
router.get('/me/sessions', requireAuth, async (req, res) =>
  res.json({ ok: true, sessions: await adb.listSessions(req.user.id) }));
router.post('/me/sessions/revoke-others', requireAuth, async (req, res) => {
  await adb.revokeAll(req.user.id);
  await startSession(res, req, req.user.id);
  return res.json({ ok: true });
});

/* ── data export (right of access) ────────────────────────────── */
router.get('/me/export', requireAuth, async (req, res) => {
  const u = req.user;
  res.setHeader('Content-Disposition', 'attachment; filename="my-data-next-imaginations.json"');
  res.json({
    exportedAt: new Date().toISOString(),
    account: publicUser(u),
    orders: await adb.ordersByUser(u.id, u.email),
    payments: await adb.paymentsByUser(u.id, u.email),
    enquiries: await adb.enquiriesByEmail(u.email),
  });
});

/* ── account deletion (right to erasure) ──────────────────────── */
router.post('/me/delete/request', requireAuth, async (req, res) => {
  const sent = await issueOtp(req.user.email, 'delete');
  if (!sent.ok) return res.status(429).json(sent);
  return res.json({ ok: true, ...(sent.devOtp ? { devOtp: sent.devOtp } : {}) });
});
router.post('/me/delete', requireAuth, async (req, res) => {
  const u = req.user;
  if (!await bcrypt.compare(String(req.body?.password || ''), u.password_hash)) {
    return res.status(401).json({ ok: false, error: 'Password is incorrect.' });
  }
  const r = await checkOtp(u.email, 'delete', req.body?.code);
  if (!r.ok) return res.status(400).json(r);
  await adb.anonOrders(u.id, u.email);
  await adb.anonPayments(u.id, u.email);
  await adb.anonEnquiries(u.email);
  await adb.purgeOtps(u.email);
  await adb.forgetEmail(u.email);
  await adb.revokeAll(u.id);
  await adb.deleteUserCascade(u.id);
  await endSession(res, req);
  console.log(`[account] deleted user ${u.id} on request`);
  return res.json({ ok: true, message: 'Your account and personal data have been deleted.' });
});

/* ── referrals ────────────────────────────────────────────────── */
async function ensureRef(u) {
  if (u.ref_code) return u.ref_code;
  const code = 'NI' + randomBytes(4).toString('hex').toUpperCase();
  await adb.setRef(code, u.id);
  return code;
}
router.get('/me/referrals', requireAuth, async (req, res) => {
  const code = await ensureRef(req.user);
  const refs = (await adb.referrals(code)).map((r) => ({
    name: r.name.split(' ')[0],
    email: r.email.replace(/(.{2}).+(@.+)/, '$1•••$2'),
    joined: r.created_at,
  }));
  const credits = await adb.creditsByUser(req.user.id);
  const total = credits.reduce((a, b) => a + b.amount_inr, 0);
  res.json({ ok: true, code, link: `${SITE()}/account?ref=${code}`, referrals: refs, credits, totalCredit: total });
});

/* ── tickets ──────────────────────────────────────────────────── */
router.get('/me/tickets', requireAuth, async (req, res) => {
  const base = await adb.ticketsByUser(req.user.id);
  const list = [];
  for (const t of base) list.push({ ...t, replies: await adb.repliesFor(t.id) });
  res.json({ ok: true, tickets: list });
});
router.post('/me/tickets', requireAuth, async (req, res) => {
  const subject = clean(req.body?.subject, 200), body = clean(req.body?.body, 4000);
  if (!subject || !body) return res.status(400).json({ ok: false, error: 'Subject and message are required.' });
  const id = await adb.createTicket(req.user.id, subject);
  await adb.addReply(id, 'client', body);
  if (OWNER()) notify(OWNER(), `[Ticket ${id}] ${subject}`, `From ${req.user.name} <${req.user.email}>:\n\n${body}`);
  res.json({ ok: true, id });
});
router.post('/me/tickets/:id/reply', requireAuth, async (req, res) => {
  const t = await adb.ticketById(req.params.id, req.user.id);
  if (!t) return res.status(404).json({ ok: false, error: 'Ticket not found.' });
  const body = clean(req.body?.body, 4000);
  if (!body) return res.status(400).json({ ok: false, error: 'Message is required.' });
  await adb.addReply(t.id, 'client', body);
  await adb.touchTicket('open', t.id);
  if (OWNER()) notify(OWNER(), `[Ticket ${t.id}] client replied`, body);
  res.json({ ok: true });
});

/* ── admin: orders, payments, tickets, credits (Bearer ADMIN_TOKEN) ── */
// Admin auth accepts EITHER a Bearer ADMIN_TOKEN (curl/API) OR a signed
// httpOnly admin-session cookie set by the dashboard login below.
const ADMIN_COOKIE = 'ni_admin';
const readAdminCookie = (req) => readCookie(req, ADMIN_COOKIE);
async function requireAdmin(req, res, next) {
  try {
    if (adminAuthOk(req)) return next();
    const t = readAdminCookie(req);
    if (t && await adb.adminSessionValid(sha(t))) return next();
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  } catch (e) { return res.status(500).json({ ok: false, error: 'Auth check failed.' }); }
}

// Dashboard login: exchange the admin password (ADMIN_TOKEN) for an httpOnly
// admin session cookie, so the token is never stored in the browser.
router.post('/admin/login', async (req, res) => {
  const pw = String(req.body?.password || '');
  const token = process.env.ADMIN_TOKEN || '';
  const failKey = 'admin:' + (req.ip || 'unknown');
  if (await adb.authFailCount(failKey) >= 10) return res.status(429).json({ ok: false, error: 'Too many attempts. Please try again in a few minutes.' });
  if (!token || !safeEq(sha(pw), sha(token))) {
    await adb.recordAuthFail(failKey);
    return res.status(401).json({ ok: false, error: 'Incorrect admin password.' });
  }
  const t = randomBytes(32).toString('base64url');
  await adb.createAdminSession(sha(t), req.ip || null, clean(req.get('user-agent'), 300));
  res.append('Set-Cookie', `${ADMIN_COOKIE}=${t}; HttpOnly; Path=/; Max-Age=${7 * 86400}` + cookieTail());
  res.json({ ok: true });
});
router.post('/admin/logout', async (req, res) => {
  const t = readAdminCookie(req);
  if (t) await adb.revokeAdminSession(sha(t));
  res.append('Set-Cookie', `${ADMIN_COOKIE}=; HttpOnly; Path=/; Max-Age=0` + cookieTail());
  res.json({ ok: true });
});

// Read-all views for the dashboard.
router.get('/admin/me', requireAdmin, (_req, res) => res.json({ ok: true, admin: true }));
router.get('/admin/stats', requireAdmin, async (_req, res) => res.json({ ok: true, stats: await adb.adminStats() }));
router.get('/admin/leads', requireAdmin, async (_req, res) => res.json({ ok: true, leads: await adb.adminAllEnquiries() }));
router.patch('/admin/leads/:id', requireAdmin, async (req, res) => {
  const status = clean(req.body?.status, 40);
  const allowed = ['new', 'contacted', 'quoted', 'won', 'lost', 'closed'];
  if (!allowed.includes(status)) return res.status(400).json({ ok: false, error: `status must be one of: ${allowed.join(', ')}` });
  const ok = await adb.setEnquiryStatus(req.params.id, status);
  res.json({ ok });
});
router.get('/admin/orders/all', requireAdmin, async (_req, res) => res.json({ ok: true, orders: await adb.adminAllOrders() }));
router.get('/admin/payments/all', requireAdmin, async (_req, res) => res.json({ ok: true, payments: await adb.adminAllPayments() }));
router.get('/admin/tickets/all', requireAdmin, async (_req, res) => res.json({ ok: true, tickets: await adb.adminAllTickets() }));
router.get('/admin/clients', requireAdmin, async (_req, res) => res.json({ ok: true, clients: await adb.adminAllClients() }));
// Tells the client that a quote is ready, or that the project is confirmed.
function mailOrder(o, u, email) {
  if (!email || (o.status !== 'quoted' && o.status !== 'active')) return;
  const quoted = o.status === 'quoted', price = `₹${o.amount_inr.toLocaleString('en-IN')}${plusGst}`;
  sendBranded({
    to: email,
    subject: `${quoted ? 'Your quote is ready' : 'Your project is confirmed'}: ${o.title}`,
    heading: quoted ? 'Your quote is ready' : 'Your project is confirmed',
    lines: [
      `Hello ${greeting(u?.name)}, ${quoted ? 'here is our quote for' : 'we have set up your project'} "${o.title}"${o.service ? ` (${o.service})` : ''}.`,
      o.amount_inr > 0 ? `${quoted ? 'Price' : 'Agreed price'}: ${price}. It will change only if you ask us to change the work.` : 'We will confirm the price in writing before any work starts.',
      quoted ? 'There is nothing to pay until you accept. To go ahead or to ask a question, reply to this email or message us on WhatsApp at +91 89300 06242.' : 'We will email you each time your project moves to a new stage.',
      u ? 'You can also see it in your dashboard.' : 'To follow it online, create an account with this email address. It will appear in your dashboard.',
    ],
    cta: { label: u ? 'Open your dashboard' : 'Create your account', url: u ? `${SITE()}/profile#orders` : `${SITE()}/account` },
  }).catch((e) => console.error('[mail] project email not sent:', e.message));
}
router.post('/admin/orders', requireAdmin, async (req, res) => {
  const b = req.body || {};
  const email = clean(b.email, 200).toLowerCase();
  const title = clean(b.title, 200);
  if (!title) return res.status(400).json({ ok: false, error: 'Order title is required.' });
  const amount = parseAmount(b.amount_inr);
  if (amount === null) return res.status(400).json({ ok: false, error: 'amount_inr must be a whole number ≥ 0.' });
  const status = clean(b.status, 30) || 'quoted';
  if (!ORDER_STATUSES.has(status)) return res.status(400).json({ ok: false, error: `status must be one of: ${[...ORDER_STATUSES].join(', ')}.` });
  const u = email ? await adb.userByEmail(email) : null;
  const id = await adb.createOrder({
    user_id: u ? u.id : null, email: email || null,
    title, service: clean(b.service, 120) || null,
    amount_inr: amount, status,
    notes: clean(b.notes, 2000) || null,
  });
  mailOrder({ title, service: clean(b.service, 120), amount_inr: amount, status }, u, email);
  if (OWNER()) notify(OWNER(), `Order created: ${title} (₹${amount.toLocaleString('en-IN')})`, `For ${email || 'no account'}.`);
  res.json({ ok: true, id, emailed: !!email && (status === 'quoted' || status === 'active') });
});
// Emails the receipt, invoice or refund note, with its PDF. Never fails the call.
async function mailPayment(p, u, email) {
  if (!email || p.status === 'cancelled') return;
  try {
    const o = p.order_id ? await adb.orderById(p.order_id) : null;
    const pdf = await buildInvoicePDF(p, u || { name: p.payer_name || email, email: p.payer_name ? email : '' }, o);
    const say = {
      received: ['We have received your payment', 'thank you for your payment', ''],
      refunded: ['We have sent your refund', 'we have refunded your payment', ' Your bank may take a few days to show it.'],
    }[p.status] || ['Your invoice is ready', 'please find your invoice', ''];
    await sendBranded({
      to: email,
      subject: `${kindOf(p)} ${invNo(p.id)} | Next Imaginations`,
      heading: say[0],
      lines: [
        `Hello ${greeting(u?.name || p.payer_name)}, ${say[1]}${o ? ` for "${o.title}"` : ''}.`,
        `Amount: ₹${Number(p.amount_inr).toLocaleString('en-IN')}${plusGst}.${say[2]}`,
        ...(p.status === 'pending' ? howToPay(!!u) : []),
        `A PDF copy is attached.${u ? ' You can also download it from your dashboard, under Payments.' : ''}`,
      ],
      cta: u ? { label: 'Open your dashboard', url: `${SITE()}/profile#payments` } : undefined,
      attachments: [{ filename: `${invNo(p.id)}.pdf`, content: pdf, contentType: 'application/pdf' }],
    });
  } catch (e) { console.error('[mail] receipt not sent:', e.message); }
}
/* An invoice paid by bank transfer or UPI, a refund, or an invoice raised by
   mistake. Each step is allowed once, and only from the right status. */
const PAYMENT_STEPS = { received: 'pending', cancelled: 'pending', refunded: 'received' };
router.patch('/admin/payments/:id', requireAdmin, async (req, res) => {
  const to = clean(req.body?.status, 30), from = Object.hasOwn(PAYMENT_STEPS, to) ? PAYMENT_STEPS[to] : null;
  if (!from) return res.status(400).json({ ok: false, error: `status must be one of: ${Object.keys(PAYMENT_STEPS).join(', ')}.` });
  const method = clean(req.body?.method, 30) || null;
  if (method && !PAYMENT_METHODS.has(method)) return res.status(400).json({ ok: false, error: `method must be one of: ${[...PAYMENT_METHODS].join(', ')}.` });
  const p = await adb.movePayment(req.params.id, from, to, { method, reference: clean(req.body?.reference, 120) || null });
  if (!p) return res.status(400).json({ ok: false, error: `Only a ${from} payment can be marked as ${to}. Refresh the page to see its current status.` });
  const email = (p.email || '').toLowerCase(), u = p.user_id ? await adb.userById(p.user_id) : (email ? await adb.userByEmail(email) : null);
  await mailPayment(p, u, u?.email || email);
  if (OWNER()) notify(OWNER(), `Payment marked as ${to}: ₹${Number(p.amount_inr).toLocaleString('en-IN')}`, `For ${email || 'no account'} (${invNo(p.id)}).${to === 'refunded' ? ' This only records the refund. Send the money from Razorpay or your bank.' : ''}`);
  res.json({ ok: true, paymentStatus: p.status });
});
router.post('/admin/payments', requireAdmin, async (req, res) => {
  const b = req.body || {};
  const email = clean(b.email, 200).toLowerCase();
  const amount = parseAmount(b.amount_inr);
  if (amount === null) return res.status(400).json({ ok: false, error: 'amount_inr must be a whole number ≥ 0.' });
  const status = clean(b.status, 30) || 'received';
  if (!PAYMENT_STATUSES.has(status)) return res.status(400).json({ ok: false, error: `status must be one of: ${[...PAYMENT_STATUSES].join(', ')}.` });
  const method = clean(b.method, 30) || null;
  if (method && !PAYMENT_METHODS.has(method)) return res.status(400).json({ ok: false, error: `method must be one of: ${[...PAYMENT_METHODS].join(', ')}.` });
  const u = email ? await adb.userByEmail(email) : null;
  const id = await adb.createPayment({
    user_id: u ? u.id : null, order_id: clean(b.order_id, 40) || null, email: email || null,
    amount_inr: amount, method,
    reference: clean(b.reference, 120) || null, status,
    paid_at: clean(b.paid_at, 40) || adb.nowStr(),
  });
  await mailPayment({ id, amount_inr: amount, method, status, reference: clean(b.reference, 120) || null, paid_at: clean(b.paid_at, 40) || adb.nowStr(), order_id: clean(b.order_id, 40) || null }, u, email);
  if (OWNER()) notify(OWNER(), `Payment recorded: ₹${amount.toLocaleString('en-IN')}`, `For ${email || 'no account'} (${status}).`);
  res.json({ ok: true, id, emailed: !!email });
});
router.post('/admin/tickets/:id/reply', requireAdmin, async (req, res) => {
  const t = await adb.anyTicket(req.params.id);
  if (!t) return res.status(404).json({ ok: false, error: 'Not found' });
  const body = clean(req.body?.body, 4000);
  if (!body) return res.status(400).json({ ok: false, error: 'Write a reply first.' });
  await adb.addReply(t.id, 'studio', body);
  await adb.touchTicket(clean(req.body?.status, 20) || 'answered', t.id);
  const u = await adb.userById(t.user_id);
  if (u) sendBranded({ to: u.email, subject: `Re: ${t.subject} | Next Imaginations support`,
    heading: 'We have replied to your support request', lines: [body, 'You can read the whole conversation and reply in your dashboard.'],
    cta: { label: 'Open the conversation', url: `${SITE()}/profile#support` } }).catch(() => {});
  res.json({ ok: true });
});

/* order milestone stage (admin) + client notifications */
const STAGES = ['Discovery', 'Design', 'Build', 'Review', 'Live', 'Care'];
router.post('/admin/orders/:id/stage', requireAdmin, async (req, res) => {
  const o = await adb.orderById(req.params.id);
  if (!o) return res.status(404).json({ ok: false, error: 'Not found' });
  const was = o.stage ?? 0, b = req.body || {};
  const stage = b.stage === undefined ? was : Math.max(0, Math.min(5, Math.trunc(Number(b.stage)) || 0));
  let status = clean(b.status, 30) || o.status;
  if (!ORDER_STATUSES.has(status)) return res.status(400).json({ ok: false, error: `status must be one of: ${[...ORDER_STATUSES].join(', ')}.` });
  if (status === 'quoted' && stage > 0) status = 'active'; // the work has started
  await adb.setStage(stage, status, o.id);
  const u = o.user_id ? await adb.userById(o.user_id) : (o.email ? await adb.userByEmail(o.email) : null), email = u?.email || o.email;
  let emailed = false;
  if (o.status === 'quoted' && status === 'active') { emailed = !!email; mailOrder({ ...o, status }, u, email); } // the client said yes
  if (email && stage !== was) {
    emailed = true;
    notify(email, `Project update: ${o.title}`, `Your project "${o.title}" is now at the ${STAGES[stage]} stage.\n\n${u ? `You can see its progress in your dashboard: ${SITE()}/profile#orders` : `To follow it online, create an account with this email address: ${SITE()}/account`}\n\nNext Imaginations\nnextimaginations.com`);
  }
  res.json({ ok: true, stage, orderStatus: status, emailed });
});

/* referral credit (admin) */
router.post('/admin/credits', requireAdmin, async (req, res) => {
  const email = clean(req.body?.email, 200).toLowerCase();
  const u = await adb.userByEmail(email);
  if (!u) return res.status(404).json({ ok: false, error: 'No account with that email.' });
  const amt = req.body?.amount_inr === undefined ? 5000 : parseAmount(req.body.amount_inr);
  if (amt === null || amt === 0) return res.status(400).json({ ok: false, error: 'amount_inr must be a whole number > 0.' });
  await adb.addCredit(u.id, amt, clean(req.body?.reason, 200) || 'Referral reward');
  sendBranded({ to: u.email, subject: `₹${amt.toLocaleString('en-IN')} credit added | Next Imaginations`,
    heading: 'Credit added to your account',
    lines: [`A credit of ₹${amt.toLocaleString('en-IN')} has been added to your account${req.body?.reason ? ` (${req.body.reason})` : ''}.`, 'We will take it off your next invoice.'],
    cta: { label: 'View your account', url: `${SITE()}/profile` } }).catch(() => {});
  res.json({ ok: true });
});

/* ── PDF receipt or invoice for a payment ─────────────────────── */
router.get('/me/payments/:id/invoice.pdf', requireAuth, async (req, res) => {
  const p = await adb.paymentById(req.params.id, req.user.id, req.user.email);
  if (!p) return res.status(404).json({ ok: false, error: 'Payment not found.' });
  const o = p.order_id ? await adb.orderById(p.order_id) : null;
  const pdf = await buildInvoicePDF(p, req.user, o);
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `inline; filename="${invNo(p.id)}.pdf"`);
  res.send(pdf);
});

/* ── Razorpay: active only when keys are configured ──────────── */
const RZP_ID = process.env.RAZORPAY_KEY_ID, RZP_SECRET = process.env.RAZORPAY_KEY_SECRET;
router.post('/me/payments/:id/rzp-order', requireAuth, async (req, res) => {
  if (!RZP_ID || !RZP_SECRET) return res.status(400).json({ ok: false, error: 'Online payments are not enabled yet.' });
  const p = await adb.paymentById(req.params.id, req.user.id, req.user.email);
  if (!p || p.status !== 'pending') return res.status(400).json({ ok: false, error: 'No pending payment found.' });
  if (!(Number(p.amount_inr) * 100 >= 100)) return res.status(400).json({ ok: false, error: 'Amount must be at least ₹1.' });
  const r = await fetch('https://api.razorpay.com/v1/orders', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Basic ' + Buffer.from(`${RZP_ID}:${RZP_SECRET}`).toString('base64') },
    body: JSON.stringify({ amount: p.amount_inr * 100, currency: 'INR', receipt: invNo(p.id) }),
    signal: AbortSignal.timeout(15000),
  });
  const data = await r.json();
  if (!r.ok) return res.status(502).json({ ok: false, error: 'Payment gateway error.' });
  await adb.setPaymentRzpOrder(p, data.id); // ties the checkout to this invoice
  res.json({ ok: true, orderId: data.id, keyId: RZP_ID, amount: p.amount_inr * 100, name: req.user.name, email: req.user.email });
});
router.post('/me/payments/:id/rzp-verify', requireAuth, async (req, res) => {
  if (!RZP_SECRET) return res.status(400).json({ ok: false, error: 'Not enabled.' });
  const p = await adb.paymentById(req.params.id, req.user.id, req.user.email);
  const [order_id, payment_id, signature] = ['order_id', 'payment_id', 'signature'].map((k) => clean(req.body?.[k], 200));
  if (!p || !order_id || !payment_id || !signature) return res.status(400).json({ ok: false, error: 'Invalid request.' });
  const expect = createHmac('sha256', RZP_SECRET).update(order_id + '|' + payment_id).digest('hex');
  if (!safeEq(expect, signature)) return res.status(400).json({ ok: false, error: 'Signature mismatch.' });
  // A genuine signature proves *a* payment happened, not that it was for this
  // invoice. Only a checkout opened for this invoice, at its amount, settles it.
  const r = await settlePayment({ orderId: order_id, paymentId: payment_id, invoiceId: p.id });
  if (!r.found) return res.status(400).json({ ok: false, error: 'That payment was not made for this invoice. If money was deducted, please contact us.' });
  res.json({ ok: true });
});

export default router;
