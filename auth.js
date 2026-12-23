// auth.js: client accounts, the owner's sign-in and the owner's dashboard.
//
// The website is on www.nextimaginations.com and this server on
// api.nextimaginations.com. Browsers treat the two as one site, so a sign-in
// cookie that belongs to the server's own address is still sent when the
// website calls it, and no other subdomain ever sees it.

import { Router } from 'express';
import bcrypt from 'bcryptjs';
import QRCode from 'qrcode';
import { createHash, randomBytes, randomInt, timingSafeEqual, createHmac } from 'node:crypto';
import { sendMail, sendBranded, otpMail, mailConfigured, mailWarning, mailTrouble, mailToday, failedMail, sendAgain, greeting } from './mailer.js';
import { settlePayment } from './settle.js';
import { buildInvoicePDF, invNo } from './receipt.js';
import { mailPayment, payer, plusGst, remind } from './billing.js';
import { makeBackup, backupName, backupReady, backupStatus } from './backup.js';
import { tellOwner, once, recentErrors, reportError } from './alerts.js';
import { visitorIp, visitorKey } from './visitor.js';
import { requireHuman } from './human.js';
import { passwordProblem } from './passwords.js';
import { rzp, createOrder } from './razorpay.js';
import { CONSENT_VERSION } from './consent.js';
import { decrypt } from './crypto-fields.js';
import { ObjectId } from 'mongodb';
import * as adb from './account-db.js';

const IS_PROD = process.env.NODE_ENV === 'production';
// Dev-OTP echoes the code in the HTTP response for local testing ONLY.
const DEV_OTP = !IS_PROD && !mailConfigured && process.env.ALLOW_DEV_OTP === 'true';
if (IS_PROD && !mailConfigured) {
  console.error('\n  ⚠  FATAL: NODE_ENV=production but SMTP is not configured.');
  console.error('     OTP emails cannot be sent. Set SMTP_* in the environment.\n');
  process.exit(1);
}

const router = Router();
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

/* ── sign-in cookies ──────────────────────────────────────────────
   "__Host-" makes the browser itself refuse the cookie unless it is secure and
   belongs to this exact address. Lax keeps it off requests from other websites,
   and server.js also checks where every change comes from. */
const named = (name) => (IS_PROD ? '__Host-' : '') + name;
const COOKIE = named('ni_session'), ADMIN_COOKIE = named('ni_admin'), STEP_COOKIE = named('ni_2step'), SIGNUP_COOKIE = named('ni_signup');
const tail = `; HttpOnly; Path=/; SameSite=Lax${IS_PROD ? '; Secure' : ''}`;
function putCookie(res, name, value, seconds) {
  res.append('Set-Cookie', `${name}=${value}; Max-Age=${seconds}${tail}`);
}
const dropCookie = (res, name) => putCookie(res, name, '', 0);
// Until December 2026 these cookies went to every subdomain. Any that are left are taken away.
router.use((req, res, next) => {
  if (IS_PROD) for (const old of ['ni_session', 'ni_admin', 'ni_2step']) if (readCookie(req, old) !== null || /\/(login|verify-email|otp\/verify|logout)/.test(req.path)) res.append('Set-Cookie', `${old}=; Domain=.nextimaginations.com; Path=/; Max-Age=0; HttpOnly; Secure`);
  next();
});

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
  await adb.createSession(sha(token), userId, visitorIp(req), clean(req.get('user-agent'), 300), via);
  putCookie(res, COOKIE, token, 30 * 86400);
}
async function endSession(res, req) {
  const t = readCookie(req);
  if (t) await adb.revokeSession(sha(t));
  dropCookie(res, COOKIE);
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
async function startTwoStep(res, userId, method, via) {
  const token = randomBytes(32).toString('base64url');
  await adb.createTwoStep(sha(token), userId, method, via);
  putCookie(res, STEP_COOKIE, token, 600);
}
async function twoStepTicket(req, res, method) {
  const token = readCookie(req, STEP_COOKIE);
  const { ticket, exhausted } = token ? await adb.tryTwoStep(sha(token), method) : {};
  const user = ticket ? await adb.userById(ticket.user_id) : null;
  if (user) return { user, via: ticket.via, finish: async () => { await adb.endTwoStep(sha(token)); dropCookie(res, STEP_COOKIE); } };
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

/* ── one-time codes ───────────────────────────────────────────────
   A code is made and stored for every address that is typed in, whether or not
   it has an account. Only the email itself depends on that, and it goes out after
   the visitor has been answered. So the answer and the time it takes are the same
   for everybody, and nobody can find out who is a client. */
const WRONG = { ok: false, error: 'That code is not right, or it has expired. Please check it, or ask for a new one.' };
const TOO_MANY = { ok: false, error: 'Too many codes requested. Please try again in an hour.' };
async function makeCode(email, purpose) {
  if ((await adb.recentOtps(email)) >= 8) return null;
  const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
  await adb.createOtp(email, purpose, sha(code));
  return code;
}
function mailCode(email, code, purpose) {
  const m = otpMail(code, purpose);
  return sendMail({ to: email, subject: m.subject, text: m.text, html: m.html, kind: 'code', stranger: purpose === 'verify' });
}
/** For somebody who is already signed in, or has just given the right password. */
async function issueOtp(email, purpose) {
  const code = await makeCode(email, purpose);
  if (!code) return TOO_MANY;
  mailCode(email, code, purpose);
  return { ok: true, ...mailWarning(), ...(DEV_OTP ? { devOtp: code } : {}) };
}
async function checkOtp(email, purpose, code) {
  const row = await adb.freshOtp(email, purpose);
  if (!row || !(await adb.takeOtpAttempt(row.id)) || !safeEq(sha(clean(code, 6)), row.code_hash) || !(await adb.useOtp(row.id))) return WRONG;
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

async function totpQr(secret, label) {
  const otpauth = `otpauth://totp/${encodeURIComponent(label)}?secret=${secret}&issuer=${encodeURIComponent('Next Imaginations')}&digits=6&period=30&algorithm=SHA1`;
  let qr = null; try { qr = await QRCode.toDataURL(otpauth, { margin: 1, width: 224, color: { dark: '#1C0A1F', light: '#FFFFFF' } }); } catch { /* the key can be typed in instead */ }
  return { otpauth, qr };
}

router.post('/me/totp/setup', requireAuth, async (req, res) => {
  if (req.user.totp_enabled) return res.status(409).json({ ok: false, error: 'An authenticator is already on. Turn it off first (you’ll need your password), then set up the new one.' });
  const secret = base32Encode(randomBytes(20));
  await adb.setTotpPending(req.user.id, secret);
  res.json({ ok: true, secret, ...(await totpQr(secret, 'Next Imaginations (' + req.user.email + ')')) });
});
router.post('/me/totp/enable', requireAuth, async (req, res) => {
  const u = await adb.userById(req.user.id);
  if (u.totp_enabled || !u.totp_pending) return res.status(400).json({ ok: false, error: 'Start the authenticator setup first.' });
  const step = matchTotp(u.totp_pending, req.body?.code);
  if (step === null) return res.status(400).json({ ok: false, error: 'That code is not right. Check your authenticator app and try again.' });
  await adb.enableTotp(req.user.id, u.totp_pending, step);
  securityNote(u, 'An authenticator app was turned on');
  res.json({ ok: true, user: publicUser(await adb.userById(req.user.id)) });
});
router.post('/me/totp/disable', requireAuth, async (req, res) => {
  if (!await bcrypt.compare(String(req.body?.password || ''), req.user.password_hash)) {
    return res.status(401).json({ ok: false, error: 'Enter your password to turn off the authenticator.' });
  }
  await adb.disableTotp(req.user.id);
  securityNote(req.user, 'Your authenticator app was turned off');
  res.json({ ok: true, user: publicUser(await adb.userById(req.user.id)) });
});
router.post('/login/totp', async (req, res) => {
  const t = await twoStepTicket(req, res, 'totp');
  if (!t) return;
  const u = t.user, failKey = 'totp:' + u.id;
  // Counted per account as well as per ticket, so signing in again and again
  // from many addresses does not buy extra guesses.
  if (!(await adb.takeTry(failKey))) return res.status(429).json({ ok: false, error: 'Too many attempts. Please try again in a few minutes.' });
  const step = u.totp_enabled ? matchTotp(u.totp_secret, req.body?.code) : null;
  if (step === null || !(await adb.useTotpStep(u.id, step))) {
    return res.status(400).json({ ok: false, error: step === null ? 'Incorrect code.' : 'That code was already used. Wait for the next one.' });
  }
  await adb.clearAuthFails(failKey);
  await t.finish();
  await startSession(res, req, u.id, t.via);
  res.json({ ok: true, user: publicUser(u) });
});

const notify = (to, subject, text) => sendMail({ to, subject, text }).catch(() => {});
const SITE = () => process.env.PUBLIC_URL || 'https://www.nextimaginations.com';

/** Tells a client that something about their sign-in changed, in case it was not them. */
function securityNote(u, what) {
  const when = new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata', day: 'numeric', month: 'long', hour: 'numeric', minute: '2-digit' });
  sendBranded({
    to: u.email, subject: `${what} | Next Imaginations`, heading: what,
    lines: [`Hello ${greeting(u.name)}, this change was made to your account on ${when} (Indian time).`, 'If it was you, there is nothing to do.', 'If it was not you, please call or WhatsApp us now on +91 89300 06242 and we will secure your account.'],
    cta: { label: 'Check your security settings', url: `${SITE()}/profile#security` },
  }).catch(() => {});
}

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

/* ── sign-up ──────────────────────────────────────────────────────
   The form waits in `signups`, tied to this browser by a cookie, until the code
   from the email is typed in. An address that already has an account gets exactly
   the same answer here, and its owner gets an email that says so. */
async function startSignup(res, email, form, taken) {
  const token = randomBytes(32).toString('base64url');
  const purpose = 'signup:' + await adb.createSignup(sha(token), email, form, taken);
  putCookie(res, SIGNUP_COOKIE, token, 86400);
  return makeCode(email, purpose);
}
async function mailSignup(email, code, taken) {
  if (!taken) return mailCode(email, code, 'verify');
  if (await adb.mayAutoMail(email)) return sendBranded({
    to: email, kind: 'auto', subject: 'You already have an account | Next Imaginations', heading: 'You already have an account',
    lines: ['Somebody, probably you, tried to create an account with this email address. You already have one, so nothing has changed.', 'You can sign in with your password. If you have forgotten it, choose "Email code" on the sign-in page and we will email you a code instead.', 'If it was not you, there is nothing to do.'],
    cta: { label: 'Sign in', url: `${SITE()}/account` },
  });
}
const verifyNext = (code, taken) => ({ ok: true, next: 'verify', ...mailWarning(), ...(DEV_OTP && !taken ? { devOtp: code } : {}) });
router.post('/register', requireHuman, async (req, res) => {
  const b = req.body || {};
  const name = clean(b.name, 120), email = clean(b.email, 200).toLowerCase();
  const password = String(b.password || '');
  if (!name) return res.status(400).json({ ok: false, error: 'Please enter your name.' });
  if (!isEmail(email)) return res.status(400).json({ ok: false, error: 'Please enter a valid email address.' });
  const pwErr = await passwordProblem(password);
  if (pwErr) return res.status(400).json({ ok: false, error: pwErr });
  if (b.consent !== true) {
    return res.status(400).json({ ok: false, error: 'Please accept the Terms of Service and Privacy Policy to create an account.' });
  }
  const refCode = clean(b.ref, 20) || null, [owner, friend, password_hash] = await Promise.all([adb.userByEmail(email), refCode && adb.userByRef(refCode), bcrypt.hash(password, 11)]);
  const taken = Boolean(owner?.email_verified_at);
  const code = await startSignup(res, email, {
    name, phone: clean(b.phone, 30) || null, company: clean(b.company, 200) || null, password_hash,
    consent_version: CONSENT_VERSION, consent_at: adb.nowStr(), marketing_optin: b.marketing === true, referred_by: friend ? refCode : null,
  }, taken);
  if (!code) return res.status(429).json(TOO_MANY);
  res.json(verifyNext(code, taken));
  mailSignup(email, code, taken).catch((e) => reportError('Sign-up email', e));
});

const pendingSignup = async (req, email) => {
  const token = readCookie(req, SIGNUP_COOKIE), s = token ? await adb.signupByToken(sha(token)) : null;
  return s && s.email === email ? s : null;
};
router.post('/verify-email', async (req, res) => {
  const email = clean(req.body?.email, 200).toLowerCase(), s = await pendingSignup(req, email);
  const r = s ? await checkOtp(email, 'signup:' + s.id, req.body?.code) : WRONG;
  if (!r.ok || s.taken) return res.status(400).json(WRONG);
  const id = await adb.openAccount(s);
  if (!id) return res.status(409).json({ ok: false, error: 'This address already has an account. Please sign in.' });
  await adb.claimOrders(id, email);      // safe now: inbox control proven
  await adb.claimPayments(id, email);
  await adb.deleteSignups(email);
  await adb.purgeOtps(email);
  dropCookie(res, SIGNUP_COOKIE);
  await startSession(res, req, id);
  const u = await adb.userById(id);
  sendWelcome(u).catch(() => {});
  return res.json({ ok: true, user: publicUser(u) });
});

router.post('/verify-email/resend', async (req, res) => {
  const email = clean(req.body?.email, 200).toLowerCase(), s = await pendingSignup(req, email);
  if (!s) return res.status(400).json({ ok: false, error: 'That sign-up timed out. Please fill in the form again.' });
  const code = await makeCode(email, 'signup:' + s.id);
  if (!code) return res.status(429).json(TOO_MANY);
  res.json(verifyNext(code, s.taken));
  mailSignup(email, code, s.taken).catch((e) => reportError('Sign-up email', e));
});

/* ── sign-in with a password (and a second step) ──────────────── */
router.post('/login', async (req, res) => {
  const email = clean(req.body?.email, 200).toLowerCase();
  // Ten tries in 15 minutes for one address. The count is in the database, so a restart does not clear it.
  if (!(await adb.takeTry(email))) {
    return res.status(429).json({ ok: false, error: 'Too many attempts. Please try again in a few minutes.' });
  }
  const [u, waiting] = await Promise.all([adb.userByEmail(email), adb.latestSignup(email)]);
  // Somebody who has not typed in their emailed code yet has a form, but no account.
  const form = u?.email_verified_at ? null : waiting?.form || u;
  const hash = (form || u)?.password_hash || '$2a$11$bUtX5ijbXg5M96G2AAPfNulz9GkJ8t3W4iWsBqBPURZs0y7G9.qdy' /* hash of a discarded random value */;
  const good = await bcrypt.compare(String(req.body?.password || ''), hash);
  if (!good || !(form || u)) return res.status(401).json({ ok: false, error: 'Incorrect email or password.' });
  await adb.clearAuthFails(email).catch(() => {});
  if (form) {
    const { name, phone, company, password_hash, consent_version, consent_at, marketing_optin, referred_by } = form;
    const code = await startSignup(res, email, { name, phone: decrypt(phone), company, password_hash, consent_version, consent_at, marketing_optin, referred_by }, false);
    if (!code) return res.status(429).json(TOO_MANY);
    mailCode(email, code, 'verify');
    return res.status(403).json({ ...verifyNext(code), ok: false, email, error: 'Please confirm your email address first. We have sent you a new code.' });
  }
  if (u.totp_enabled) {
    await startTwoStep(res, u.id, 'totp', 'password');
    return res.json({ ok: true, next: 'totp' }); // verify via authenticator app
  }
  if (u.mfa_enabled) {
    const sent = await issueOtp(email, 'mfa');
    if (!sent.ok) return res.status(429).json(sent);
    await startTwoStep(res, u.id, 'mfa', 'password');
    return res.json({ ...sent, next: 'mfa' });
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

/* ── sign-in with an emailed code ─────────────────────────────── */
router.post('/otp/request', async (req, res) => {
  const email = clean(req.body?.email, 200).toLowerCase();
  if (!isEmail(email)) return res.status(400).json({ ok: false, error: 'Please enter a valid email address.' });
  const u = await adb.userByEmail(email), code = await makeCode(email, 'login');
  if (!code) return res.status(429).json(TOO_MANY);
  res.json({ ok: true, message: 'If this address has an account, a sign-in code is on its way.', ...mailWarning(), ...(DEV_OTP && u ? { devOtp: code } : {}) });
  if (u) mailCode(email, code, 'login');
});

router.post('/otp/verify', async (req, res) => {
  const email = clean(req.body?.email, 200).toLowerCase();
  const u = await adb.userByEmail(email), r = await checkOtp(email, 'login', req.body?.code);
  if (!r.ok || !u) return res.status(400).json(WRONG);
  await adb.purgeOtps(email, 'login');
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
  const pwErr = await passwordProblem(next);
  if (pwErr) return res.status(400).json({ ok: false, error: pwErr });
  await adb.setPassword(await bcrypt.hash(String(next), 11), req.user.id);
  await adb.revokeAll(req.user.id);            // sign out other sessions
  await startSession(res, req, req.user.id);   // keep the current device signed in
  securityNote(req.user, 'Your password was changed');
  return res.json({ ok: true });
});

/* ── MFA (email-OTP second factor) ────────────────────────────── */
router.post('/me/mfa/request', requireAuth, async (req, res) => {
  const sent = await issueOtp(req.user.email, 'mfa');
  return res.status(sent.ok ? 200 : 429).json(sent);
});
router.post('/me/mfa', requireAuth, async (req, res) => {
  const enable = req.body?.enable === true;
  if (!enable && !await bcrypt.compare(String(req.body?.password || ''), req.user.password_hash)) {
    return res.status(401).json({ ok: false, error: 'Enter your password to turn off two-step verification.' });
  }
  const r = await checkOtp(req.user.email, 'mfa', req.body?.code);
  if (!r.ok) return res.status(400).json(r);
  await adb.setMfa(enable ? 1 : 0, req.user.id);
  securityNote(req.user, `Two-step sign-in was turned ${enable ? 'on' : 'off'}`);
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
  const u = req.user, plain = ({ _id, user_id, token_hash, ...x }) => x;
  const [orders, payments, enquiries, tickets, signIns, credits] = await Promise.all([
    adb.ordersByUser(u.id, u.email), adb.paymentsByUser(u.id, u.email), adb.enquiriesByEmail(u.email), adb.ticketsByUser(u.id), adb.listSessions(u.id), adb.creditsByUser(u.id)]);
  const supportRequests = await Promise.all(tickets.map(async (t) => ({ subject: t.subject, status: t.status, created_at: t.created_at, messages: await adb.repliesFor(t.id) })));
  res.setHeader('Content-Disposition', 'attachment; filename="my-data-next-imaginations.json"');
  res.json({
    exportedAt: new Date().toISOString(),
    account: publicUser(u),
    consent: { version: u.consent_version, givenAt: u.consent_at, marketingEmails: Boolean(u.marketing_optin) },
    orders: orders.map(plain), payments: payments.map(plain), enquiries: enquiries.map(plain),
    supportRequests, signIns: signIns.map(plain), credits,
  });
});

/* ── account deletion (right to erasure) ──────────────────────── */
router.post('/me/delete/request', requireAuth, async (req, res) => {
  const sent = await issueOtp(req.user.email, 'delete');
  return res.status(sent.ok ? 200 : 429).json(sent);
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
  tellOwner(`[Ticket ${id}] ${subject}`, `From ${req.user.name} <${req.user.email}>:\n\n${body}`);
  res.json({ ok: true, id });
});
router.post('/me/tickets/:id/reply', requireAuth, async (req, res) => {
  const t = await adb.ticketById(req.params.id, req.user.id);
  if (!t) return res.status(404).json({ ok: false, error: 'Ticket not found.' });
  const body = clean(req.body?.body, 4000);
  if (!body) return res.status(400).json({ ok: false, error: 'Message is required.' });
  await adb.addReply(t.id, 'client', body);
  await adb.touchTicket('open', t.id);
  tellOwner(`[Ticket ${t.id}] client replied`, body);
  res.json({ ok: true });
});

/* ── the owner's sign-in ──────────────────────────────────────────
   The admin password (ADMIN_TOKEN in Render) is accepted in one place, here. It
   buys a sign-in that lasts seven days, or until the password changes. */
const adminPw = () => process.env.ADMIN_TOKEN || '';
const pwMark = () => sha('admin-sign-in|' + adminPw());
const isAdminPassword = (pw) => Boolean(adminPw()) && safeEq(sha(pw || ''), sha(adminPw()));
const adminHash = (req) => { const t = readCookie(req, ADMIN_COOKIE); return t ? sha(t) : null; };
async function requireAdmin(req, res, next) {
  const h = adminHash(req);
  if (h && await adb.adminSessionValid(h, pwMark())) return next();
  res.status(401).json({ ok: false, error: 'Unauthorized' });
}
// Set ADMIN_AUTHENTICATOR=off in Render to get in if the phone and the recovery codes are both lost.
const authenticator = async () => { const a = await adb.adminSettings(); return a.totp_secret && process.env.ADMIN_AUTHENTICATOR !== 'off' ? a : null; };
const SLOW_DOWN = { ok: false, error: 'Too many attempts. Please try again in 15 minutes.' };

router.post('/admin/login', async (req, res) => {
  const who = 'admin:' + visitorKey(req);
  if (!(await adb.takeTry(who))) {
    if (await once('admin-guess:' + new Date().toISOString().slice(0, 10))) tellOwner('Somebody is guessing the admin password',
      `Ten wrong tries at the admin password came from the address ${visitorIp(req)}. That address is now blocked for 15 minutes at a time.\n\nIf it was you, wait 15 minutes. If it was not, nobody got in, but please check that the password is long and random, and that the authenticator is on (dashboard, System). To end every sign-in at once, change ADMIN_TOKEN in Render.\n\nYou will get at most one of these emails a day.`);
    return res.status(429).json(SLOW_DOWN);
  }
  if (!isAdminPassword(req.body?.password)) return res.status(401).json({ ok: false, error: 'Incorrect admin password.' });
  await adb.clearAuthFails(who);
  const a = await authenticator(), code = clean(req.body?.code, 20).toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (a) {
    if (!code) return res.json({ ok: false, next: 'code' });
    if (!(await adb.takeTry('admin-code'))) return res.status(429).json(SLOW_DOWN);
    const step = /^\d{6}$/.test(code) ? matchTotp(a.totp_secret, code) : null;
    if (!(step === null ? await adb.useAdminRecovery(sha(code)) : await adb.useAdminStep(step))) return res.status(401).json({ ok: false, next: 'code', error: 'That code is not right, or it was already used. Wait for the next one and try again.' });
    await adb.clearAuthFails('admin-code');
  }
  const t = randomBytes(32).toString('base64url');
  await adb.createAdminSession(sha(t), pwMark(), visitorIp(req), clean(req.get('user-agent'), 300));
  putCookie(res, ADMIN_COOKIE, t, 7 * 86400);
  res.json({ ok: true });
});
router.post('/admin/logout', async (req, res) => {
  const h = adminHash(req);
  if (h) await adb.revokeAdminSession(h);
  dropCookie(res, ADMIN_COOKIE);
  res.json({ ok: true });
});
router.post('/admin/sign-out-everywhere', requireAdmin, async (req, res) => { await adb.revokeAdminSessions(adminHash(req)); res.json({ ok: true }); });

/* the owner's authenticator app: set up, confirm, turn off */
const wrongPw = { ok: false, error: 'Enter your admin password.' };
router.post('/admin/totp/setup', requireAdmin, async (req, res) => {
  if (!isAdminPassword(req.body?.password)) return res.status(401).json(wrongPw);
  const secret = base32Encode(randomBytes(20));
  await adb.setAdminTotpPending(secret); // the sign-in changes only once a code from it has been confirmed
  res.json({ ok: true, secret, ...(await totpQr(secret, 'Next Imaginations admin')) });
});
router.post('/admin/totp/enable', requireAdmin, async (req, res) => {
  const { totp_pending } = await adb.adminSettings(), step = matchTotp(totp_pending, req.body?.code);
  if (!totp_pending || step === null) return res.status(400).json({ ok: false, error: 'That code is not right. Check your authenticator app and try again.' });
  const recovery = Array.from({ length: 8 }, () => base32Encode(randomBytes(7)).slice(0, 10).replace(/(.{5})/, '$1-'));
  await adb.setAdminTotp(totp_pending, step, recovery.map((x) => sha(x.replace('-', ''))));
  await adb.revokeAdminSessions(adminHash(req));
  tellOwner('The admin authenticator was turned on', 'Signing in to the dashboard now needs a code from your authenticator app as well as the password. If this was not you, change ADMIN_TOKEN in Render now.');
  res.json({ ok: true, recovery }); // shown once, never stored readable
});
router.post('/admin/totp/disable', requireAdmin, async (req, res) => {
  if (!isAdminPassword(req.body?.password)) return res.status(401).json(wrongPw);
  await adb.setAdminTotp(null, 0, []);
  tellOwner('The admin authenticator was turned off', 'Signing in to the dashboard now needs only the password. If this was not you, change ADMIN_TOKEN in Render now.');
  res.json({ ok: true });
});

/* ── the owner's dashboard ────────────────────────────────────── */
const listOf = (key, read) => async (req, res) => { const { rows, next, total } = await read(clean(req.query.before, 80)); res.json({ ok: true, [key]: rows, next, total }); };
router.get('/admin/me', requireAdmin, (_req, res) => res.json({ ok: true, admin: true }));
router.get('/admin/stats', requireAdmin, async (_req, res) => res.json({ ok: true, stats: await adb.adminStats() }));
router.get('/admin/leads', requireAdmin, listOf('leads', adb.adminAllEnquiries));
router.patch('/admin/leads/:id', requireAdmin, async (req, res) => {
  const status = clean(req.body?.status, 40);
  const allowed = ['new', 'contacted', 'quoted', 'won', 'lost', 'closed'];
  if (!allowed.includes(status)) return res.status(400).json({ ok: false, error: `status must be one of: ${allowed.join(', ')}` });
  const ok = await adb.setEnquiryStatus(req.params.id, status);
  res.json({ ok });
});
router.get('/admin/orders/all', requireAdmin, listOf('orders', adb.adminAllOrders));
router.get('/admin/payments/all', requireAdmin, listOf('payments', adb.adminAllPayments));
router.get('/admin/tickets/all', requireAdmin, listOf('tickets', adb.adminAllTickets));
router.get('/admin/clients', requireAdmin, listOf('clients', adb.adminAllClients));
router.get('/admin/subscribers', requireAdmin, async (_req, res) => res.json({ ok: true, subscribers: await adb.adminSubscribers() }));

/* how the website itself is doing */
router.get('/admin/system', requireAdmin, async (req, res) => {
  const [today, failed, backup, errors, settings, sessions] = await Promise.all([mailToday(), failedMail(), backupStatus(), recentErrors(), adb.adminSettings(), adb.adminSessions(pwMark(), adminHash(req))]);
  res.json({ ok: true, mail: { ...today, trouble: mailTrouble(), failed }, backup, errors,
    security: { authenticator: Boolean(settings.totp_secret), skipped: process.env.ADMIN_AUTHENTICATOR === 'off', recovery_left: settings.recovery?.length || 0, sessions } });
});
const mailId = (req) => (ObjectId.isValid(req.params.id) ? new ObjectId(req.params.id) : null);
router.post('/admin/mail/:id/retry', requireAdmin, async (req, res) => {
  const r = await sendAgain(mailId(req));
  if (r === null) return res.status(404).json({ ok: false, error: 'That email has already been sent or removed.' });
  res.json(r ? { ok: true } : { ok: false, error: 'The email service refused it again. It stays in the list.' });
});
router.post('/admin/mail/:id/remove', requireAdmin, async (req, res) => { const id = mailId(req); if (id) await adb.removeMail(id); res.json({ ok: true }); });
router.get('/admin/backup', requireAdmin, async (_req, res) => {
  if (!backupReady) return res.status(400).json({ ok: false, error: 'Backups need ENCRYPTION_KEY to be set in Render.' });
  const { file } = await makeBackup();
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${backupName()}"`);
  res.setHeader('Cache-Control', 'no-store');
  res.send(file);
});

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
  tellOwner(`Order created: ${title} (₹${amount.toLocaleString('en-IN')})`, `For ${email || 'no account'}.`);
  res.json({ ok: true, id, emailed: !!email && (status === 'quoted' || status === 'active') });
});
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
  const { u, email } = await payer(p);
  await mailPayment(p, u, email);
  tellOwner(`Payment marked as ${to}: ₹${Number(p.amount_inr).toLocaleString('en-IN')}`, `For ${email || 'no account'} (${invNo(p.id)}).${to === 'refunded' ? ' This only records the refund. Send the money from Razorpay or your bank.' : ''}`);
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
  const due_on = clean(b.due_on, 10) || null;
  if (due_on && (!/^\d{4}-\d{2}-\d{2}$/.test(due_on) || Number.isNaN(Date.parse(due_on)))) return res.status(400).json({ ok: false, error: 'due_on must be a date.' });
  const p = {
    user_id: u ? u.id : null, order_id: clean(b.order_id, 40) || null, email: email || null,
    amount_inr: amount, method,
    reference: clean(b.reference, 120) || null, status, due_on,
    paid_at: clean(b.paid_at, 40) || adb.nowStr(),
  };
  const id = await adb.createPayment(p);
  await mailPayment({ ...p, id }, u, email);
  tellOwner(`Payment recorded: ₹${amount.toLocaleString('en-IN')}`, `For ${email || 'no account'} (${status}).`);
  res.json({ ok: true, id, emailed: !!email });
});
router.post('/admin/payments/:id/remind', requireAdmin, async (req, res) => {
  const r = await remind(req.params.id);
  if (!r) return res.status(400).json({ ok: false, error: 'A reminder can go out once a day, and only for an unpaid invoice.' });
  res.json({ ok: true, ...r });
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

/* correcting a project. The client sees the change in their account, and no email goes out. */
router.patch('/admin/orders/:id', requireAdmin, async (req, res) => {
  const b = req.body || {}, set = {};
  if (b.title !== undefined) { set.title = clean(b.title, 200); if (!set.title) return res.status(400).json({ ok: false, error: 'A project needs a title.' }); }
  if (b.amount_inr !== undefined) { set.amount_inr = parseAmount(b.amount_inr); if (set.amount_inr === null) return res.status(400).json({ ok: false, error: 'The amount must be a whole number, 0 or more.' }); }
  if (b.service !== undefined) set.service = clean(b.service, 120) || null;
  if (b.notes !== undefined) set.notes = clean(b.notes, 2000) || null;
  if (!Object.keys(set).length) return res.status(400).json({ ok: false, error: 'There is nothing to change.' });
  const o = await adb.editOrder(req.params.id, set);
  if (!o) return res.status(404).json({ ok: false, error: 'No project with that id.' });
  res.json({ ok: true, order: { id: o.id, title: o.title, service: o.service, amount_inr: o.amount_inr, notes: o.notes } });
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
router.post('/me/payments/:id/rzp-order', requireAuth, async (req, res) => {
  if (!rzp.on) return res.status(400).json({ ok: false, error: 'Online payments are not enabled yet.' });
  const p = await adb.paymentById(req.params.id, req.user.id, req.user.email);
  if (!p || p.status !== 'pending') return res.status(400).json({ ok: false, error: 'No pending payment found.' });
  if (!(Number(p.amount_inr) * 100 >= 100)) return res.status(400).json({ ok: false, error: 'Amount must be at least ₹1.' });
  let data;
  try { data = await createOrder(p.amount_inr, invNo(p.id)); }
  catch (e) { await reportError('Starting an invoice payment', e); return res.status(502).json({ ok: false, error: 'We could not start the payment. Nothing has been charged. Please try again in a minute.' }); }
  await adb.setPaymentRzpOrder(p, data.id); // ties the checkout to this invoice
  res.json({ ok: true, orderId: data.id, keyId: rzp.keyId, amount: p.amount_inr * 100, name: req.user.name, email: req.user.email });
});
router.post('/me/payments/:id/rzp-verify', requireAuth, async (req, res) => {
  if (!rzp.on) return res.status(400).json({ ok: false, error: 'Not enabled.' });
  const p = await adb.paymentById(req.params.id, req.user.id, req.user.email);
  const [order_id, payment_id, signature] = ['order_id', 'payment_id', 'signature'].map((k) => clean(req.body?.[k], 200));
  if (!p || !order_id || !payment_id || !signature) return res.status(400).json({ ok: false, error: 'Invalid request.' });
  const expect = createHmac('sha256', rzp.secret).update(order_id + '|' + payment_id).digest('hex');
  if (!safeEq(expect, signature)) return res.status(400).json({ ok: false, error: 'Signature mismatch.' });
  // A genuine signature proves *a* payment happened, not that it was for this
  // invoice. Only a checkout opened for this invoice, at its amount, settles it.
  const r = await settlePayment({ orderId: order_id, paymentId: payment_id, invoiceId: p.id });
  if (!r.found) return res.status(400).json({ ok: false, error: 'That payment was not made for this invoice. If money was deducted, please contact us.' });
  res.json({ ok: true });
});

export default router;
