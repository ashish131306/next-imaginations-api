// server.js: Next Imaginations enquiry API (Render + MongoDB Atlas build).
//
// API-only: the static site lives on Vercel. Endpoints:
//
//   GET   /api/health         : liveness probe (used by Render health checks)
//   POST  /api/enquiries      : record a contact-form or bundle-builder enquiry
//   GET   /api/enquiries      : list enquiries      (Bearer ADMIN_TOKEN)
//   PATCH /api/enquiries/:id  : update lead status  (Bearer ADMIN_TOKEN)
//
// Data lives in MongoDB (Atlas in production): the service itself is
// stateless, so it needs no persistent disk and restarts are harmless.

import 'dotenv/config';
import express from 'express';
import { connectDb, createEnquiry, listEnquiries, countEnquiries, setStatus, closeDb } from './db.js';
import { recordPageview, addSubscriber, removeSubscriber } from './db.js';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { ensureAccountIndexes, createPendingPayment, mayAutoMail } from './account-db.js';
import { settlePayment } from './settle.js';
import { safeFetch, RefusedAddress } from './safe-fetch.js';
import { asyncRoutes } from './async-routes.js';
import authRouter, { adminAuthOk } from './auth.js';
import { verifyMail, mailConfigured, sendMail, sendBranded, greeting } from './mailer.js';
import { encryptionReady } from './crypto-fields.js';

const app = asyncRoutes(express());
const PORT = process.env.PORT || 3000;

// Render sits behind a proxy: this makes req.ip the real client IP,
// which the per-IP rate limiter below depends on.
app.set('trust proxy', 1);
app.disable('x-powered-by');

app.use((req, res, next) => {
  if ((req.headers['x-forwarded-proto'] || '').includes('https')) {
    res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
  }
  // A JSON/PDF API never needs to run scripts, be framed, or be embedded
  // cross-origin: say so explicitly on every response.
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-site');
  next();
});

app.use(express.json({ limit: '64kb', verify: (req, _res, buf) => { req.rawBody = buf; } }));

/* ------------------------------------------------ Email automation ----- */
// Where new-lead alerts go, and a nicely formatted brand contact block.
const OWNER_EMAIL = process.env.NOTIFY_EMAIL || process.env.SMTP_USER || 'nextimaginations@gmail.com';
const SITE_URL = process.env.PUBLIC_URL || 'https://www.nextimaginations.com';
const inr = (n) => '₹' + Number(n || 0).toLocaleString('en-IN');

// Optional WhatsApp owner alerts via the official Cloud API. Dormant until
// WHATSAPP_TOKEN, WHATSAPP_PHONE_ID and OWNER_WHATSAPP are set: email is the
// default, always-on channel. (Business-initiated messages need an approved
// template; set WHATSAPP_TEMPLATE to use one, otherwise a plain text is sent,
// which delivers if you've messaged the number in the last 24h.)
const WA = {
  token: process.env.WHATSAPP_TOKEN,
  phoneId: process.env.WHATSAPP_PHONE_ID,
  to: (process.env.OWNER_WHATSAPP || '').replace(/[^0-9]/g, ''),
  template: process.env.WHATSAPP_TEMPLATE || '',
};
function notifyWhatsApp(text) {
  if (!WA.token || !WA.phoneId || !WA.to) return; // not configured: skip silently
  const body = WA.template
    ? { messaging_product: 'whatsapp', to: WA.to, type: 'template',
        template: { name: WA.template, language: { code: 'en' }, components: [{ type: 'body', parameters: [{ type: 'text', text: text.slice(0, 900) }] }] } }
    : { messaging_product: 'whatsapp', to: WA.to, type: 'text', text: { body: text.slice(0, 4000) } };
  fetch(`https://graph.facebook.com/v21.0/${WA.phoneId}/messages`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${WA.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  }).then(async (r) => { if (!r.ok) console.error('[whatsapp] send failed:', (await r.text()).slice(0, 200)); })
    .catch((e) => console.error('[whatsapp] error:', e.message));
}

// Fire-and-forget: e-mail must never delay or break the API response.
function notifyNewEnquiry(lead) {
  const first = greeting(lead.name);
  const src = lead.source || 'contact';

  // (a) Owner alert: full lead detail, one-tap reply.
  const detail = [
    `New ${src} enquiry from ${lead.name} <${lead.email}>.`,
    lead.company ? `Company: ${lead.company}` : null,
    lead.interest ? `Interest: ${lead.interest}` : null,
    lead.budget ? `Budget: ${lead.budget}` : null,
    lead.timeline ? `Timeline: ${lead.timeline}` : null,
    Array.isArray(lead.services) && lead.services.length ? `Services: ${lead.services.join(', ')}` : null,
    lead.estimate && (lead.estimate.once || lead.estimate.monthly)
      ? `Estimate: ${lead.estimate.once ? inr(lead.estimate.once) + ' one-time' : ''}${lead.estimate.monthly ? ' + ' + inr(lead.estimate.monthly) + '/mo' : ''}` : null,
    '',
    'Message:',
    lead.message || '(none)',
  ].filter((x) => x !== null);
  sendBranded({
    to: OWNER_EMAIL,
    subject: `New ${src} enquiry from ${lead.name}`,
    heading: `New enquiry from ${lead.name}`,
    lines: detail,
    cta: { label: `Reply to ${first}`, url: `mailto:${lead.email}?subject=Re:%20your%20enquiry%20to%20Next%20Imaginations` },
  }).catch((e) => console.error('[mail] owner notify failed:', e.message));

  // Optional WhatsApp ping to the owner (dormant unless configured).
  notifyWhatsApp(`New ${src} enquiry from ${lead.name} (${lead.email}). ${lead.message ? '“' + String(lead.message).slice(0, 140) + '”' : ''}`);

  // (b) Auto-acknowledgment to the person who wrote in.
  const ackLines = [
    `We have received your message, and one of our team will reply within one business day.`,
    `If it is urgent, please call or WhatsApp us on +91 89300 06242. Our office hours are Monday to Saturday, 9am to 7pm IST.`,
  ];
  if (src === 'bundle') ackLines.push('Our reply will include a fixed quote for the services you selected.');
  mayAutoMail(lead.email).then((ok) => ok && sendBranded({
    to: lead.email,
    subject: 'We have received your enquiry | Next Imaginations',
    heading: `Hello ${first}, thank you for contacting us`,
    lines: ackLines,
    cta: { label: 'See our work', url: `${SITE_URL}/work` },
  })).catch((e) => console.error('[mail] ack failed:', e.message));
}

// Site-check tool: e-mail the actual scan report to the visitor + alert owner.
function notifySiteCheck({ email, url, score, ms, checks }) {
  const passed = checks.filter((c) => c.ok).length;
  const failing = checks.filter((c) => !c.ok);
  const reportLines = [
    `Here are the results of the website check you ran for ${url}.`,
    `Score: ${score} out of 100. ${passed} of ${checks.length} checks passed, and the first response took ${ms} ms.`,
  ];
  if (failing.length) {
    reportLines.push('', 'What to fix first:');
    failing.slice(0, 6).forEach((c) => reportLines.push(`${c.k}: ${c.tip}`));
  } else {
    reportLines.push('', 'Your website passed all the checks we run.');
  }
  reportLines.push('', failing.length ? 'If you would like us to fix these, reply to this email or call +91 89300 06242. We will send you a fixed quote.' : 'If you have any questions, reply to this email or call +91 89300 06242.');
  mayAutoMail(email).then((ok) => ok && sendBranded({
    to: email,
    subject: `Your website check: ${score} out of 100`,
    heading: `Your website scored ${score} out of 100`,
    lines: reportLines,
    cta: { label: 'Get a fixed quote', url: `${SITE_URL}/contact#enquiry` },
  })).catch((e) => console.error('[mail] site-check report failed:', e.message));

  sendMail({
    to: OWNER_EMAIL,
    subject: `Website check: ${email} scored ${score}/100`,
    text: `${email} ran the free site check on ${url} and scored ${score}/100. Follow up within a business day.`,
  }).catch((e) => console.error('[mail] site-check owner notify failed:', e.message));
}

/* ---------------------------------------------------------------- CORS --- */

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS ||
  'https://nextimaginations.com,https://www.nextimaginations.com')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

function originAllowed(origin) {
  // Exact matches only. Anyone can publish a page on *.vercel.app, and an allowed
  // origin can read a signed-in visitor's data. To try a preview deployment, add
  // its full address to ALLOWED_ORIGINS.
  return ALLOWED_ORIGINS.includes(origin);
}

app.use((req, res, next) => {
  const origin = req.headers.origin;
  res.vary('Origin');
  if (origin && originAllowed(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Access-Control-Max-Age', '86400');
  }
  if (req.method === 'OPTIONS') return res.status(204).end();
  next();
});

/* -------------------------------------------------- Per-IP rate limiter --- */

const WINDOW_MS = 60_000; // 1 minute

function makeLimiter(maxHits, message = 'Too many requests. Please try again shortly.') {
  const hits = new Map();
  setInterval(() => {
    const cutoff = Date.now() - WINDOW_MS;
    for (const [ip, arr] of hits) {
      const fresh = arr.filter((t) => t > cutoff);
      if (fresh.length) hits.set(ip, fresh);
      else hits.delete(ip);
    }
  }, WINDOW_MS).unref();
  return function limiter(req, res, next) {
    const ip = req.ip || 'unknown';
    const now = Date.now();
    const arr = (hits.get(ip) || []).filter((t) => t > now - WINDOW_MS);
    arr.push(now);
    hits.set(ip, arr);
    if (arr.length > maxHits) {
      return res.status(429).json({ ok: false, error: message });
    }
    next();
  };
}
// The account dashboard fires ~9 API calls per page-load, so the general
// limit must comfortably allow a few loads per minute. Overridable via env.
const rateLimit = makeLimiter(Number(process.env.RATE_LIMIT_GENERAL || 60));
const authLimiter = makeLimiter(Number(process.env.RATE_LIMIT_AUTH || 10), 'Too many attempts. Please wait a minute.');

/* ----------------------------------------------------------- Admin auth --- */

function requireAdmin(req, res, next) {
  if (!adminAuthOk(req)) return res.status(401).json({ ok: false, error: 'Unauthorised.' });
  next();
}

/* ---------------------------------------------------------------- Routes --- */

app.get('/api/health', async (_req, res) => {
  try {
    await countEnquiries(); // round-trips the database
    res.json({ ok: true, service: 'next-imaginations-api', db: 'ok' });
  } catch {
    res.status(503).json({ ok: false, error: 'Database unreachable.' });
  }
});

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// Deep-copy a client-supplied object, dropping any key that starts with '$'
// or contains '.', so nothing operator-shaped is ever stored.
function sanitizeObj(v, depth = 0) {
  if (depth > 4 || v === null || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.slice(0, 24).map((x) => sanitizeObj(x, depth + 1));
  const out = {};
  for (const [k, val] of Object.entries(v)) {
    if (k.startsWith('$') || k.includes('.')) continue;
    out[k.slice(0, 64)] = sanitizeObj(val, depth + 1);
  }
  return out;
}

function sanitizeMeta(m) {
  if (!m || typeof m !== 'object') return {};
  const s = (v, n) => (v == null ? null : (String(v).trim().slice(0, n) || null));
  const out = {};
  if (m.utm && typeof m.utm === 'object') {
    const u = {};
    ['source', 'medium', 'campaign', 'term', 'content'].forEach((k) => { const v = s(m.utm[k], 100); if (v) u[k] = v; });
    if (Object.keys(u).length) out.utm = u;
  }
  out.referrer = s(m.referrer, 200);
  out.landing = s(m.landing, 200);
  out.channel = s(m.channel, 80);
  return out;
}

app.post('/api/enquiries', rateLimit, async (req, res) => {
  const b = req.body || {};

  // Honeypot: real users never fill the hidden "website" field.
  // Bots do: respond as if it worked, store nothing.
  if (typeof b.website === 'string' && b.website.trim() !== '') {
    return res.json({ ok: true });
  }

  const name = String(b.name || '').trim().slice(0, 120);
  const email = String(b.email || '').trim().slice(0, 200);
  const message = String(b.message || '').trim().slice(0, 5000);
  const budget = b.budget ? String(b.budget).trim().slice(0, 60) : null;
  const timeline = b.timeline ? String(b.timeline).trim().slice(0, 60) : null;
  const meta = sanitizeMeta(b.meta);

  const errors = [];
  if (name.length < 2) errors.push('Please tell us your name.');
  if (!EMAIL_RE.test(email)) errors.push('That email address does not look valid.');
  if (message.length < 5) errors.push('Please include a short message.');
  if (errors.length) return res.status(400).json({ ok: false, errors });

  try {
    const id = await createEnquiry({
      name,
      email,
      company: b.company ? String(b.company).trim().slice(0, 200) : null,
      interest: b.interest ? String(b.interest).trim().slice(0, 200) : null,
      message,
      source: b.source ? String(b.source).trim().slice(0, 40) : 'contact',
      services: Array.isArray(b.services) ? sanitizeObj(b.services) : null,
      estimate: b.estimate && typeof b.estimate === 'object' ? sanitizeObj(b.estimate) : null,
      budget,
      timeline,
      utm: meta.utm || null,
      referrer: meta.referrer || null,
      landing: meta.landing || null,
      channel: meta.channel || null,
      ip: req.ip || null,
      user_agent: String(req.headers['user-agent'] || '').slice(0, 300) || null,
    });

    // Owner alert + auto-acknowledgment (async; never blocks the response).
    notifyNewEnquiry({ id, name, email,
      company: b.company ? String(b.company).trim().slice(0, 200) : null,
      interest: b.interest ? String(b.interest).trim().slice(0, 200) : null,
      message, budget, timeline, source: b.source ? String(b.source).trim().slice(0, 40) : 'contact',
      services: Array.isArray(b.services) ? sanitizeObj(b.services) : null,
      estimate: b.estimate && typeof b.estimate === 'object' ? sanitizeObj(b.estimate) : null });

    res.status(201).json({ ok: true, id });
  } catch (err) {
    console.error('createEnquiry failed:', err.message);
    res.status(500).json({ ok: false, error: 'Could not save your enquiry. Please try again or call us directly.' });
  }
});

app.get('/api/enquiries', requireAdmin, async (_req, res) => {
  try {
    res.json({ ok: true, enquiries: await listEnquiries() });
  } catch (err) {
    console.error('listEnquiries failed:', err.message);
    res.status(500).json({ ok: false, error: 'Could not read enquiries.' });
  }
});

app.patch('/api/enquiries/:id', requireAdmin, async (req, res) => {
  const status = String(req.body?.status || '').trim();
  const allowed = ['new', 'contacted', 'in-progress', 'won', 'closed'];
  if (!allowed.includes(status)) {
    return res.status(400).json({ ok: false, error: `Status must be one of: ${allowed.join(', ')}` });
  }
  try {
    const found = await setStatus(req.params.id, status);
    if (!found) return res.status(404).json({ ok: false, error: 'No enquiry with that id.' });
    res.json({ ok: true });
  } catch {
    res.status(400).json({ ok: false, error: 'Invalid enquiry id.' });
  }
});


/* -------------------------------------------------------- Account API --- */

// Public runtime config for the account UI (Razorpay key when enabled).
app.get('/api/config', (_req, res) => res.json({ ok: true, rzpKey: process.env.RAZORPAY_KEY_ID || null }));

// CSRF defence for the cookie-authenticated account routes: a mutating
// request that carries a browser Origin must come from an allowed origin.
// (Bearer-token admin calls and non-browser clients send no Origin.)
app.use('/api/auth', (req, res, next) => {
  if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && !(req.headers.authorization || '').startsWith('Bearer ')) {
    const origin = req.headers.origin;
    if (origin && !originAllowed(origin)) {
      return res.status(403).json({ ok: false, error: 'Cross-site request refused.' });
    }
  }
  next();
});

// Tighter limiter on credential endpoints, general limiter elsewhere.
app.use('/api/auth', (req, res, next) => {
  if (/^\/(register|login(\/(mfa|totp))?|otp\/(request|verify)|verify-email(\/resend)?|admin\/login)$/.test(req.path)) {
    return authLimiter(req, res, next);
  }
  return rateLimit(req, res, next);
});

app.use('/api/auth', authRouter);

/* ------------------------------------------------ Site support routes --- */
// Ported from the full v12 server so the static site keeps working:
// founding-spots counter, page-view beacon, and the site-check lead magnet.

app.get('/api/spots', (_req, res) => {
  const left = Number(process.env.SPOTS_LEFT ?? 25);
  res.json({ ok: true, left: Number.isFinite(left) ? left : 25 });
});

// Newsletter subscribe (footer). Stores the address and sends a warm welcome;
// the owner is copied so the list can be worked manually too.
app.post('/api/newsletter', rateLimit, async (req, res) => {
  const b = req.body || {};
  if (typeof b.website === 'string' && b.website.trim() !== '') return res.json({ ok: true, message: 'Thanks for subscribing.' }); // honeypot
  const email = String(b.email || '').trim().toLowerCase().slice(0, 200);
  if (!EMAIL_RE.test(email)) return res.status(400).json({ ok: false, error: 'That email address does not look valid.' });
  try {
    const isNew = await addSubscriber(email);
    if (isNew) {
      if (await mayAutoMail(email)) sendBranded({
        to: email,
        subject: 'You are subscribed | Next Imaginations',
        heading: 'Thank you for subscribing',
        lines: [
          'Once a month we send one practical security or technology tip and one short case study.',
          `To stop these emails at any time: ${SITE_URL}/unsubscribe`,
          'If you need help with something now, reply to this email and our team will get back to you.',
        ],
        cta: { label: 'See our services', url: `${SITE_URL}/services` },
      }).catch((e) => console.error('[mail] newsletter welcome failed:', e.message));
      sendMail({ to: OWNER_EMAIL, subject: `New subscriber: ${email}`, text: `${email} subscribed to the newsletter.` }).catch(() => {});
    }
    res.json({ ok: true, message: isNew ? 'You are subscribed. Please check your inbox.' : 'You are already subscribed.' });
  } catch (err) {
    console.error('newsletter subscribe failed:', err.message);
    res.status(500).json({ ok: false, error: 'Could not subscribe right now. Please try again shortly.' });
  }
});

// Leaving takes one step, like joining did.
app.post('/api/newsletter/unsubscribe', rateLimit, async (req, res) => {
  const raw = req.body?.email;
  const email = typeof raw === 'string' ? raw.trim().toLowerCase().slice(0, 200) : '';
  if (!EMAIL_RE.test(email)) return res.status(400).json({ ok: false, error: 'That email address does not look valid.' });
  try { await removeSubscriber(email); res.json({ ok: true }); }
  catch (err) {
    console.error('newsletter unsubscribe failed:', err.message);
    res.status(500).json({ ok: false, error: 'Could not remove that address right now. Please try again shortly.' });
  }
});

/* ------------------------------------------------- Public payments ------ */
// One coupon-aware payment engine behind the site's public "make a payment"
// flow: a fixed consultation fee OR a custom amount, with an optional promo
// code. The amount, discount and final total are ALL computed server-side:
// the client can never dictate what it pays. A pending payment record is
// created at order time and flipped to received on a verified signature, so
// every payment is tracked with its coupon and discount.
const CONSULT_FEE = Number(process.env.CONSULTATION_FEE_INR || 500);
const MIN_PAY_INR = Number(process.env.MIN_PAY_INR || 100);
const RZP_ID = process.env.RAZORPAY_KEY_ID, RZP_SECRET = process.env.RAZORPAY_KEY_SECRET;

// Promo codes. `suggest` shows them in the coupon box. One code applies at a time.
const COUPONS = {
  // None at present. The only discounts offered are the bundle and package prices on the website.
  // Example: SAVE5: { pct: 5, min: 100, label: '5% off', suggest: true },
};

// Resolve the base amount for a payment kind (consultation = fixed fee).
function baseFor(kind, amount) {
  if (kind === 'custom') { const n = Math.round(Number(amount)); return Number.isFinite(n) ? n : NaN; }
  return CONSULT_FEE;
}
// Authoritative quote: validates amount + coupon, returns subtotal/discount/total.
function quote(kind, amount, couponCode) {
  const base = baseFor(kind, amount);
  if (!Number.isFinite(base) || base < MIN_PAY_INR) return { ok: false, error: `Amount must be at least ₹${MIN_PAY_INR}.` };
  if (base > 1_000_000) return { ok: false, error: 'That amount is too large to pay here. Please contact us to arrange it.' };
  let discount = 0, applied = null, label = null;
  const code = String(couponCode || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 24);
  if (code) {
    const c = COUPONS[code];
    if (!c) return { ok: false, error: 'That coupon code isn’t valid.' };
    if (base < c.min) return { ok: false, error: `This coupon applies to amounts of ₹${c.min} or more.` };
    discount = c.pct ? Math.floor(base * c.pct / 100) : Math.min(c.amount || 0, base - 1);
    applied = code; label = c.label;
  }
  const total = Math.max(1, base - discount);
  return { ok: true, kind: kind === 'custom' ? 'custom' : 'consultation', subtotal: base, discount, total, coupon: applied, couponLabel: label };
}

// Public config: is pay enabled, the key id, the consultation fee, and the
// coupons we openly suggest.
app.get('/api/pay/config', (_req, res) => res.json({
  ok: true, enabled: Boolean(RZP_ID && RZP_SECRET), keyId: RZP_ID || null,
  consultationFee: CONSULT_FEE, minAmount: MIN_PAY_INR,
  coupons: Object.entries(COUPONS).filter(([, c]) => c.suggest).map(([code, c]) => ({ code, label: c.label, min: c.min })),
}));

// Live price check for the UI (apply/remove coupon, change amount).
app.post('/api/pay/quote', rateLimit, (req, res) => {
  const q = quote(req.body?.kind, req.body?.amount, req.body?.coupon);
  res.status(q.ok ? 200 : 400).json(q);
});

// Create a Razorpay order for the server-computed total + a pending record.
app.post('/api/pay/order', rateLimit, async (req, res) => {
  if (!RZP_ID || !RZP_SECRET) return res.status(400).json({ ok: false, error: 'Online payments are not enabled yet.' });
  const q = quote(req.body?.kind, req.body?.amount, req.body?.coupon);
  if (!q.ok) return res.status(400).json(q);
  const b = req.body || {};
  const name = String(b.name || '').trim().slice(0, 120);
  const email = String(b.email || '').trim().slice(0, 200);
  if (name.length < 2 || !EMAIL_RE.test(email)) return res.status(400).json({ ok: false, error: 'Please enter your name and a valid email, so we can send your receipt.' });
  const note = String(b.note || '').trim().slice(0, 1000);
  try {
    const r = await fetch('https://api.razorpay.com/v1/orders', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Basic ' + Buffer.from(`${RZP_ID}:${RZP_SECRET}`).toString('base64') },
      body: JSON.stringify({ amount: q.total * 100, currency: 'INR', receipt: 'NI-PAY-' + Date.now(), notes: { kind: q.kind, coupon: q.coupon || '', base: String(q.subtotal) } }),
      signal: AbortSignal.timeout(15000),
    });
    const data = await r.json();
    if (!r.ok) { console.error('rzp order failed:', JSON.stringify(data).slice(0, 200)); return res.status(502).json({ ok: false, error: 'Payment gateway error.' }); }
    await createPendingPayment({ rzp_order_id: data.id, name, email, amount_inr: q.total, base_inr: q.subtotal, coupon: q.coupon, discount: q.discount, kind: q.kind, note });
    res.json({ ok: true, orderId: data.id, keyId: RZP_ID, amount: q.total * 100, total: q.total, subtotal: q.subtotal, discount: q.discount, coupon: q.coupon });
  } catch (e) { console.error('pay order error:', e.message); res.status(500).json({ ok: false, error: 'Could not start payment.' }); }
});

// Verify the signed callback, settle the pending record, record the lead.
app.post('/api/pay/verify', rateLimit, async (req, res) => {
  if (!RZP_SECRET) return res.status(400).json({ ok: false, error: 'Not enabled.' });
  const b = req.body || {};
  const [order_id, payment_id, signature] = ['order_id', 'payment_id', 'signature'].map((k) => String(b[k] || '').slice(0, 200));
  if (!order_id || !payment_id || !signature) return res.status(400).json({ ok: false, error: 'Missing payment fields.' });
  const expect = createHmac('sha256', RZP_SECRET).update(order_id + '|' + payment_id).digest('hex');
  const x = Buffer.from(expect), y = Buffer.from(String(signature));
  if (x.length !== y.length || !timingSafeEqual(x, y)) return res.status(400).json({ ok: false, error: 'Signature mismatch.' });

  const r = await settlePayment({ orderId: order_id, paymentId: payment_id, ip: req.ip, userAgent: req.headers['user-agent'] });
  if (!r.found) {
    console.error('verify: no pending payment for order', order_id);
    sendMail({ to: OWNER_EMAIL, subject: `CHECK THIS PAYMENT: not on file (${payment_id})`, text: `A customer completed Razorpay payment ${payment_id} (order ${order_id}), but the website has no matching record. Please check it in the Razorpay dashboard.` }).catch(() => {});
  }
  res.json({ ok: true });
});

// Razorpay webhook: server-to-server confirmation, independent of the
// customer's browser. Guarantees a captured payment is recorded even if the
// browser closes before the success callback. Signature-verified; dormant
// until RAZORPAY_WEBHOOK_SECRET is set (see the Razorpay dashboard).
app.post('/api/razorpay/webhook', async (req, res) => {
  const secret = process.env.RAZORPAY_WEBHOOK_SECRET;
  if (!secret) return res.status(503).json({ ok: false, error: 'Webhook not configured.' });
  const sig = String(req.headers['x-razorpay-signature'] || '');
  const raw = req.rawBody || Buffer.from(JSON.stringify(req.body || {}));
  const expected = createHmac('sha256', secret).update(raw).digest('hex');
  const x = Buffer.from(expected), y = Buffer.from(sig);
  if (x.length !== y.length || !timingSafeEqual(x, y)) return res.status(400).json({ ok: false, error: 'Invalid signature.' });
  try {
    const evt = req.body || {};
    const payEnt = evt?.payload?.payment?.entity;
    const ordEnt = evt?.payload?.order?.entity;
    const orderId = payEnt?.order_id || ordEnt?.id;
    const paymentId = payEnt?.id || 'webhook';
    if ((evt.event === 'payment.captured' || evt.event === 'order.paid') && orderId) {
      const paidPaise = payEnt?.amount ?? ordEnt?.amount_paid ?? null;
      const r = await settlePayment({ orderId, paymentId, paidPaise });
      if (r.found && !r.alreadyPaid && !r.mismatch) console.log('[webhook] recorded payment for order', orderId);
    }
  } catch (e) {
    // Not recorded, so say so: Razorpay keeps resending until it hears 2xx.
    console.error('[webhook] error, asking Razorpay to retry:', e.message);
    return res.status(503).json({ ok: false, error: 'Temporarily unavailable.' });
  }
  res.json({ ok: true });
});

const PAGE = /^\/(|about|services|pricing|work|contact|privacy|terms|account|(services|tools|guides|blog)\/[a-z0-9-]{1,60})(\.html)?$/;
app.post('/api/pv', rateLimit, async (req, res) => {
  try {
    let path = String(req.body?.path || req.body?.p || '/').slice(0, 200);
    if (!path.startsWith('/')) path = '/';
    path = path.split('?')[0].split('#')[0];
    if (PAGE.test(path)) await recordPageview(path);
  } catch { /* analytics must never break anything */ }
  res.status(204).end();
});

// Free website health check (lead magnet). safe-fetch.js keeps it away from
// private networks and caps how much it reads.
app.post('/api/tools/site-check', rateLimit, async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase().slice(0, 200);
  let url = String(req.body?.url || '').trim().slice(0, 2000);
  if (!EMAIL_RE.test(email)) return res.status(400).json({ ok: false, error: 'Please enter a valid email so we can send you the report.' });
  if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
  let u; try { u = new URL(url); } catch { return res.status(400).json({ ok: false, error: 'That does not look like a valid URL.' }); }

  const t0 = Date.now();
  let resp;
  try { resp = await safeFetch(u); }
  catch (e) {
    return res.status(400).json({ ok: false, error: e instanceof RefusedAddress ? 'That address cannot be scanned.'
      : e.code === 'ENOTFOUND' ? 'We could not find that domain. Check the spelling.'
      : 'We could not reach that site (it may be down or blocking scanners).' });
  }
  const html = resp.html;
  const ms = Date.now() - t0;
  const h = (n) => resp.header(n);
  const m = (re) => (html.match(re) || [])[1] || '';
  const imgs = html.match(/<img\b[^>]*>/gi) || [];
  const withAlt = imgs.filter((t) => /\balt\s*=\s*["'][^"']+["']/i.test(t)).length;
  const checks = [
    { k: 'HTTPS in use', ok: resp.url.startsWith('https://'), w: 3, tip: 'Serve the site over HTTPS with a valid certificate.' },
    { k: 'First response under 1.5 seconds', ok: ms < 1500, w: 3, tip: `First response took ${ms} ms. Aim for under 1500 ms.` },
    { k: 'Title tag present (10 to 65 characters)', ok: (() => { const t = m(/<title[^>]*>([^<]*)<\/title>/i).trim(); return t.length >= 10 && t.length <= 65; })(), w: 2, tip: 'Write a unique title of 10 to 65 characters for search results.' },
    { k: 'Meta description present', ok: /<meta[^>]+name=["']description["'][^>]+content=["'][^"']{40,}/i.test(html), w: 2, tip: 'Add a meta description of 120 to 160 characters.' },
    { k: 'One main heading (H1)', ok: (html.match(/<h1[\s>]/gi) || []).length === 1, w: 1, tip: 'Use exactly one H1 per page.' },
    { k: 'Ready for phones (viewport tag)', ok: /<meta[^>]+name=["']viewport["']/i.test(html), w: 2, tip: 'Add a responsive viewport meta tag.' },
    { k: 'At least 80% of images have alt text', ok: imgs.length === 0 || withAlt / imgs.length >= 0.8, w: 1, tip: `Only ${withAlt}/${imgs.length} images have alt text.` },
    { k: 'Compression enabled', ok: /gzip|br|deflate/.test(h('content-encoding')), w: 2, tip: 'Enable gzip/brotli compression on the server.' },
    { k: 'HSTS header', ok: Boolean(h('strict-transport-security')), w: 2, tip: 'Add Strict-Transport-Security to enforce HTTPS.' },
    { k: 'X-Content-Type-Options', ok: h('x-content-type-options').toLowerCase() === 'nosniff', w: 1, tip: 'Add X-Content-Type-Options: nosniff.' },
    { k: 'Clickjacking protection', ok: Boolean(h('x-frame-options')) || /frame-ancestors/i.test(h('content-security-policy')), w: 1, tip: 'Add X-Frame-Options or a frame-ancestors CSP.' },
    { k: 'Caching configured', ok: Boolean(h('cache-control')), w: 1, tip: 'Set Cache-Control headers for static assets.' },
  ];
  const max = checks.reduce((a, c) => a + c.w, 0);
  const got = checks.reduce((a, c) => a + (c.ok ? c.w : 0), 0);
  const score = Math.round((got / max) * 100);
  try {
    await createEnquiry({ name: 'Site-check lead', email, company: null, interest: 'Website health check', message: `Scanned ${u.href}, score ${score}/100 (${ms} ms).`, source: 'tool', ip: req.ip, user_agent: String(req.headers['user-agent'] || '').slice(0, 300) });
  } catch { /* the scan result still goes back to the visitor */ }
  const publicChecks = checks.map(({ k, ok, tip }) => ({ k, ok, tip }));
  notifySiteCheck({ email, url: resp.url, score, ms, checks: publicChecks });
  res.json({ ok: true, score, ms, url: resp.url, checks: publicChecks });
});

app.use((_req, res) => res.status(404).json({ ok: false, error: 'Not found.' }));

// Last-resort error handler: log with an id, never leak internals.
app.use((err, req, res, _next) => {
  const id = Math.random().toString(36).slice(2, 10);
  console.error(`[err ${id}] ${req.method} ${req.path}: ${err.status || 500} ${err.message}`);
  if (res.headersSent) return;
  const status = err.type === 'entity.too.large' ? 413 : (err.status && err.status < 500 ? err.status : 500);
  const msg = status === 413 ? 'Request too large.' : status < 500 ? 'Bad request.' : `Something went wrong on our side (ref ${id}).`;
  res.status(status).json({ ok: false, error: msg });
});

process.on('unhandledRejection', (e) => console.error('[unhandledRejection]', e?.message || e));
process.on('uncaughtException', (e) => { console.error('[uncaughtException]', e?.stack || e); });

/* ------------------------------------------------------------------ Boot --- */

try {
  await connectDb();
  await ensureAccountIndexes();
  console.log('MongoDB connected.');
} catch (err) {
  console.error('FATAL: could not connect to MongoDB:', err.message);
  process.exit(1);
}

if (!encryptionReady) console.warn('ENCRYPTION_KEY is missing or not 32 bytes: phone numbers, messages and 2FA secrets are being stored unencrypted.');
if (mailConfigured) {
  verifyMail().then((r) => console.log(r.ok ? 'SMTP verified.' : `SMTP PROBLEM: ${r.error || ''} ${r.response || ''}`));
} else {
  console.log('SMTP not configured, so mail falls back to console logging.');
}

const server = app.listen(PORT, () => {
  console.log(`Next Imaginations API listening on :${PORT}`);
  console.log(`Allowed origins: ${ALLOWED_ORIGINS.join(', ')} `);
});

// Keep-alive must outlive the platform load-balancer's idle window to avoid
// sporadic 502s; cap slow requests instead of leaving sockets open for ages.
server.keepAliveTimeout = 120_000;
server.headersTimeout = 125_000;
server.requestTimeout = 30_000;

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    server.close(async () => {
      await closeDb().catch(() => {});
      process.exit(0);
    });
  });
}
