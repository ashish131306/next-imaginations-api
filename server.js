// server.js: the Next Imaginations API (Render + MongoDB Atlas).
//
// The website itself is on Vercel. This server takes its forms, its payments and
// its accounts. auth.js holds everything under /api/auth. The README lists every
// address. Data lives in MongoDB, so a restart loses nothing.

import 'dotenv/config';
import express from 'express';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { connectDb, createEnquiry, recordPageview, removeSubscriber, ping, closeDb } from './db.js';
import { ensureAccountIndexes, createPendingPayment, mayAutoMail, tidy } from './account-db.js';
import { settlePayment } from './settle.js';
import { takeRefund, reportUnknown, checkRazorpay, reportOverdue } from './billing.js';
import { rzp, createOrder } from './razorpay.js';
import { safeFetch, RefusedAddress } from './safe-fetch.js';
import authRouter from './auth.js';
import { verifyMail, mailConfigured, retryMail, sendBranded, greeting } from './mailer.js';
import { OWNER, tellOwner, reportError } from './alerts.js';
import { visitorIp, makeLimiter } from './visitor.js';
import { humanChallenge, requireHuman } from './human.js';
import { CONSENT_VERSION } from './consent.js';
import { mailBackup } from './backup.js';
import { startJobs } from './jobs.js';
import { encryptionReady } from './crypto-fields.js';

const app = express();
const PORT = process.env.PORT || 3000;

// visitor.js decides which address the limits count. This is its fallback.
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
    to: OWNER, kind: 'auto',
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
    to: lead.email, kind: 'auto',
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
    to: email, kind: 'auto',
    subject: `Your website check: ${score} out of 100`,
    heading: `Your website scored ${score} out of 100`,
    lines: reportLines,
    cta: { label: 'Get a fixed quote', url: `${SITE_URL}/contact#enquiry` },
  })).catch((e) => console.error('[mail] site-check report failed:', e.message));

  tellOwner(`Website check: ${email} scored ${score}/100`, `${email} ran the free site check on ${url} and scored ${score}/100. Follow up within a business day.`, { kind: 'auto' });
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
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Access-Control-Max-Age', '86400');
  }
  if (req.method === 'OPTIONS') return res.status(204).end();
  next();
});

/* -------------------------------------------------- Limits per visitor --- */

// The account dashboard makes about nine calls for each page it opens, so the
// general limit has to allow a few of those a minute.
const rateLimit = makeLimiter(Number(process.env.RATE_LIMIT_GENERAL || 60));
const authLimiter = makeLimiter(Number(process.env.RATE_LIMIT_AUTH || 10), 'Too many attempts. Please wait a minute.');
// Forms that send email. Fifteen an hour is far more than a person needs, even in a shared office.
const formLimit = makeLimiter(Number(process.env.LIMIT_FORMS_HOUR || 15), 'You have sent several forms in the last hour. Please try again later, or call us on +91 89300 06242.', 3600_000);

/** A route that failed: the visitor reads a plain sentence, and the owner gets the details. */
function oops(req, res, err, error) {
  reportError(`${req.method} ${req.path}`, err);
  if (!res.headersSent) res.status(500).json({ ok: false, error });
}

/* ---------------------------------------------------------------- Routes --- */

app.get('/api/health', async (_req, res) => {
  try {
    await ping();
    res.json({ ok: true, service: 'next-imaginations-api', db: 'ok' });
  } catch {
    res.status(503).json({ ok: false, error: 'Database unreachable.' });
  }
});

// The address the limits count for whoever is asking. Nobody else's is shown.
app.get('/api/ip', rateLimit, (req, res) => { res.setHeader('Cache-Control', 'no-store'); res.json({ ok: true, ip: visitorIp(req) }); });

// The sum a browser solves before it sends a form (human.js).
app.get('/api/human', rateLimit, (_req, res) => { res.setHeader('Cache-Control', 'no-store'); res.json({ ok: true, ...humanChallenge() }); });
const CONSENT_NEEDED = 'Please tick the box to agree that we may use your details to reply.';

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

app.post('/api/enquiries', formLimit, requireHuman, async (req, res) => {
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
  if (b.consent !== true) errors.push(CONSENT_NEEDED);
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
      ip: visitorIp(req),
      user_agent: String(req.headers['user-agent'] || '').slice(0, 300) || null,
      consent_version: CONSENT_VERSION,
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
    oops(req, res, err, 'Could not save your enquiry. Please try again or call us directly.');
  }
});

/* -------------------------------------------------------- Account API --- */

// Public runtime config for the account UI (Razorpay key when enabled).
app.get('/api/config', (_req, res) => res.json({ ok: true, rzpKey: rzp.keyId }));

// A change made with somebody's sign-in cookie must come from our own website.
// Browsers always say where such a request comes from.
app.use('/api/auth', (req, res, next) => {
  if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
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

app.post('/api/auth/register', formLimit);
app.use('/api/auth', authRouter);

/* ---------------------------------------------------------- Newsletter --- */

// Closed, as the privacy policy says. Addresses from before can still be removed.
app.post('/api/newsletter', rateLimit, (_req, res) => res.status(410).json({ ok: false, error: 'We do not have a newsletter at the moment.' }));

// Leaving takes one step, like joining did.
app.post('/api/newsletter/unsubscribe', rateLimit, async (req, res) => {
  const raw = req.body?.email;
  const email = typeof raw === 'string' ? raw.trim().toLowerCase().slice(0, 200) : '';
  if (!EMAIL_RE.test(email)) return res.status(400).json({ ok: false, error: 'That email address does not look valid.' });
  try { await removeSubscriber(email); res.json({ ok: true }); }
  catch (err) { oops(req, res, err, 'Could not remove that address right now. Please try again shortly.'); }
});

/* ------------------------------------------------- Public payments ------ */
// The payment page takes a fixed fee for a written plan, or any amount agreed
// with us. The server decides what is charged. An unfinished checkout is only a
// note for the owner: account-db.js keeps it out of client accounts.
const CONSULT_FEE = Number(process.env.CONSULTATION_FEE_INR || 500);
const MIN_PAY_INR = Number(process.env.MIN_PAY_INR || 100), MAX_PAY_INR = 1_000_000;

app.get('/api/pay/config', (_req, res) => res.json({
  ok: true, enabled: rzp.on, keyId: rzp.keyId, consultationFee: CONSULT_FEE, minAmount: MIN_PAY_INR,
}));

app.post('/api/pay/order', formLimit, requireHuman, async (req, res) => {
  if (!rzp.on) return res.status(400).json({ ok: false, error: 'Online payments are not enabled yet.' });
  const b = req.body || {}, kind = b.kind === 'custom' ? 'custom' : 'consultation';
  const total = kind === 'custom' ? Math.round(Number(b.amount)) : CONSULT_FEE;
  if (!(total >= MIN_PAY_INR)) return res.status(400).json({ ok: false, error: `Amount must be at least ₹${MIN_PAY_INR}.` });
  if (total > MAX_PAY_INR) return res.status(400).json({ ok: false, error: 'That amount is too large to pay here. Please contact us to arrange it.' });
  const name = String(b.name || '').trim().slice(0, 120), email = String(b.email || '').trim().slice(0, 200), note = String(b.note || '').trim().slice(0, 1000);
  if (name.length < 2 || !EMAIL_RE.test(email)) return res.status(400).json({ ok: false, error: 'Please enter your name and a valid email, so we can send your receipt.' });
  try {
    const order = await createOrder(total, 'NI-PAY-' + Date.now(), { kind });
    await createPendingPayment({ rzp_order_id: order.id, name, email, amount_inr: total, kind, note });
    res.json({ ok: true, orderId: order.id, keyId: rzp.keyId, amount: total * 100, total });
  } catch (e) { oops(req, res, e, 'We could not start the payment. Nothing has been charged. Please try again in a minute.'); }
});

// Verify the signed callback, settle the pending record, record the lead.
app.post('/api/pay/verify', rateLimit, async (req, res) => {
  if (!rzp.on) return res.status(400).json({ ok: false, error: 'Not enabled.' });
  const b = req.body || {};
  const [order_id, payment_id, signature] = ['order_id', 'payment_id', 'signature'].map((k) => String(b[k] || '').slice(0, 200));
  if (!order_id || !payment_id || !signature) return res.status(400).json({ ok: false, error: 'Missing payment fields.' });
  const expect = createHmac('sha256', rzp.secret).update(order_id + '|' + payment_id).digest('hex');
  const x = Buffer.from(expect), y = Buffer.from(String(signature));
  if (x.length !== y.length || !timingSafeEqual(x, y)) return res.status(400).json({ ok: false, error: 'Signature mismatch.' });

  const r = await settlePayment({ orderId: order_id, paymentId: payment_id, ip: visitorIp(req), userAgent: req.headers['user-agent'] });
  if (!r.found) await reportUnknown([{ id: payment_id, why: `order ${order_id}` }]);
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
    const paymentId = payEnt?.id || 'webhook', refund = evt?.payload?.refund?.entity;
    if ((evt.event === 'payment.captured' || evt.event === 'order.paid') && orderId) {
      const paidPaise = payEnt?.amount ?? ordEnt?.amount_paid ?? null;
      const r = await settlePayment({ orderId, paymentId, paidPaise });
      if (r.found && !r.alreadyPaid && !r.mismatch) console.log('[webhook] recorded payment for order', orderId);
      if (!r.found) await reportUnknown([{ id: paymentId, amount: paidPaise }]);
    } else if (evt.event === 'payment.captured' && payEnt) {
      await reportUnknown([payEnt]); // taken in Razorpay without an order, for example with a payment link
    } else if (evt.event === 'refund.processed' || evt.event === 'refund.created') {
      await takeRefund({ paymentId: refund?.payment_id || paymentId, paise: payEnt?.amount_refunded ?? refund?.amount ?? 0 });
    }
  } catch (e) {
    // Not recorded, so say so: Razorpay keeps resending until it hears 2xx.
    console.error('[webhook] error, asking Razorpay to retry:', e.message);
    return res.status(503).json({ ok: false, error: 'Temporarily unavailable.' });
  }
  res.json({ ok: true });
});

const PAGE = /^\/(|about|services|pricing|work|contact|privacy|terms|refunds|samples|pay|account|unsubscribe|(services|tools|guides|blog)\/[a-z0-9-]{1,60})(\.html)?$/;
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
app.post('/api/tools/site-check', formLimit, requireHuman, async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase().slice(0, 200);
  let url = String(req.body?.url || '').trim().slice(0, 2000);
  if (!EMAIL_RE.test(email)) return res.status(400).json({ ok: false, error: 'Please enter a valid email so we can send you the report.' });
  if (req.body?.consent !== true) return res.status(400).json({ ok: false, error: CONSENT_NEEDED });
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
    await createEnquiry({ name: 'Site-check lead', email, company: null, interest: 'Website health check', message: `Scanned ${u.href}, score ${score}/100 (${ms} ms).`, source: 'tool', ip: visitorIp(req), user_agent: String(req.headers['user-agent'] || '').slice(0, 300), consent_version: CONSENT_VERSION });
  } catch (e) { reportError('Saving a website check', e); } // the result still goes back to the visitor
  const publicChecks = checks.map(({ k, ok, tip }) => ({ k, ok, tip }));
  notifySiteCheck({ email, url: resp.url, score, ms, checks: publicChecks });
  res.json({ ok: true, score, ms, url: resp.url, checks: publicChecks });
});

app.use((_req, res) => res.status(404).json({ ok: false, error: 'Not found.' }));

// Last-resort error handler: log with an id, never leak internals.
app.use((err, req, res, _next) => {
  const id = Math.random().toString(36).slice(2, 10);
  if (!(err.status < 500)) reportError(`${req.method} ${req.path}`, `${err.message} (ref ${id})`);
  if (res.headersSent) return;
  const status = err.type === 'entity.too.large' ? 413 : (err.status && err.status < 500 ? err.status : 500);
  const msg = status === 413 ? 'Request too large.' : status < 500 ? 'Bad request.' : `Something went wrong on our side (ref ${id}).`;
  res.status(status).json({ ok: false, error: msg });
});

process.on('unhandledRejection', (e) => { console.error('[unhandledRejection]', e?.stack || e); reportError('A background task', e); });
// After a crash nobody planned for, nothing in memory can be trusted. Tell the
// owner, then stop. Render starts a clean server within seconds.
let stopping = false;
process.on('uncaughtException', (e) => {
  if (stopping) return;
  stopping = true;
  console.error('[uncaughtException]', e?.stack || e);
  setTimeout(() => process.exit(1), 3000).unref();
  reportError('The server crashed and restarted', e).finally(() => process.exit(1));
});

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

startJobs([
  { name: 'mail', run: retryMail },
  { name: 'razorpay', every: 3, run: checkRazorpay },
  { name: 'tidy', every: 6, run: tidy },
  { name: 'overdue', every: 12, run: reportOverdue },
  { name: 'backup', every: 24, run: mailBackup },
]);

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
