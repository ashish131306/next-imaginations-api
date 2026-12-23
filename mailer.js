// mailer.js: transactional mail via SMTP (Brevo-ready), with branded HTML.
// Point SMTP_* at Brevo (smtp-relay.brevo.com:587). Without SMTP configured,
// mail is logged to the console so every flow stays testable in dev.

import nodemailer from 'nodemailer';
import { collections as c, once } from './db.js';
import { encrypt, decrypt } from './crypto-fields.js';

// Two transports: Brevo's HTTPS API (BREVO_API_KEY, works on hosts that
// block SMTP ports: e.g. Render's free tier) or classic SMTP (SMTP_HOST).
const BREVO_KEY = process.env.BREVO_API_KEY || '';
const configured = Boolean(BREVO_KEY || process.env.SMTP_HOST);

const transport = (configured && !BREVO_KEY)
  ? nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 587),
      secure: String(process.env.SMTP_SECURE || '') === 'true', // 587 = false (STARTTLS)
      auth: process.env.SMTP_USER
        ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
        : undefined,
      connectionTimeout: 10000, // fail fast if the SMTP host is unreachable
      greetingTimeout: 8000,
      socketTimeout: 15000,
    })
  : null;

export const mailConfigured = configured;

// Defence-in-depth: strip CR/LF (and NULs) from any header built from user
// input, so nothing can inject extra SMTP headers via subject or recipient.
const oneLine = (s) => String(s ?? '').replace(/[\r\n\u0000]/g, ' ').trim();
const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

/** First name for a greeting. Anything that is not plainly a name (a link, a
 *  sentence, an advert) becomes "there", so our emails can't carry it. */
export const greeting = (name) => {
  const first = String(name ?? '').trim().split(/\s+/)[0] || '';
  return /^[\p{L}\p{M}'’-]{1,40}\.?$/u.test(first) ? first : 'there';
};

const BRAND = {
  name: 'Next Imaginations',
  site: 'https://www.nextimaginations.com',
  email: 'nextimaginations@gmail.com',
  phone: '+91 89300 06242',
  night: '#1C0A1F',
  plum: '#34123A',
  ember: '#FF5A36',
  link: '#8A1C4C',
  ink: '#1D0F21',
  mute: '#64566A',
  line: '#E6DFE7',
  mist: '#F7F4F7',
};

// Wrap body HTML in the branded shell. `cta` is optional {label, url}.
export function renderEmail({ heading, bodyHtml, cta }) {
  const font = "font-family:'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
  const btn = cta
    ? `<table role="presentation" cellpadding="0" cellspacing="0" style="margin:26px 0 6px"><tr><td style="border-radius:12px;background:${BRAND.ember}">
         <a href="${esc(cta.url)}" style="display:inline-block;padding:14px 26px;${font};font-size:16px;font-weight:600;color:${BRAND.night};text-decoration:none;border-radius:12px">${esc(cta.label)}</a>
       </td></tr></table>`
    : '';
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>${esc(heading)}</title></head>
<body style="margin:0;padding:0;background:${BRAND.mist}">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:${BRAND.mist};padding:28px 14px">
    <tr><td align="center">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:580px;background:#ffffff;border:1px solid ${BRAND.line};border-radius:20px;overflow:hidden">
        <tr><td style="background:${BRAND.night};padding:22px 30px">
          <a href="${BRAND.site}" style="text-decoration:none"><img src="${BRAND.site}/assets/email-logo.png" width="226" height="28" alt="${BRAND.name}" style="display:block;border:0;height:28px;width:226px;${font};font-size:20px;font-weight:600;color:#ffffff"></a>
        </td></tr>
        <tr><td style="padding:30px 30px 24px">
          <h1 style="${font};font-size:23px;line-height:1.25;font-weight:600;color:${BRAND.ink};margin:0 0 16px">${esc(heading)}</h1>
          <div style="${font};font-size:16px;line-height:1.6;color:${BRAND.ink}">${bodyHtml}</div>
          ${btn}
        </td></tr>
        <tr><td style="padding:18px 30px 24px;border-top:1px solid ${BRAND.line}">
          <div style="${font};font-size:14px;line-height:1.6;color:${BRAND.mute}">
            ${BRAND.name}, Chandigarh, India<br>
            <a href="mailto:${BRAND.email}" style="color:${BRAND.link}">${BRAND.email}</a> &nbsp; <a href="tel:${BRAND.phone.replace(/\s/g, '')}" style="color:${BRAND.link}">${BRAND.phone}</a> &nbsp; <a href="${BRAND.site}" style="color:${BRAND.link}">nextimaginations.com</a>
          </div>
        </td></tr>
      </table>
      <div style="${font};font-size:13px;line-height:1.5;color:${BRAND.mute};margin-top:16px">You received this email because you contacted ${BRAND.name} or have an account with us.</div>
    </td></tr>
  </table>
</body></html>`;
}

// Brevo transactional HTTP API (https, port 443: never blocked).
async function sendViaBrevoApi({ to, subject, text, html, attachments }) {
  const from = process.env.MAIL_FROM || 'Next Imaginations <no-reply@nextimaginations.com>';
  const mm = /^(.*)<([^>]+)>\s*$/.exec(from);
  const sender = mm ? { name: mm[1].trim().replace(/^"|"$/g, ''), email: mm[2].trim() } : { email: from.trim() };
  const payload = {
    sender, to: [{ email: to }], subject,
    textContent: text || undefined, htmlContent: html || undefined,
    attachment: attachments && attachments.length
      ? attachments.map((a) => ({ name: a.filename, content: Buffer.from(a.content).toString('base64') }))
      : undefined,
  };
  const r = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': BREVO_KEY, 'Content-Type': 'application/json', accept: 'application/json' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(15000),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) {
    const err = new Error(d.message || `Brevo HTTP ${r.status}`);
    err.wrong = r.status === 400; // this one message is at fault, not the email service
    throw err;
  }
  return { messageId: d.messageId || 'brevo' };
}

/* ── How much email the day allows ─────────────────────────────────
   Brevo's free plan sends 300 emails a day. Emails that a form triggers by
   itself (kind "auto", and codes for new sign-ups) may use only part of that, so a
   flood of forms can never use up what clients are waiting for. */
const DAILY = Number(process.env.MAIL_DAILY || 300), RESERVE = Number(process.env.MAIL_RESERVE || 100);
const dayKey = () => 'total:' + new Date().toISOString().slice(0, 10);
async function count(limit = Infinity) {
  const _id = dayKey();
  await c.mailLog.updateOne({ _id }, { $setOnInsert: { n: 0, ts: new Date() } }, { upsert: true }).catch((e) => { if (e.code !== 11000) throw e; });
  return Boolean(await c.mailLog.findOneAndUpdate({ _id, ...(Number.isFinite(limit) ? { n: { $lt: limit } } : {}) }, { $inc: { n: 1 } }));
}
export async function mailToday() {
  return { sent: (await c.mailLog.findOne({ _id: dayKey() }))?.n || 0, limit: DAILY };
}

/* ── Is the email service itself in trouble? ───────────────────────
   Pages that promise an email say so to every visitor, whoever they are. */
let lastOk = 0, lastFail = 0;
export const mailTrouble = () => lastFail > lastOk && Date.now() - lastFail < 30 * 60_000;
export const mailWarning = () => (mailTrouble() ? { warning: 'We are having trouble sending email right now, so it may arrive late. If you need help, call or WhatsApp +91 89300 06242.' } : {});

async function deliver({ to, subject, text, html, attachments }) {
  try {
    if (BREVO_KEY) await sendViaBrevoApi({ to, subject, text, html, attachments });
    else await transport.sendMail({
      from: process.env.MAIL_FROM || `Next Imaginations <no-reply@nextimaginations.com>`,
      to, subject, text: text || undefined, html: html || undefined, attachments: attachments || undefined,
    });
    lastOk = Date.now();
  } catch (e) { if (!e.wrong) lastFail = Date.now(); throw e; }
}

/* ── Emails that could not be sent ─────────────────────────────────
   Kept encrypted, tried again by themselves, and shown in the dashboard. A
   sign-in code is only listed, never kept: by the time it arrived it would
   have expired. */
const RETRY_S = Number(process.env.MAIL_RETRY_S || 60);
const WAITS = [1, 5, 30, 120, 480, 1440].map((n) => n * RETRY_S * 1000);
async function keep(m, kind, e) {
  if (kind === 'backup') return; // the next backup replaces it
  const code = kind === 'code', body = JSON.stringify({ ...m, attachments: m.attachments?.map((a) => ({ ...a, content: Buffer.from(a.content).toString('base64') })) });
  await c.outbox.insertOne({
    kind, about: encrypt(JSON.stringify({ to: m.to, subject: code ? 'A sign-in or confirmation code' : m.subject })), payload: code ? null : encrypt(body),
    error: String(e.message).slice(0, 200), tries: 1, next_at: code || e.wrong ? null : new Date(Date.now() + WAITS[0]), created_dt: new Date(),
  });
}
async function tryAgain(doc) {
  const m = JSON.parse(decrypt(doc.payload));
  m.attachments = m.attachments?.map((a) => ({ ...a, content: Buffer.from(a.content, 'base64') }));
  try { await count(); await deliver(m); await c.outbox.deleteOne({ _id: doc._id }); return true; }
  catch (e) {
    const wait = e.wrong ? null : WAITS[doc.tries];
    await c.outbox.updateOne({ _id: doc._id }, { $set: { error: String(e.message).slice(0, 200), next_at: wait ? new Date(Date.now() + wait) : null }, $inc: { tries: 1 } });
    return false;
  }
}
/** Runs every minute. Each email is first put aside for five minutes, so it cannot be picked up twice. */
export async function retryMail() {
  for (let i = 0; i < 50; i++) {
    const doc = await c.outbox.findOneAndUpdate({ next_at: { $lte: new Date() }, payload: { $ne: null } }, { $set: { next_at: new Date(Date.now() + 300_000) } }, { sort: { next_at: 1 } });
    if (!doc || (!(await tryAgain(doc)) && mailTrouble())) return; // still down: leave the rest for later
  }
}
export async function sendAgain(_id) {
  const doc = _id && await c.outbox.findOneAndUpdate({ _id, payload: { $ne: null } }, { $set: { next_at: new Date(Date.now() + 300_000) } });
  return doc ? tryAgain(doc) : null;
}
export async function failedMail() {
  return (await c.outbox.find().sort({ _id: -1 }).limit(100).toArray()).map((d) => {
    let about = {}; try { about = JSON.parse(decrypt(d.about)); } catch { /* saved with another key */ }
    return { id: String(d._id), to: about.to || '', subject: about.subject || '', error: d.error, tries: d.tries, next_at: d.next_at, can_retry: Boolean(d.payload), created_at: d.created_dt };
  });
}

/** Sends one email. It never throws. `kind` is "auto" for an email that a public
 *  form triggers, "code" for a one-time code, "backup", or nothing for the rest.
 *  `stranger` marks a code for somebody who is not a client yet. */
export async function sendMail({ to, subject, text, html, attachments, kind, stranger }) {
  const m = { to: oneLine(to), subject: oneLine(subject).slice(0, 250), text, html, attachments };
  if (!configured) {
    const att = attachments && attachments.length ? `\n  [+${attachments.length} attachment(s): ${attachments.map((a) => a.filename).join(', ')}]` : '';
    console.log(`\n  [mail, dev fallback] to: ${m.to}\n  subject: ${m.subject}\n  ${String(text || '(html only)').replace(/\n/g, '\n  ')}${att}\n`);
    return { dev: true };
  }
  try {
    if (!(await count(kind === 'auto' || stranger ? DAILY - RESERVE : Infinity))) {
      if (await once(dayKey() + ':full')) await sendMail({ to: process.env.NOTIFY_EMAIL || process.env.SMTP_USER || BRAND.email, subject: 'The website is close to its daily email limit', text: `The website has sent ${DAILY - RESERVE} emails today. The last ${RESERVE} of the day are kept for sign-in codes, receipts and your replies to clients.\n\nNew enquiries are still saved. Please read them in your dashboard today: ${BRAND.site}/admin\n\nMany enquiries in a short time can mean that somebody is misusing the form.` });
      return { ok: false, skipped: true };
    }
    await deliver(m);
    return { ok: true };
  } catch (e) {
    console.error(`[mail] not sent (${kind || 'message'}): ${e.message}`); // no address here: the dashboard shows it
    await keep(m, kind || 'message', e).catch((x) => console.error('[mail] could not be kept for later:', x.message));
    return { ok: false, error: e.message };
  }
}

// One-shot SMTP verification, used at startup so misconfiguration is obvious.
export async function verifyMail() {
  if (!configured) return { configured: false };
  if (BREVO_KEY) {
    try {
      const r = await fetch('https://api.brevo.com/v3/account', {
        headers: { 'api-key': BREVO_KEY, accept: 'application/json' }, signal: AbortSignal.timeout(10000),
      });
      if (!r.ok) return { configured: true, ok: false, error: `Brevo API key rejected (HTTP ${r.status})` };
      return { configured: true, ok: true, transport: 'brevo-api' };
    } catch (e) { return { configured: true, ok: false, error: e.message }; }
  }
  try { await transport.verify(); return { configured: true, ok: true }; }
  catch (e) { return { configured: true, ok: false, error: e.message, code: e.code, response: e.response }; }
}

// Convenience: build a branded HTML email AND a plain-text fallback from the
// same content, then send. `lines` is an array of paragraph strings (plain);
// they're escaped for HTML and joined with newlines for text.
export async function sendBranded({ to, subject, heading, lines, cta, attachments, kind }) {
  const bodyHtml = lines.map((l) => `<p style="margin:0 0 12px">${esc(l)}</p>`).join('');
  const html = renderEmail({ heading, bodyHtml, cta });
  const text = `${heading}\n\n${lines.join('\n\n')}${cta ? `\n\n${cta.label}: ${cta.url}` : ''}\n\nNext Imaginations\nnextimaginations.com | +91 89300 06242`;
  return sendMail({ to, subject, text, html, attachments, kind });
}

export function otpMail(code, purpose) {
  const why = {
    verify: 'verify your email address',
    login: 'sign in to your account',
    mfa: 'complete your two-step sign-in',
    delete: 'confirm deletion of your account',
  }[purpose] || 'continue';
  const bodyHtml =
    `<p style="margin:0 0 14px">Your one-time code to ${esc(why)} is:</p>
     <div style="font-family:'Courier New',monospace;font-size:32px;font-weight:bold;letter-spacing:8px;color:${BRAND.plum};background:${BRAND.mist};border:1px solid ${BRAND.line};border-radius:14px;padding:18px;text-align:center;margin:0 0 14px">${esc(code)}</div>
     <p style="margin:0;color:${BRAND.mute};font-size:15px">It expires in 10 minutes. If you did not ask for it, you can ignore this email. Nobody can use your account without the code.</p>`;
  return {
    subject: `${code} is your Next Imaginations code`,
    text: `Your one-time code to ${why} is:\n\n${code}\n\nIt expires in 10 minutes. If you did not ask for it, you can ignore this email. Nobody can use your account without the code.\n\nNext Imaginations\nnextimaginations.com | +91 89300 06242`,
    html: renderEmail({ heading: 'Your verification code', bodyHtml }),
  };
}
