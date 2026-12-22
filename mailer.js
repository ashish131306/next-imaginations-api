// mailer.js: transactional mail via SMTP (Brevo-ready), with branded HTML.
// Point SMTP_* at Brevo (smtp-relay.brevo.com:587). Without SMTP configured,
// mail is logged to the console so every flow stays testable in dev.

import nodemailer from 'nodemailer';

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
    err.response = JSON.stringify(d).slice(0, 200);
    throw err;
  }
  return { messageId: d.messageId || 'brevo' };
}

// Core sender. Accepts optional `html` and `attachments` (nodemailer format).
export async function sendMail({ to, subject, text, html, attachments }) {
  to = oneLine(to);
  subject = oneLine(subject).slice(0, 250);
  if (!configured) {
    const att = attachments && attachments.length ? `\n  [+${attachments.length} attachment(s): ${attachments.map((a) => a.filename).join(', ')}]` : '';
    console.log(`\n  [mail, dev fallback] to: ${to}\n  subject: ${subject}\n  ${String(text || '(html only)').replace(/\n/g, '\n  ')}${att}\n`);
    return { dev: true };
  }
  try {
    if (BREVO_KEY) {
      const info = await sendViaBrevoApi({ to, subject, text, html, attachments });
      return { dev: false, ok: true, id: info.messageId };
    }
    const info = await transport.sendMail({
      from: process.env.MAIL_FROM || `Next Imaginations <no-reply@nextimaginations.com>`,
      to, subject,
      text: text || undefined,
      html: html || undefined,
      attachments: attachments || undefined,
    });
    return { dev: false, ok: true, id: info.messageId };
  } catch (e) {
    // Surface the real reason (Brevo rejection, auth failure, unverified sender,
    // network block) instead of failing silently.
    console.error(`\n  ⚠  EMAIL FAILED → ${to}  |  subject: ${subject}`);
    console.error(`     ${e.message}`);
    if (e.response) console.error(`     server said: ${String(e.response).slice(0, 200)}`);
    if (e.code) console.error(`     code: ${e.code}`);
    return { dev: false, ok: false, error: e.message };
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
export async function sendBranded({ to, subject, heading, lines, cta, attachments }) {
  const bodyHtml = lines.map((l) => `<p style="margin:0 0 12px">${esc(l)}</p>`).join('');
  const html = renderEmail({ heading, bodyHtml, cta });
  const text = `${heading}\n\n${lines.join('\n\n')}${cta ? `\n\n${cta.label}: ${cta.url}` : ''}\n\nNext Imaginations\nnextimaginations.com | +91 89300 06242`;
  return sendMail({ to, subject, text, html, attachments });
}

export function otpMail(code, purpose) {
  const why = {
    verify: 'verify your email address',
    login: 'sign in to your account',
    mfa: 'complete your two-step sign-in',
    delete: 'confirm deletion of your account',
    password: 'reset your password',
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
