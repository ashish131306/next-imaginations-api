// alerts.js: telling the owner, without telling them the same thing twice.
import { createHash } from 'node:crypto';
import { collections as c } from './db.js';
export { once } from './db.js';
import { sendMail } from './mailer.js';

export const OWNER = process.env.NOTIFY_EMAIL || process.env.SMTP_USER || 'nextimaginations@gmail.com';
export const tellOwner = (subject, text, extra = {}) => sendMail({ to: OWNER, subject, text, ...extra });

// Nothing about a client belongs in an error email.
const scrub = (s) => String(s || '').replace(/[^\s"'<>]+@[^\s"'<>]+/g, '[email]').replace(/\b[0-9a-f]{24}\b/gi, ':id').replace(/\+?\d[\d\s-]{7,}\d/g, '[number]').replace(/\s+/g, ' ').slice(0, 300);
const quiet = new Map(); // used only when the database itself is down

/** Counts a fault and emails the owner the first time it happens each day. */
export async function reportError(where, err) {
  where = scrub(where); const message = scrub(err?.message || err), now = new Date();
  console.error(`[fault] ${where}: ${message}`);
  let first;
  try {
    const _id = now.toISOString().slice(0, 10) + ':' + createHash('sha256').update(where + '|' + message.replace(/\d+/g, '#')).digest('hex').slice(0, 20);
    const bump = () => c.errors.findOneAndUpdate({ _id }, { $inc: { n: 1 }, $set: { last_dt: now }, $setOnInsert: { where, message, first_dt: now } }, { upsert: true, returnDocument: 'after' });
    first = (await bump().catch((e) => { if (e.code === 11000) return bump(); throw e; })).n === 1;
  } catch {
    first = !(quiet.get(where) > Date.now() - 3600_000); if (first) quiet.set(where, Date.now());
  }
  if (first) await tellOwner(`Problem on the website server: ${where}`, `Something failed on the website's server.\n\nWhere: ${where}\nWhat: ${message}\nWhen: ${now.toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' })}\n\nIf the same thing happens again today, it is only counted. The count is in your dashboard, under System.`).catch(() => {});
}
export async function recentErrors() {
  return (await c.errors.find().sort({ last_dt: -1 }).limit(20).toArray()).map(({ where, message, n, last_dt }) => ({ where, message, n, last_at: last_dt }));
}
