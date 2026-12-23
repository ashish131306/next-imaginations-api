// backup.js: one encrypted file that holds everything needed to start again.
// It can be opened only with ENCRYPTION_KEY, so keep a copy of that key somewhere
// that is not Render. scripts/restore-backup.js puts a backup into a new database.
import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from 'node:crypto';
import { gzipSync, gunzipSync } from 'node:zlib';
import { BSON } from 'mongodb';
import { collections as c } from './db.js';
import { OWNER } from './alerts.js';
import { sendMail } from './mailer.js';
import { sayDate, today } from './dates.js';

const { EJSON } = BSON;
// Sign-ins, codes, counters and unsent emails are left out: none of them is worth restoring.
const PARTS = ['users', 'enquiries', 'orders', 'payments', 'tickets', 'ticketReplies', 'credits', 'subscribers', 'settings', 'pageviews'];
const MARK = '--- NEXT IMAGINATIONS BACKUP 1 ---';
const MAX_MAIL = 8 * 1024 * 1024;

const raw = Buffer.from(process.env.ENCRYPTION_KEY || '', 'base64');
export const backupReady = raw.length === 32;
const key = () => Buffer.from(hkdfSync('sha256', raw, '', 'next-imaginations-backup-1', 32));

/** @returns {{file: Buffer, print: string, records: number}} `print` changes only when a record changes. */
export async function makeBackup() {
  if (!backupReady) throw new Error('ENCRYPTION_KEY is missing, so a backup cannot be protected.');
  const lines = [], print = createHash('sha256');
  for (const part of PARTS) {
    for await (const doc of c[part].find(part === 'settings' ? { _id: 'admin' } : {}).sort({ _id: 1 })) {
      const line = EJSON.stringify({ part: c[part].collectionName, doc }, { relaxed: false });
      lines.push(line); if (part !== 'pageviews') print.update(line);
    }
  }
  const iv = randomBytes(12), lock = createCipheriv('aes-256-gcm', key(), iv);
  const body = Buffer.concat([lock.update(gzipSync(lines.join('\n'))), lock.final()]);
  const text = `Next Imaginations backup, ${sayDate(new Date())}\nThis file is encrypted. "Restoring a backup" in the server's README explains how to use it.\n${MARK}\n${Buffer.concat([iv, lock.getAuthTag(), body]).toString('base64').replace(/.{76}/g, '$&\n')}\n`;
  return { file: Buffer.from(text), print: print.digest('hex'), records: lines.length };
}

/** @returns {{part: string, doc: object}[]} */
export function readBackup(file) {
  if (!backupReady) throw new Error('Set ENCRYPTION_KEY to the key the website used when this backup was made.');
  const [, body] = String(file).split(MARK);
  if (!body) throw new Error('This is not a Next Imaginations backup file.');
  const b = Buffer.from(body.replace(/\s/g, ''), 'base64'), open = createDecipheriv('aes-256-gcm', key(), b.subarray(0, 12));
  open.setAuthTag(b.subarray(12, 28));
  let zip;
  try { zip = Buffer.concat([open.update(b.subarray(28)), open.final()]); }
  catch { throw new Error('The backup did not open. Either ENCRYPTION_KEY is not the key it was made with, or the file is damaged.'); }
  return gunzipSync(zip).toString('utf8').split('\n').filter(Boolean).map((line) => EJSON.parse(line, { relaxed: false }));
}

export const backupName = () => `next-imaginations-backup-${today()}.txt`;

/** Once a day, but only if a record has changed since the last copy. */
export async function mailBackup() {
  if (!backupReady) return;
  const last = await c.settings.findOne({ _id: 'backup' }), { file, print, records } = await makeBackup();
  if (last?.print === print) return;
  const big = file.length > MAX_MAIL;
  const r = await sendMail({
    to: OWNER, kind: 'backup', subject: `Backup, ${sayDate(new Date())}`,
    text: big ? `Today's backup is too large to email. Please sign in to the dashboard, open System and press "Download a backup".`
      : `The attached file is today's copy of your enquiries, clients, projects and payments (${records} records).\n\nIt is encrypted, so nobody can read it without the key in Render (ENCRYPTION_KEY). Keep a copy of that key somewhere safe, away from Render. Without it, this file cannot be opened.\n\nThere is nothing to do. A copy is sent only on days when something has changed. You can delete copies older than 90 days.`,
    attachments: big ? undefined : [{ filename: backupName(), content: file, contentType: 'text/plain' }],
  });
  if (r.ok === false) throw new Error('The daily backup could not be emailed: ' + (r.error || 'unknown reason'));
  await c.settings.updateOne({ _id: 'backup' }, { $set: { print, sent_at: new Date(), size: file.length, records } }, { upsert: true });
}
export async function backupStatus() {
  const d = await c.settings.findOne({ _id: 'backup' });
  return { ready: backupReady, sent_at: d?.sent_at || null, records: d?.records || 0 };
}
