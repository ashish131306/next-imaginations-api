// human.js: the hidden check on public forms. The visitor's browser is given a
// small sum that takes it a moment to solve and takes us no time to verify.
// People never notice it. A script has to solve a new one for every form it
// sends, so sending hundreds stops being free. Nothing is shown, nothing is
// tracked, and no other company is involved.
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const BITS = Number(process.env.HUMAN_BITS || 17); // each extra bit doubles the work
const LIFE_MS = 15 * 60_000;
const KEY = createHmac('sha256', process.env.ADMIN_TOKEN || randomBytes(32)).update('human-check').digest();
const sign = (salt, bits) => createHmac('sha256', KEY).update(`${salt}|${bits}`).digest('hex');
const used = new Map(); // each solved sum counts once
setInterval(() => { for (const [k, end] of used) if (end < Date.now()) used.delete(k); }, 60_000).unref();

export function humanChallenge() {
  const salt = `${(Date.now() + LIFE_MS).toString(36)}.${randomBytes(12).toString('hex')}`;
  return { salt, bits: BITS, sig: sign(salt, BITS) };
}

function solved(h) {
  if (!h || typeof h !== 'object' || typeof h.salt !== 'string' || h.salt.length > 80 || !Number.isInteger(h.bits) || !Number.isSafeInteger(h.n)) return false;
  const want = Buffer.from(sign(h.salt, h.bits)), got = Buffer.from(String(h.sig));
  if (want.length !== got.length || !timingSafeEqual(want, got)) return false; // not one of ours
  const end = parseInt(h.salt.split('.')[0], 36);
  if (!(end > Date.now()) || used.has(h.salt)) return false;
  const d = createHash('sha256').update(`${h.salt}:${h.n}`).digest();
  if (Math.clz32(d.readUInt32BE(0)) < h.bits) return false;
  used.set(h.salt, end);
  return true;
}

export function requireHuman(req, res, next) {
  if (solved(req.body?.human)) return next();
  const error = 'We could not check this form. Please refresh the page and try again, or call us on +91 89300 06242.';
  res.status(400).json({ ok: false, code: 'human', error, errors: [error] });
}
