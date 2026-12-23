// account-db.js: MongoDB data layer for accounts, sessions, OTPs, orders,
// payments, tickets and credits. Ported 1:1 from the SQLite q/q2 layer so
// auth.js behaves identically.
//
// Convention notes (kept deliberately SQLite-compatible for the frontend):
//   • All timestamps are STRINGS in "YYYY-MM-DD HH:MM:SS" (UTC). The account
//     dashboard parses/slices these, and the format sorts lexicographically,
//     so string comparison works for expiry checks too.
//   • Documents expose `id` (the ObjectId as a string); user_id/order_id etc.
//     store those same strings.
//   • Emails are stored lowercase; matching against enquiry/order emails is
//     case-insensitive.

import { ObjectId } from 'mongodb';
import { createHash } from 'node:crypto';
import { collections } from './db.js';
import { encrypt, decrypt } from './crypto-fields.js';
import { DAYS_TO_PAY, addDays, dueOn, isOverdue, today } from './dates.js';

const c = collections; // { users, otps, sessions, orders, payments, tickets, ticketReplies, credits, enquiries }

export const nowStr = (offsetMs = 0) =>
  new Date(Date.now() + offsetMs).toISOString().slice(0, 19).replace('T', ' ');

const oid = (v) => { try { return new ObjectId(String(v)); } catch { return null; } };
const pub = (doc) => doc ? { ...doc, id: String(doc._id) } : null;
const ciEmail = (email) =>
  new RegExp(`^${String(email).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'i');

export async function ensureAccountIndexes() {
  await c.users.createIndex({ email: 1 }, { unique: true, name: 'uniq_email' });
  await c.users.createIndex({ ref_code: 1 }, { name: 'idx_ref', sparse: true });
  await c.otps.createIndex({ email: 1, purpose: 1, consumed_at: 1 }, { name: 'idx_otp_lookup' });
  await c.sessions.createIndex({ token_hash: 1 }, { unique: true, name: 'uniq_token' });
  await c.sessions.createIndex({ user_id: 1 }, { name: 'idx_sess_user' });
  await c.orders.createIndex({ user_id: 1 }, { name: 'idx_orders_user' });
  await c.orders.createIndex({ email: 1 }, { name: 'idx_orders_email', sparse: true });
  await c.payments.createIndex({ user_id: 1 }, { name: 'idx_pay_user' });
  await c.payments.createIndex({ email: 1 }, { name: 'idx_pay_email', sparse: true });
  await c.tickets.createIndex({ user_id: 1 }, { name: 'idx_tickets_user' });
  await c.ticketReplies.createIndex({ ticket_id: 1 }, { name: 'idx_replies_ticket' });
  await c.credits.createIndex({ user_id: 1 }, { name: 'idx_credits_user' });
  // Self-cleaning collections: expired OTPs vanish after a day, session rows a
  // month after their own 30-day expiry, failed-login counters after an hour.
  await c.otps.createIndex({ created_dt: 1 }, { expireAfterSeconds: 86400, name: 'ttl_otps' });
  await c.sessions.createIndex({ created_dt: 1 }, { expireAfterSeconds: 35 * 86400, name: 'ttl_sessions' });
  await c.authFails.createIndex({ ts: 1 }, { expireAfterSeconds: 3600, name: 'ttl_fails' });
  await c.authFails.createIndex({ k: 1, ts: 1 }, { name: 'idx_fails_k' });
}

/* ── durable brute-force throttle (survives restarts) ──────────── */
/** Counts a try, then says whether it is allowed. Counting comes first, so tries
 *  sent at the same moment cannot slip past the limit together. */
export async function takeTry(key, max = 10, windowMs = 15 * 60 * 1000) {
  const k = String(key).toLowerCase(), { insertedId } = await c.authFails.insertOne({ k, ts: new Date() });
  const n = await c.authFails.countDocuments({ k, ts: { $gt: new Date(Date.now() - windowMs) } });
  if (n > max) await c.authFails.deleteOne({ _id: insertedId }); // a refused try does not make the wait longer
  return n <= max;
}
export async function clearAuthFails(key) {
  await c.authFails.deleteMany({ k: String(key).toLowerCase() });
}

/* ── users ─────────────────────────────────────────────────────── */
function decUser(u) {
  if (!u) return u;
  if (u.phone) u.phone = decrypt(u.phone);
  if (u.totp_secret) u.totp_secret = decrypt(u.totp_secret);
  if (u.totp_pending) u.totp_pending = decrypt(u.totp_pending);
  return u;
}
export async function userByEmail(email) {
  return decUser(pub(await c.users.findOne({ email: String(email).toLowerCase() })));
}
export async function userById(id) {
  const _id = oid(id); if (!_id) return null;
  return decUser(pub(await c.users.findOne({ _id })));
}
/** Turns a confirmed sign-up form into an account. Returns null if the address already has one. */
export async function openAccount(s) {
  const f = s.form, set = {
    name: f.name, phone: f.phone, company: f.company, password_hash: f.password_hash,
    consent_version: f.consent_version, consent_at: f.consent_at, marketing_optin: f.marketing_optin ? 1 : 0,
    email_verified_at: nowStr(), updated_at: nowStr(), ...(f.referred_by ? { referred_by: f.referred_by } : {}),
  };
  // An account from before this change may still be waiting for its first confirmation.
  const old = await c.users.findOneAndUpdate({ email: s.email, email_verified_at: null }, { $set: set });
  if (old) return String(old._id);
  try { return String((await c.users.insertOne({ email: s.email, mfa_enabled: 0, ref_code: null, referred_by: null, created_at: nowStr(), ...set })).insertedId); }
  catch (e) { if (e.code === 11000) return null; throw e; }
}
export async function verifyEmail(id) {
  await c.users.updateOne({ _id: oid(id) }, { $set: { email_verified_at: nowStr(), updated_at: nowStr() } });
}
export async function updateProfile(p) {
  await c.users.updateOne({ _id: oid(p.id) }, {
    $set: { name: p.name, phone: encrypt(p.phone), company: p.company, marketing_optin: p.marketing_optin ? 1 : 0, updated_at: nowStr() },
  });
}
export async function setPassword(hash, id) {
  await c.users.updateOne({ _id: oid(id) }, { $set: { password_hash: hash, updated_at: nowStr() } });
}
export async function setMfa(on, id) {
  await c.users.updateOne({ _id: oid(id) }, { $set: { mfa_enabled: on ? 1 : 0, updated_at: nowStr() } });
}
// A new secret waits in totp_pending until a code from it is confirmed, so
// starting set-up never weakens an authenticator that is already on.
export async function setTotpPending(id, secret) {
  await c.users.updateOne({ _id: oid(id) }, { $set: { totp_pending: encrypt(secret), updated_at: nowStr() } });
}
export async function enableTotp(id, secret, step) {
  await c.users.updateOne({ _id: oid(id) }, { $set: { totp_secret: encrypt(secret), totp_pending: null, totp_enabled: 1, totp_last_step: step, updated_at: nowStr() } });
}
export async function disableTotp(id) {
  await c.users.updateOne({ _id: oid(id) }, { $set: { totp_secret: null, totp_pending: null, totp_enabled: 0, updated_at: nowStr() } });
}
/** True once per 30-second code: a code that has been used is refused. */
export async function useTotpStep(id, step) {
  const r = await c.users.updateOne(
    { _id: oid(id), $or: [{ totp_last_step: { $exists: false } }, { totp_last_step: null }, { totp_last_step: { $lt: step } }] },
    { $set: { totp_last_step: step } });
  return r.modifiedCount === 1;
}

/* ── between "password was right" and "signed in" ──────────────── */
export async function createTwoStep(tokenHash, userId, method, via) {
  await c.twoStep.insertOne({ token_hash: tokenHash, user_id: String(userId), method, via, attempts: 0, created_dt: new Date() });
}
/** Counts the attempt and returns the ticket in one step, so guesses sent in
 *  parallel cannot slip past the limit. */
export async function tryTwoStep(tokenHash, method, max = 5) {
  const fresh = { token_hash: tokenHash, method, created_dt: { $gt: new Date(Date.now() - 600_000) } };
  const t = await c.twoStep.findOneAndUpdate({ ...fresh, attempts: { $lt: max } }, { $inc: { attempts: 1 } });
  if (t) return { ticket: t };
  return { exhausted: Boolean(await c.twoStep.findOne(fresh)) };
}
export async function endTwoStep(tokenHash) {
  await c.twoStep.deleteOne({ token_hash: tokenHash });
}

/** At most `max` automatic emails a day to one address, however many forms are sent. */
export async function mayAutoMail(email, max = 3) {
  const day = new Date().toISOString().slice(0, 10);
  const _id = day + ':' + createHash('sha256').update(String(email).toLowerCase()).digest('hex');
  const count = () => c.mailLog.findOneAndUpdate({ _id }, { $inc: { n: 1 }, $setOnInsert: { ts: new Date() } }, { upsert: true, returnDocument: 'after' });
  // Two first-ever emails at once can both try to create the row; the loser retries.
  const row = await count().catch((e) => { if (e.code === 11000) return count(); throw e; });
  return row.n <= max;
}
export async function userByRef(code) {
  return pub(await c.users.findOne({ ref_code: code }));
}
export async function setRef(code, id) {
  await c.users.updateOne({ _id: oid(id) }, { $set: { ref_code: code } });
}
export async function referrals(code) {
  return (await c.users.find({ referred_by: code })
    .project({ name: 1, email: 1, created_at: 1 }).toArray()).map(pub);
}
export async function deleteUserCascade(id) {
  const uid = String(id);
  const tix = await c.tickets.find({ user_id: uid }).project({ _id: 1 }).toArray();
  if (tix.length) await c.ticketReplies.deleteMany({ ticket_id: { $in: tix.map((t) => String(t._id)) } });
  await c.tickets.deleteMany({ user_id: uid });
  await c.credits.deleteMany({ user_id: uid });
  await c.sessions.deleteMany({ user_id: uid });
  await c.users.deleteOne({ _id: oid(id) });
}

/* ── OTPs ──────────────────────────────────────────────────────── */
export async function createOtp(email, purpose, codeHash) {
  await c.otps.insertOne({
    email: String(email).toLowerCase(), purpose, code_hash: codeHash,
    expires_at: nowStr(10 * 60 * 1000), attempts: 0, consumed_at: null, created_at: nowStr(),
    created_dt: new Date(),
  });
}
export async function freshOtp(email, purpose) {
  return pub(await c.otps.find({
    email: String(email).toLowerCase(), purpose, consumed_at: null, expires_at: { $gt: nowStr() },
  }).sort({ _id: -1 }).limit(1).next());
}
/** Counts a guess and allows it only while fewer than `max` were made (atomic). */
export async function takeOtpAttempt(id, max = 5) {
  return Boolean(await c.otps.findOneAndUpdate({ _id: oid(id), consumed_at: null, attempts: { $lt: max } }, { $inc: { attempts: 1 } }));
}
/** Uses a code up. It is deleted, so it works once and nothing is left behind. */
export async function useOtp(id) {
  return (await c.otps.deleteOne({ _id: oid(id) })).deletedCount === 1;
}
export async function recentOtps(email) {
  return c.otps.countDocuments({ email: String(email).toLowerCase(), created_at: { $gt: nowStr(-3600 * 1000) } });
}
export async function purgeOtps(email, purpose) {
  await c.otps.deleteMany({ email: String(email).toLowerCase(), ...(purpose ? { purpose } : {}) });
}

/* ── sign-up forms waiting for the emailed code ────────────────────
   Nothing becomes an account until the code from the email is typed into the
   same browser that filled in the form. A form nobody confirms is gone in a day. */
export async function createSignup(tokenHash, email, form, taken) {
  const { insertedId } = await c.signups.insertOne({ token_hash: tokenHash, email, form: { ...form, phone: encrypt(form.phone) }, taken, created_dt: new Date() });
  return String(insertedId);
}
export async function signupByToken(tokenHash) { return pub(await c.signups.findOne({ token_hash: tokenHash })); }
export async function latestSignup(email) { return pub(await c.signups.find({ email, taken: false }).sort({ _id: -1 }).limit(1).next()); }
export async function deleteSignups(email) { await c.signups.deleteMany({ email }); }

/* ── sessions ──────────────────────────────────────────────────── */
export async function createSession(tokenHash, userId, ip, ua, via = 'password') {
  await c.sessions.insertOne({
    token_hash: tokenHash, user_id: String(userId),
    created_at: nowStr(), expires_at: nowStr(30 * 86400 * 1000),
    ip: ip || null, user_agent: ua || null, revoked_at: null, via, v: 2, created_dt: new Date(),
  });
}
export async function sessionByHash(tokenHash) {
  // v 2: made since December 2026. An older one was sent to every subdomain, so it no longer opens anything.
  return pub(await c.sessions.findOne({ token_hash: tokenHash, v: 2, revoked_at: null, expires_at: { $gt: nowStr() } }));
}
export async function revokeSession(tokenHash) {
  await c.sessions.updateOne({ token_hash: tokenHash }, { $set: { revoked_at: nowStr() } });
}
export async function revokeAll(userId) {
  await c.sessions.updateMany({ user_id: String(userId) }, { $set: { revoked_at: nowStr() } });
}
export async function listSessions(userId) {
  return (await c.sessions.find({ user_id: String(userId), v: 2, revoked_at: null, expires_at: { $gt: nowStr() } })
    .sort({ _id: -1 }).project({ token_hash: 0 }).toArray()).map(pub);
}

/* ── orders · payments · enquiries ─────────────────────────────── */
export async function ordersByUser(userId, email) {
  return (await c.orders.find({ $or: [{ user_id: String(userId) }, { email: ciEmail(email) }] })
    .sort({ _id: -1 }).toArray()).map(pub);
}
// A checkout that somebody opened on the payment page and never paid is not the
// client's bill, even when it carries their email address. Only an invoice you
// create has no `kind`. Once a checkout is paid, the client sees its receipt.
const NOT_A_BILL = { kind: { $ne: null }, status: { $in: ['pending', 'abandoned'] } };
const forClient = (p) => p && { ...p, ...(p.status === 'pending' ? { due_on: dueOn(p), overdue: isOverdue(p) } : {}) };
export async function paymentsByUser(userId, email) {
  return (await c.payments.find({ $or: [{ user_id: String(userId) }, { email: ciEmail(email) }], $nor: [NOT_A_BILL] })
    .sort({ _id: -1 }).toArray()).map(pub).map(forClient);
}
export async function enquiriesByEmail(email) {
  return (await c.enquiries.find({ email: ciEmail(email) }).sort({ _id: -1 }).limit(100)
    .project({ interest: 1, message: 1, source: 1, status: 1, created_at: 1, consent_version: 1, consent_at: 1 }).toArray())
    .map((e) => ({ ...pub(e), message: decrypt(e.message), created_at: fmtDate(e.created_at) }));
}
// enquiries.created_at is a BSON Date (written by the enquiry API): render it
// in the same string format the dashboard expects.
const fmtDate = (d) => d instanceof Date ? d.toISOString().slice(0, 19).replace('T', ' ') : d;

export async function createOrder(o) {
  const { insertedId } = await c.orders.insertOne({
    user_id: o.user_id ? String(o.user_id) : null, email: o.email,
    title: o.title, service: o.service, amount_inr: o.amount_inr,
    status: o.status, notes: o.notes, stage: 0,
    created_at: nowStr(), updated_at: nowStr(),
  });
  return String(insertedId);
}
export async function createPayment(p) {
  const { insertedId } = await c.payments.insertOne({
    user_id: p.user_id ? String(p.user_id) : null,
    order_id: p.order_id ? String(p.order_id) : null,
    email: p.email, amount_inr: p.amount_inr, method: p.method,
    reference: p.reference, status: p.status, paid_at: p.paid_at, created_at: nowStr(),
    ...(p.status === 'pending' ? { due_on: p.due_on || addDays(today(), DAYS_TO_PAY) } : {}),
  });
  return String(insertedId);
}
export async function claimOrders(userId, email) {
  await c.orders.updateMany({ user_id: null, email: ciEmail(email) }, { $set: { user_id: String(userId) } });
}
export async function claimPayments(userId, email) {
  await c.payments.updateMany({ user_id: null, email: ciEmail(email) }, { $set: { user_id: String(userId) } });
}
export async function orderById(id) {
  const _id = oid(id); if (!_id) return null;
  return pub(await c.orders.findOne({ _id }));
}
export async function paymentById(id, userId, email) {
  const _id = oid(id); if (!_id) return null;
  return pub(await c.payments.findOne({ _id, $or: [{ user_id: String(userId) }, { email: ciEmail(email) }], $nor: [NOT_A_BILL] }));
}
// Moves a payment from one status to the next, once. Returns null if it was not in `from`.
export async function movePayment(id, from, to, { method = null, reference = null } = {}) {
  const set = { status: to, updated_at: nowStr() };
  if (to === 'received') Object.assign(set, { paid_at: nowStr(), reference: reference || 'Recorded by hand', ...(method ? { method } : {}) });
  const _id = oid(id);
  if (!_id) return null;
  const change = to === 'refunded' ? [{ $set: { ...set, refunded_at: nowStr(), refunded_inr: '$amount_inr' } }] : { $set: set };
  return pub(await c.payments.findOneAndUpdate({ _id, status: from }, change, { returnDocument: 'after' }));
}
/** A refund that Razorpay reports. `inr` is the total refunded so far. Returns null when it is not news. */
export async function recordRefund({ reference, inr }) {
  const p = await c.payments.findOne({ reference, status: { $in: ['received', 'refunded'] } });
  if (!p || inr <= (p.refunded_inr ?? (p.status === 'refunded' ? p.amount_inr : 0))) return null;
  const full = inr >= p.amount_inr;
  return pub(await c.payments.findOneAndUpdate({ _id: p._id, status: p.status, $or: [{ refunded_inr: { $exists: false } }, { refunded_inr: { $lt: inr } }] },
    { $set: { refunded_inr: inr, refunded_at: nowStr(), updated_at: nowStr(), ...(full ? { status: 'refunded' } : {}) } }, { returnDocument: 'after' }));
}
/** Allows one reminder a day, and only for an invoice that is still unpaid. */
export async function takeReminder(id) {
  const _id = oid(id); if (!_id) return null;
  return pub(await c.payments.findOneAndUpdate({ _id, status: 'pending', kind: null, email: { $ne: null }, $or: [{ reminded_at: null }, { reminded_at: { $lt: nowStr(-20 * 3600_000) } }] },
    { $set: { reminded_at: nowStr() } }, { returnDocument: 'after' }));
}
/** Unpaid invoices that passed their date since the last look. Each is returned once. */
export async function newlyOverdue(day) {
  const list = (await c.payments.find({ status: 'pending', kind: null, overdue_told: null }).limit(500).toArray()).map(pub).filter((p) => dueOn(p) < day);
  if (list.length) await c.payments.updateMany({ _id: { $in: list.map((p) => p._id) } }, { $set: { overdue_told: nowStr() } });
  return list;
}

/* ── the promises in the privacy policy ────────────────────────────
   An unfinished checkout leaves the dashboard after a week and is deleted a
   month after that. An enquiry is deleted after 24 months. */
export async function tidy() {
  await c.payments.updateMany({ status: 'pending', kind: { $ne: null }, created_at: { $lt: nowStr(-7 * 86400_000) } }, { $set: { status: 'abandoned' } });
  await c.payments.deleteMany({ status: 'abandoned', created_at: { $lt: nowStr(-37 * 86400_000) } });
  const cut = new Date(); cut.setMonth(cut.getMonth() - 24);
  await c.enquiries.deleteMany({ created_at: { $lt: cut } });
}
export async function editOrder(id, set) {
  const _id = oid(id); if (!_id) return null;
  return pub(await c.orders.findOneAndUpdate({ _id }, { $set: { ...set, updated_at: nowStr() } }, { returnDocument: 'after' }));
}
export async function setStage(stage, status, id) {
  await c.orders.updateOne({ _id: oid(id) }, { $set: { stage, status, updated_at: nowStr() } });
}

/* ── erasure (right to be forgotten; ledgers anonymised) ───────── */
export async function anonOrders(userId, email) {
  await c.orders.updateMany({ $or: [{ user_id: String(userId) }, { email: ciEmail(email) }] },
    { $set: { user_id: null, email: null, notes: null } });
}
export async function anonPayments(userId, email) {
  await c.payments.updateMany({ $or: [{ user_id: String(userId) }, { email: ciEmail(email) }] },
    { $set: { user_id: null, email: null, payer_name: null, note: null } });
}
export async function anonEnquiries(email) {
  await c.enquiries.updateMany({ email: ciEmail(email) },
    { $set: { name: '[deleted user]', email: 'deleted@user.invalid', company: null, message: null, ip: null, user_agent: null, referrer: null, landing: null, utm: null } });
}
export async function forgetEmail(email) {
  await c.subscribers.deleteMany({ email: String(email).toLowerCase() });
  await c.authFails.deleteMany({ k: String(email).toLowerCase() });
  await c.signups.deleteMany({ email: String(email).toLowerCase() });
}

/* ── tickets ───────────────────────────────────────────────────── */
export async function createTicket(userId, subject) {
  const { insertedId } = await c.tickets.insertOne({
    user_id: String(userId), subject, status: 'open', created_at: nowStr(), updated_at: nowStr(),
  });
  return String(insertedId);
}
export async function ticketsByUser(userId) {
  return (await c.tickets.find({ user_id: String(userId) }).sort({ _id: -1 }).toArray()).map(pub);
}
export async function ticketById(id, userId) {
  const _id = oid(id); if (!_id) return null;
  return pub(await c.tickets.findOne({ _id, user_id: String(userId) }));
}
export async function anyTicket(id) {
  const _id = oid(id); if (!_id) return null;
  return pub(await c.tickets.findOne({ _id }));
}
export async function touchTicket(status, id) {
  await c.tickets.updateOne({ _id: oid(id) }, { $set: { status, updated_at: nowStr() } });
}
export async function addReply(ticketId, author, body) {
  await c.ticketReplies.insertOne({ ticket_id: String(ticketId), author, body, created_at: nowStr() });
}
export async function repliesFor(ticketId) {
  return (await c.ticketReplies.find({ ticket_id: String(ticketId) }).sort({ _id: 1 })
    .project({ author: 1, body: 1, created_at: 1, _id: 0 }).toArray());
}

/* ── credits ───────────────────────────────────────────────────── */
export async function creditsByUser(userId) {
  return (await c.credits.find({ user_id: String(userId) }).sort({ _id: -1 })
    .project({ amount_inr: 1, reason: 1, created_at: 1, _id: 0 }).toArray());
}
export async function addCredit(userId, amount, reason) {
  await c.credits.insertOne({ user_id: String(userId), amount_inr: amount, reason, created_at: nowStr() });
}

/* ── admin: sign-in ────────────────────────────────────────────── */
// `pw` is a fingerprint of the admin password at the time. When the password
// changes in Render, no older sign-in matches it any more.
export async function createAdminSession(tokenHash, pw, ip, ua) {
  await c.adminSessions.insertOne({
    token_hash: tokenHash, pw, created_at: nowStr(), created_dt: new Date(),
    expires_at: nowStr(7 * 86400 * 1000), ip: ip || null, user_agent: ua || null,
  });
}
export async function adminSessionValid(tokenHash, pw) {
  return Boolean(await c.adminSessions.findOne({ token_hash: tokenHash, pw, expires_at: { $gt: nowStr() } }));
}
export async function revokeAdminSession(tokenHash) {
  await c.adminSessions.deleteOne({ token_hash: tokenHash });
}
export async function revokeAdminSessions(exceptHash) {
  await c.adminSessions.deleteMany({ token_hash: { $ne: exceptHash } });
}
export async function adminSessions(pw, currentHash) {
  return (await c.adminSessions.find({ pw, expires_at: { $gt: nowStr() } }).sort({ _id: -1 }).toArray())
    .map((s) => ({ created_at: s.created_at, ip: s.ip, user_agent: s.user_agent, current: s.token_hash === currentHash }));
}
/** The owner's authenticator app. The secret is stored encrypted, the recovery codes as fingerprints. */
export async function adminSettings() {
  const d = (await c.settings.findOne({ _id: 'admin' })) || {};
  return { ...d, totp_secret: decrypt(d.totp_secret), totp_pending: decrypt(d.totp_pending) };
}
export async function setAdminTotpPending(secret) {
  await c.settings.updateOne({ _id: 'admin' }, { $set: { totp_pending: encrypt(secret) } }, { upsert: true });
}
export async function setAdminTotp(secret, step, recovery) {
  await c.settings.updateOne({ _id: 'admin' }, { $set: { totp_secret: encrypt(secret), totp_pending: null, totp_last_step: step, recovery } }, { upsert: true });
}
export async function useAdminStep(step) {
  return (await c.settings.updateOne({ _id: 'admin', totp_last_step: { $lt: step } }, { $set: { totp_last_step: step } })).modifiedCount === 1;
}
export async function useAdminRecovery(hash) {
  return (await c.settings.updateOne({ _id: 'admin', recovery: hash }, { $pull: { recovery: hash } })).modifiedCount === 1;
}

/* ── admin: lists, one page at a time, newest first ────────────── */
const PAGE = 200;
async function page(coll, filter, before) {
  const from = oid(before), rows = await coll.find({ ...filter, ...(from ? { _id: { $lt: from } } : {}) }).sort({ _id: -1 }).limit(PAGE + 1).toArray();
  const more = rows.length > PAGE; if (more) rows.pop();
  return { rows: rows.map(pub), next: more ? String(rows[rows.length - 1]._id) : null, total: await coll.countDocuments(filter) };
}
export async function adminAllEnquiries(before) {
  // sorted by date, with the id deciding between two of the same moment
  const [at, id] = String(before || '').split('_'), d = new Date(at), older = oid(id) && !Number.isNaN(+d) ? { $or: [{ created_at: { $lt: d } }, { created_at: d, _id: { $lt: oid(id) } }] } : {};
  const rows = await c.enquiries.find(older).sort({ created_at: -1, _id: -1 }).limit(PAGE + 1).toArray(), more = rows.length > PAGE; if (more) rows.pop();
  const last = rows[rows.length - 1];
  return { rows: rows.map((e) => ({ ...pub(e), message: decrypt(e.message), created_at: fmtDate(e.created_at) })), next: more ? `${last.created_at.toISOString()}_${last._id}` : null, total: await c.enquiries.countDocuments() };
}
export async function setEnquiryStatus(id, status) {
  const _id = oid(id); if (!_id) return false;
  const r = await c.enquiries.updateOne({ _id }, { $set: { status: String(status).slice(0, 40) } });
  return r.matchedCount === 1;
}
export const adminAllOrders = (before) => page(c.orders, {}, before);
export async function adminAllPayments(before) {
  const r = await page(c.payments, { status: { $ne: 'abandoned' } }, before);
  r.rows = r.rows.map((p) => (p.status === 'pending' && p.kind ? { ...p, unfinished: true } : forClient(p)));
  return r;
}
export async function adminAllTickets(before) {
  const r = await page(c.tickets, {}, before), ids = r.rows.map((t) => t.id);
  const replies = await c.ticketReplies.find({ ticket_id: { $in: ids } }).sort({ _id: 1 }).project({ _id: 0 }).toArray();
  const people = await c.users.find({ _id: { $in: r.rows.map((t) => oid(t.user_id)).filter(Boolean) } }).project({ name: 1, email: 1 }).toArray();
  for (const t of r.rows) {
    t.replies = replies.filter((x) => x.ticket_id === t.id);
    const u = people.find((x) => String(x._id) === t.user_id); t.client = u ? { name: u.name, email: u.email } : null;
  }
  return r;
}
export async function adminAllClients(before) {
  const r = await page(c.users, {}, before);
  r.rows = r.rows.map((u) => ({ id: u.id, name: u.name, email: u.email, phone: decrypt(u.phone) || '', company: u.company || '',
    emailVerified: Boolean(u.email_verified_at), created_at: u.created_at }));
  return r;
}
export async function removeMail(_id) { await c.outbox.deleteOne({ _id }); }
export async function adminSubscribers() {
  return (await c.subscribers.find().sort({ _id: -1 }).limit(5000).toArray()).map((s) => ({ email: s.email, created_at: fmtDate(s.created_at) || null }));
}
export async function adminStats() {
  const [leads, clients, orders, tickets, newLeads, paid, subs, failed] = await Promise.all([
    c.enquiries.countDocuments(), c.users.countDocuments(), c.orders.countDocuments(),
    c.tickets.countDocuments({ status: { $ne: 'closed' } }), c.enquiries.countDocuments({ status: 'new' }),
    c.payments.aggregate([{ $match: { status: 'received' } }, { $group: { _id: null, sum: { $sum: { $subtract: ['$amount_inr', { $ifNull: ['$refunded_inr', 0] }] } } } }]).toArray(),
    c.subscribers.countDocuments(), c.outbox.countDocuments(),
  ]);
  return { leads, newLeads, clients, orders, openTickets: tickets, revenue: paid[0]?.sum || 0, subscribers: subs, failedMail: failed };
}

/* ── public payments ───────────────────────────────────────────── */
export async function createPendingPayment(p) {
  const { insertedId } = await c.payments.insertOne({
    user_id: null, order_id: null,
    email: p.email || null, payer_name: p.name || null,
    amount_inr: p.amount_inr,
    method: 'gateway', reference: null, status: 'pending',
    kind: p.kind || 'payment', rzp_order_id: p.rzp_order_id, note: p.note || null,
    paid_at: null, created_at: nowStr(),
  });
  return String(insertedId);
}
/** Remember every checkout opened for a payment, not just the latest: the
 *  customer may finish in the first window after opening a second. */
export async function setPaymentRzpOrder(p, rzpOrderId) {
  await c.payments.updateOne({ _id: oid(p.id) }, {
    $set: { rzp_order_id: rzpOrderId },
    $addToSet: { rzp_order_ids: { $each: [p.rzp_order_id, rzpOrderId].filter(Boolean) } },
  });
}
/** Pending → received, once. The status is part of the update's condition, so
 *  of two simultaneous confirmations only one can win. */
export async function markPaymentPaidByRzpOrder({ orderId, reference, paidPaise = null, invoiceId = null }) {
  const id = String(orderId);
  const match = { $or: [{ rzp_order_id: id }, { rzp_order_ids: id }], ...(invoiceId ? { _id: oid(invoiceId) } : {}) };
  const doc = pub(await c.payments.findOne(match));
  if (!doc) return { found: false };
  const waiting = ['pending', 'abandoned']; // a checkout from last month can still be paid
  if (!waiting.includes(doc.status)) return { found: true, alreadyPaid: true, payment: doc };
  if (paidPaise !== null && Number(paidPaise) !== doc.amount_inr * 100) return { found: true, mismatch: true, payment: doc };
  const paid = { status: 'received', reference, paid_at: nowStr() };
  const r = await c.payments.updateOne({ _id: doc._id, status: { $in: waiting } }, { $set: paid });
  if (r.modifiedCount !== 1) return { found: true, alreadyPaid: true, payment: pub(await c.payments.findOne({ _id: doc._id })) };
  return { found: true, alreadyPaid: false, payment: { ...doc, ...paid } };
}
