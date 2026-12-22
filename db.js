// db.js: MongoDB data layer (official driver, no ORM).
//
// The rest of the app only depends on the functions exported below, so the
// storage engine is fully swappable: this file replaced the earlier SQLite
// layer without touching the API routes' behaviour.
//
// Connection string comes from MONGODB_URI (a MongoDB Atlas SRV URI in
// production, e.g. mongodb+srv://user:pass@cluster0.xxxxx.mongodb.net).

import { encrypt, decrypt } from './crypto-fields.js';
import { MongoClient, ObjectId } from 'mongodb';

const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017';
const DB_NAME = process.env.DB_NAME || 'next-imaginations';

const client = new MongoClient(MONGODB_URI, {
  maxPoolSize: 10,
  serverSelectionTimeoutMS: 8000,
});

let enquiries; // collection handle, set by connectDb()
let pageviews; // daily per-path counters

// Live collection handles for the account layer (populated by connectDb).
export const collections = {};

/** Connect once at startup. The server refuses to boot if this fails:
 *  better to crash loudly than to silently drop leads. */
export async function connectDb() {
  await client.connect();
  const db = client.db(DB_NAME);
  enquiries = db.collection('enquiries');
  pageviews = db.collection('pageviews');
  Object.assign(collections, {
    enquiries,
    users: db.collection('users'),
    otps: db.collection('otps'),
    sessions: db.collection('sessions'),
    orders: db.collection('orders'),
    payments: db.collection('payments'),
    tickets: db.collection('tickets'),
    ticketReplies: db.collection('ticket_replies'),
    credits: db.collection('credits'),
    authFails: db.collection('auth_fails'),
    subscribers: db.collection('subscribers'),
    adminSessions: db.collection('admin_sessions'),
    twoStep: db.collection('two_step'),
    mailLog: db.collection('mail_log'),
  });

  await enquiries.createIndexes([
    { key: { created_at: -1 }, name: 'idx_created_desc' },
    { key: { status: 1 }, name: 'idx_status' },
    { key: { email: 1 }, name: 'idx_email' },
  ]);

  await pageviews.createIndex({ day: 1, path: 1 }, { unique: true, name: 'idx_day_path' });
  await db.collection('subscribers').createIndex({ email: 1 }, { unique: true, name: 'uniq_sub_email' });
  await db.collection('admin_sessions').createIndex({ token_hash: 1 }, { unique: true, name: 'uniq_admin_tok' });
  await db.collection('admin_sessions').createIndex({ created_dt: 1 }, { expireAfterSeconds: 7 * 86400, name: 'ttl_admin_sess' });

  await db.collection('two_step').createIndex({ token_hash: 1 }, { unique: true, name: 'uniq_two_step' });
  await db.collection('two_step').createIndex({ created_dt: 1 }, { expireAfterSeconds: 600, name: 'ttl_two_step' });
  await db.collection('mail_log').createIndex({ ts: 1 }, { expireAfterSeconds: 86400, name: 'ttl_mail_log' });
  await db.collection('payments').createIndex({ rzp_order_id: 1 }, { name: 'idx_pay_rzp', sparse: true });
  await db.collection('payments').createIndex({ rzp_order_ids: 1 }, { name: 'idx_pay_rzp_all', sparse: true });

  // Round-trip ping so a bad URI/credentials fail at boot, not first request.
  await db.command({ ping: 1 });
  return db;
}

export async function createEnquiry(data) {
  const doc = {
    name: data.name,
    email: data.email,
    company: data.company || null,
    interest: data.interest || null,
    message: encrypt(data.message),
    source: data.source || 'contact',
    budget: data.budget || null,
    timeline: data.timeline || null,
    utm: data.utm || null,
    referrer: data.referrer || null,
    landing: data.landing || null,
    channel: data.channel || null,
    services: Array.isArray(data.services) ? data.services.slice(0, 12) : null,
    estimate: data.estimate && typeof data.estimate === 'object' ? data.estimate : null,
    ip: data.ip || null,
    user_agent: data.user_agent || null,
    status: 'new',
    created_at: new Date(),
  };
  const { insertedId } = await enquiries.insertOne(doc);
  return insertedId.toString();
}

export async function listEnquiries(limit = 500) {
  const rows = await enquiries.find({}).sort({ created_at: -1 }).limit(limit).toArray();
  return rows.map((e) => ({ ...e, message: decrypt(e.message) }));
}

export async function countEnquiries() {
  return enquiries.countDocuments();
}

export async function setStatus(id, status) {
  const { matchedCount } = await enquiries.updateOne(
    { _id: new ObjectId(id) },
    { $set: { status: String(status).slice(0, 40) } }
  );
  return matchedCount === 1;
}

/** Cheap daily page-view counter: one doc per (day, path). */
export async function recordPageview(path) {
  const day = new Date().toISOString().slice(0, 10);
  const seen = await pageviews.updateOne({ day, path }, { $inc: { n: 1 } });
  if (seen.matchedCount || (await pageviews.countDocuments({ day }, { limit: 300 })) >= 300) return; // cap new rows per day
  await pageviews.updateOne(
    { day, path },
    { $inc: { n: 1 }, $setOnInsert: { first_seen: new Date() } },
    { upsert: true }
  );
}

// Upsert a newsletter subscriber. Returns true if newly added, false if already on the list.
export async function addSubscriber(email) {
  const r = await collections.subscribers.updateOne(
    { email: String(email).toLowerCase() },
    { $setOnInsert: { email: String(email).toLowerCase(), created_at: new Date() } },
    { upsert: true }
  );
  return Boolean(r.upsertedId);
}

// Removes a newsletter address. Saying whether it was there would reveal who subscribes.
export async function removeSubscriber(email) {
  await collections.subscribers.deleteOne({ email: String(email).toLowerCase() });
}

export async function closeDb() {
  await client.close();
}
