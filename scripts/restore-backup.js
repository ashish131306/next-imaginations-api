// Puts a backup into a new, empty database.
//   npm run restore -- backup.txt --into next-imaginations-restored
// It reads MONGODB_URI and ENCRYPTION_KEY from the environment or from .env, and
// never writes over a database that already holds something.
import 'dotenv/config';
import fs from 'node:fs';
import { MongoClient } from 'mongodb';
import { readBackup } from '../backup.js';

const [file, flag, name] = process.argv.slice(2);
if (!file || flag !== '--into' || !name) { console.error('Usage: npm run restore -- <backup file> --into <name of a new database>'); process.exit(2); }

const client = new MongoClient(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017', { serverSelectionTimeoutMS: 8000 });
try {
  const records = readBackup(fs.readFileSync(file)); // opened and checked in full before anything is written
  const db = (await client.connect()).db(name);
  if ((await db.listCollections().toArray()).length) throw new Error(`The database "${name}" already has data. Choose a new name.`);
  const parts = new Map();
  for (const { part, doc } of records) parts.set(part, [...(parts.get(part) || []), doc]);
  for (const [part, docs] of parts) { await db.collection(part).insertMany(docs); console.log(`${part}: ${docs.length}`); }
  console.log(`Restored ${records.length} records into "${name}". To use it, set DB_NAME to "${name}" in Render.`);
} catch (e) { console.error(e.message); process.exitCode = 1; }
finally { await client.close(); }
process.exit(process.exitCode || 0);
