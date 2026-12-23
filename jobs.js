// jobs.js: work that happens on a timer. When each job last ran is kept in the
// database, because Render's free plan puts the server to sleep: a job that came
// due while it slept runs as soon as it is awake again. The hourly check in the
// website's repository wakes it.
import { collections as c } from './db.js';
import { reportError } from './alerts.js';

const TICK = Number(process.env.JOBS_TICK_MS || 60_000), HOUR = 3600_000;

/** Two servers overlap for a moment during a deploy. Only one of them gets each run. */
async function claim(name, every) {
  const now = new Date();
  try {
    return Boolean(await c.jobs.findOneAndUpdate({ _id: name, last_at: { $lt: new Date(now - every) } }, { $set: { last_at: now } }, { returnDocument: 'after' }))
      || Boolean((await c.jobs.updateOne({ _id: name }, { $setOnInsert: { last_at: now } }, { upsert: true })).upsertedCount);
  } catch (e) { if (e.code === 11000) return false; throw e; }
}

/** @param {{name:string, every?:number, run:Function}[]} jobs `every` in hours. Without it, the job runs on each tick. */
export function startJobs(jobs) {
  let busy = false;
  setInterval(async () => {
    if (busy) return;
    busy = true;
    for (const { name, every, run } of jobs) {
      try {
        if (every && !(await claim(name, every * HOUR))) continue;
        await run();
      } catch (e) {
        await reportError('Timed job: ' + name, e);
        if (every) await c.jobs.updateOne({ _id: name }, { $set: { last_at: new Date(Date.now() - Math.max(0, every - 1) * HOUR) } }).catch(() => {}); // again in an hour
      }
    }
    busy = false;
  }, TICK).unref();
}
