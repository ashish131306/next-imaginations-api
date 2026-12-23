// visitor.js: who is asking, and how often they may ask.
import { isIP } from 'node:net';

// Render puts Cloudflare in front of every service. Cloudflare writes the
// visitor's address in this header and replaces anything a visitor typed there.
// Anywhere else the header is only a claim, so it is ignored.
const BEHIND_CLOUDFLARE = Boolean(process.env.RENDER);

export function visitorIp(req) {
  const h = BEHIND_CLOUDFLARE ? String(req.headers['cf-connecting-ip'] || '').trim() : '';
  const ip = isIP(h) ? h : String(req.ip || 'unknown');
  return ip.replace(/^::ffff:(?=\d+\.)/, '');
}

/** What the limits count. One home or phone connection owns a whole IPv6 /64, so that is one visitor. */
export function visitorKey(req) {
  const ip = visitorIp(req);
  if (isIP(ip) !== 6) return ip;
  const [head, tail = ''] = ip.split('::'), a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const all = ip.includes('::') ? [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b] : a;
  return all.slice(0, 4).map((x) => parseInt(x, 16).toString(16)).join(':') + '::/64';
}

/** At most `max` requests per visitor in any `windowMs`. */
export function makeLimiter(max, message = 'Too many requests. Please try again shortly.', windowMs = 60_000) {
  const hits = new Map();
  setInterval(() => {
    const from = Date.now() - windowMs;
    for (const [k, times] of hits) if (times[times.length - 1] <= from) hits.delete(k);
  }, Math.min(windowMs, 600_000)).unref();
  return function limiter(req, res, next) {
    const k = visitorKey(req), now = Date.now(), times = (hits.get(k) || []).filter((t) => t > now - windowMs);
    if (times.length >= max) return res.status(429).json({ ok: false, error: message });
    times.push(now); hits.set(k, times);
    next();
  };
}
