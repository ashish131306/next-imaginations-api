// Preloaded into the API process during tests. Stands in for the outside services,
// so no real order, email or lookup is ever made. Everything else (database, HTTP,
// sign-in) is real. A test changes the answers by writing to the MOCK_STATE file.
import fs from 'node:fs';
import { createHash } from 'node:crypto';

const real = globalThis.fetch;
let n = 0;
const state = () => { try { return JSON.parse(fs.readFileSync(process.env.MOCK_STATE, 'utf8')); } catch { return {}; } };
// A fault nobody planned for, to see what the server does next.
setInterval(() => { if (state().crash) throw new Error('test crash'); }, 100).unref();
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json' } });

globalThis.fetch = async (url, init) => {
  const u = String(url), s = state();
  if (u.startsWith('https://api.razorpay.com/v1/orders')) {
    const body = JSON.parse(init.body);
    return json({ id: `order_T${Date.now()}${++n}`, amount: body.amount, currency: 'INR' });
  }
  if (u.startsWith('https://api.razorpay.com/v1/payments')) {
    const id = /payments\/(\w+)/.exec(u)?.[1], items = s.payments || [];
    return id ? json(items.find((p) => p.id === id) || { error: {} }, items.some((p) => p.id === id) ? 200 : 404) : json({ items, count: items.length });
  }
  if (u.startsWith('https://api.razorpay.com/v1/refunds')) return json({ items: s.refunds || [], count: (s.refunds || []).length });
  if (u.startsWith('https://api.brevo.com')) {
    if (s.mailDelay) await new Promise((r) => setTimeout(r, s.mailDelay));
    if (s.mail === 'down') return json({ message: 'daily limit reached' }, 402);
    if (u.endsWith('/smtp/email')) {
      const m = JSON.parse(init.body);
      console.log(`\n  [mail, dev fallback] to: ${m.to[0].email}\n  subject: ${m.subject}\n  ${m.textContent || ''}${m.attachment ? `\n  [+${m.attachment.length} attachment(s): ${m.attachment.map((a) => a.name).join(', ')}]` : ''}\n`);
      if (s.keepMail) fs.appendFileSync(s.keepMail, JSON.stringify(m) + '\n');
    }
    return json({ messageId: 'test-' + ++n }, 201);
  }
  if (u.startsWith('https://api.pwnedpasswords.com/range/')) {
    if (s.leakList === 'down') throw new Error('no answer');
    const hashes = (s.leaked || []).map((p) => createHash('sha1').update(p).digest('hex').toUpperCase()).filter((h) => h.startsWith(u.slice(-5)));
    return new Response(hashes.map((h) => h.slice(5) + ':42').concat('0000000000000000000000000000000000A:0').join('\r\n'));
  }
  return real(url, init);
};
