// razorpay.js: the only file that talks to Razorpay.
const ID = process.env.RAZORPAY_KEY_ID, SECRET = process.env.RAZORPAY_KEY_SECRET;
export const rzp = { on: Boolean(ID && SECRET), keyId: ID || null, secret: SECRET || '' };

async function call(path, body) {
  const r = await fetch('https://api.razorpay.com/v1/' + path, {
    method: body ? 'POST' : 'GET',
    headers: { 'Content-Type': 'application/json', Authorization: 'Basic ' + Buffer.from(`${ID}:${SECRET}`).toString('base64') },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(15000),
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(`Razorpay answered ${r.status}: ${data?.error?.description || 'no reason given'}`), { gateway: true });
  return data;
}

export const createOrder = (amountInr, receipt, notes) => call('orders', { amount: amountInr * 100, currency: 'INR', receipt, notes });

/** Every payment made since `from`. This only reads. */
export async function paymentsSince(from) {
  const out = [], since = Math.floor(from / 1000);
  for (let skip = 0; skip < 2000; skip += 100) {
    const { items = [] } = await call(`payments?from=${since}&count=100&skip=${skip}`);
    out.push(...items);
    if (items.length < 100) break;
  }
  return out;
}
