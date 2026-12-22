// Preloaded into the API process during tests. Stands in for Razorpay so no
// real order is ever created. Everything else (database, HTTP, auth) is real.
const real = globalThis.fetch;
let n = 0;
globalThis.fetch = async (url, init) => {
  if (String(url).startsWith('https://api.razorpay.com/v1/orders')) {
    const body = JSON.parse(init.body);
    return new Response(JSON.stringify({ id: `order_T${Date.now()}${++n}`, amount: body.amount, currency: 'INR' }), { status: 200, headers: { 'content-type': 'application/json' } });
  }
  return real(url, init);
};
