// billing.js: what clients are told about money, and the checks behind it.
import * as adb from './account-db.js';
import { sendBranded, greeting } from './mailer.js';
import { OWNER, tellOwner, once } from './alerts.js';
import { buildInvoicePDF, invNo, kindOf, howToPay } from './receipt.js';
import { dueOn, sayDate, today } from './dates.js';
import { rzp, paymentsSince } from './razorpay.js';
import { settlePayment } from './settle.js';

const SITE = () => process.env.PUBLIC_URL || 'https://www.nextimaginations.com';
// Clients see GST only once the business has a GST number (set GSTIN in Render).
export const plusGst = String(process.env.GSTIN || '').trim() ? ' plus 18% GST' : '';
const rs = (n) => '₹' + Number(n || 0).toLocaleString('en-IN');

/** The account a payment belongs to, and where to write about it. */
export async function payer(p) {
  const email = (p.email || '').toLowerCase();
  const u = p.user_id ? await adb.userById(p.user_id) : (email ? await adb.userByEmail(email) : null);
  return { u, email: u?.email || email };
}

const SAY = {
  received: () => ['We have received your payment', 'thank you for your payment', ''],
  refunded: () => ['We have sent your refund', 'we have refunded your payment', ' Your bank may take a few days to show it.'],
  part: (p) => ['We have sent part of your payment back', `we have refunded ${rs(p.refunded_inr)} of your payment`, ' Your bank may take a few days to show the refund.'],
  reminder: (p) => [`A reminder about invoice ${invNo(p.id)}`, `this is a reminder about an unpaid invoice`, ''],
  pending: () => ['Your invoice is ready', 'please find your invoice', ''],
};
/** Emails the receipt, invoice, reminder or refund note, with its PDF. It never throws. */
export async function mailPayment(p, u, email, about = p.status) {
  if (!email || !SAY[about]) return;
  try {
    const o = p.order_id ? await adb.orderById(p.order_id) : null, say = SAY[about](p), unpaid = p.status === 'pending';
    const pdf = await buildInvoicePDF(p, u || { name: p.payer_name || email, email: p.payer_name ? email : '' }, o);
    await sendBranded({
      to: email,
      subject: about === 'reminder' ? `Reminder: invoice ${invNo(p.id)} | Next Imaginations` : `${kindOf(p)} ${invNo(p.id)} | Next Imaginations`,
      heading: say[0],
      lines: [
        `Hello ${greeting(u?.name || p.payer_name)}, ${say[1]}${o ? ` for "${o.title}"` : ''}.`,
        `Amount: ${rs(p.amount_inr)}${plusGst}.${say[2]}`,
        ...(unpaid ? [`Please pay by ${sayDate(dueOn(p))}.`, ...howToPay(!!u)] : []),
        ...(about === 'reminder' ? ['If you have already paid, thank you. Please reply with the date of the payment and we will match it to this invoice.'] : []),
        `A PDF copy is attached.${u ? ' You can also download it from your dashboard, under Payments.' : ''}`,
      ],
      cta: u ? { label: 'Open your dashboard', url: `${SITE()}/profile#payments` } : undefined,
      attachments: [{ filename: `${invNo(p.id)}.pdf`, content: pdf, contentType: 'application/pdf' }],
    });
  } catch (e) { console.error('[mail] receipt not sent:', e.message); }
}

/** A refund made in Razorpay. `paise` is the total refunded so far, so hearing it twice changes nothing. */
export async function takeRefund({ paymentId, paise }) {
  const p = await adb.recordRefund({ reference: 'RZP:' + paymentId, inr: Math.round(paise) / 100 });
  if (!p) return false;
  const { u, email } = await payer(p);
  await mailPayment(p, u, email, p.status === 'refunded' ? 'refunded' : 'part');
  await tellOwner(`Refund recorded: ${rs(p.refunded_inr)}`, `Razorpay refunded ${rs(p.refunded_inr)} of ${rs(p.amount_inr)} (${paymentId}). The dashboard is up to date, and ${email ? 'the client has been emailed' : 'there is no client email on file'}.`);
  return true;
}

/** Money that arrived in Razorpay with nothing on the website to match it. The owner hears about each one once. */
export async function reportUnknown(list) {
  const fresh = [];
  for (const x of list) if (await once('unknown-payment:' + x.id)) fresh.push(x);
  if (!fresh.length) return;
  console.error(`[payments] ${fresh.length} payment(s) in Razorpay match nothing on the website`);
  await tellOwner(`CHECK THIS PAYMENT: not on file (${fresh.map((x) => x.id).join(', ')})`.slice(0, 200),
    `Razorpay has ${fresh.length === 1 ? 'a payment' : `${fresh.length} payments`} that the website has no record of:\n\n${fresh.map((x) => `${x.id}${x.amount ? `, ${rs(x.amount / 100)}` : ''}${x.why ? `, ${x.why}` : ''}`).join('\n')}\n\nPlease look in the Razorpay dashboard. If you took the payment yourself, for example with a Razorpay payment link, you can ignore this.`);
}

/** Every three hours the server asks Razorpay what was paid and refunded, so a message that never arrived cannot lose a payment. */
export async function checkRazorpay() {
  if (!rzp.on) return;
  const unknown = [];
  for (const x of await paymentsSince(Date.now() - 7 * 86400_000)) {
    const money = x.status === 'captured' || x.status === 'refunded', back = Number(x.amount_refunded || 0);
    if (x.status === 'authorized' && x.created_at * 1000 < Date.now() - 3600_000) { unknown.push({ ...x, why: 'approved by the bank but not yet captured, so it will be returned to the customer unless you capture it' }); continue; }
    if (!money) continue;
    const r = x.order_id ? await settlePayment({ orderId: x.order_id, paymentId: x.id, paidPaise: x.amount, silent: x.status === 'refunded' }) : { found: false };
    if (!r.found) { if (x.status !== 'refunded') unknown.push(x); continue; }
    if (back) await takeRefund({ paymentId: x.id, paise: back });
  }
  await reportUnknown(unknown);
}

/** Tells the owner, once per invoice, that a client has not paid in time. The reminder itself is the owner's decision. */
export async function reportOverdue() {
  const list = await adb.newlyOverdue(today());
  if (!list.length) return;
  await tellOwner(list.length === 1 ? 'An invoice is overdue' : `${list.length} invoices are overdue`,
    `${list.map((p) => `${invNo(p.id)}, ${rs(p.amount_inr)}, ${p.email || 'no email on file'}, due ${sayDate(dueOn(p))}`).join('\n')}\n\nTo send a polite reminder, open your dashboard, go to Payments and press "Send a reminder": ${SITE()}/admin`);
}

export async function remind(id) {
  const p = await adb.takeReminder(id);
  if (!p) return null;
  const { u, email } = await payer(p);
  await mailPayment(p, u, email, 'reminder');
  return { emailed: Boolean(email) };
}
export { OWNER };
