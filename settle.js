// settle.js: the one place a Razorpay payment becomes "received".
//
// Two messages can report the same payment: the customer's browser and
// Razorpay's webhook, in either order or at the same instant. Whichever gets
// here first wins the database update; only the winner records the lead and
// sends the emails, so they happen exactly once.

import { createEnquiry } from './db.js';
import { markPaymentPaidByRzpOrder, userByEmail } from './account-db.js';
import { sendMail, sendBranded, greeting } from './mailer.js';
import { buildInvoicePDF, invNo } from './receipt.js';

const OWNER = process.env.NOTIFY_EMAIL || process.env.SMTP_USER || 'nextimaginations@gmail.com';
const SITE = process.env.PUBLIC_URL || 'https://www.nextimaginations.com';
const tellOwner = (subject, text) => sendMail({ to: OWNER, subject, text }).catch((e) => console.error('[mail] owner note failed:', e.message));
const rs = (n) => '₹' + Number(n || 0).toLocaleString('en-IN');

/** @returns {{found:boolean, alreadyPaid?:boolean, mismatch?:boolean}} */
export async function settlePayment({ orderId, paymentId, paidPaise = null, invoiceId = null, ip = null, userAgent = '' }) {
  const reference = 'RZP:' + paymentId;
  const r = await markPaymentPaidByRzpOrder({ orderId, reference, paidPaise, invoiceId });
  if (r.mismatch) {
    tellOwner(`CHECK THIS PAYMENT: amount does not match (${paymentId})`, `Razorpay reports ${rs(paidPaise / 100)} for order ${orderId}, but we expected ${rs(r.payment.amount_inr)}. It has NOT been marked as paid. Please check the Razorpay dashboard.`);
    return r;
  }
  if (!r.found) return r;
  if (r.alreadyPaid) {
    if (r.payment.reference !== reference) { // different money for something already settled or cancelled
      const cancelled = r.payment.status === 'cancelled';
      tellOwner(`${cancelled ? 'PAID AFTER CANCELLING' : 'PAID TWICE'}: ${r.payment.email || 'client'} (${rs(r.payment.amount_inr)})`, cancelled
        ? `A payment (${paymentId}) arrived for an invoice you had cancelled. You probably need to refund it in Razorpay.`
        : `A second payment (${paymentId}) arrived for something already paid (${r.payment.reference || 'recorded by hand'}). You probably need to refund one of them.`);
    }
    return r;
  }
  await afterPaid(r.payment, paymentId, ip, userAgent);
  return r;
}

async function afterPaid(p, paymentId, ip, userAgent) {
  const attach = async (payer) => {
    try { return [{ filename: `${invNo(p.id)}.pdf`, content: await buildInvoicePDF({ ...p, status: 'received', method: p.method || 'online' }, payer, null), contentType: 'application/pdf' }]; }
    catch (e) { console.error('receipt PDF not made:', e.message); return undefined; }
  };
  if (!p.kind) { // an invoice from the client dashboard
    tellOwner(`Payment received: ${rs(p.amount_inr)}`, `${p.email || 'A client'} paid invoice ${p.id} online (${paymentId}).`);
    if (p.email) {
      const u = await userByEmail(p.email).catch(() => null);
      sendBranded({
        to: p.email, subject: `Receipt ${invNo(p.id)} | Next Imaginations`, heading: 'We have received your payment',
        lines: [`Hello ${greeting(u?.name)}, thank you for your payment of ${rs(p.amount_inr)}.`, 'Your receipt is attached. You can also download it from your dashboard, under Payments.'],
        cta: { label: 'Open your dashboard', url: `${SITE}/profile#payments` },
        attachments: await attach(u || { name: p.email, email: '' }),
      }).catch((e) => console.error('[mail] receipt failed:', e.message));
    }
    return;
  }
  const consult = p.kind === 'consultation';
  const disc = p.discount_inr ? ` (coupon ${p.coupon}, −₹${p.discount_inr})` : '';
  const hi = greeting(p.payer_name);
  try {
    await createEnquiry({
      name: p.payer_name || 'Client', email: p.email || null,
      interest: consult ? 'Written plan (paid)' : 'Online payment', source: consult ? 'consultation' : 'payment',
      message: `${consult ? 'Booked and paid for a written plan' : 'Made an online payment'}: ${rs(p.amount_inr)}${disc} (Razorpay ${paymentId}).${p.note ? ' Note: ' + p.note : ''}`,
      ip, user_agent: String(userAgent || '').slice(0, 300),
    });
  } catch (e) { console.error('payment lead not saved:', e.message); } // the payment itself is already recorded
  if (p.email) sendBranded({
    to: p.email,
    subject: consult ? 'Your written plan is booked | Next Imaginations' : 'We have received your payment | Next Imaginations',
    heading: consult ? `Hello ${hi}, your written plan is booked` : `Hello ${hi}, we have received your payment`,
    lines: consult ? [
      `Thank you for your payment of ${rs(p.amount_inr)}${disc}. One of our consultants will email you within one business day to arrange your 45-minute session. Your receipt is attached.`,
      'After the session we will send you the written plan. If you go ahead with a project, we take this fee off your first bill.',
      'If you need to cancel, tell us before the session and we will refund the full amount.',
    ] : [
      `Thank you for your payment of ${rs(p.amount_inr)}${disc}. Your receipt is attached.`,
      'If you have a question about this payment, reply to this email.',
    ],
    cta: { label: 'See our work', url: `${SITE}/work` },
    attachments: await attach({ name: p.payer_name || p.email, email: p.email }),
  }).catch((e) => console.error('[mail] pay ack failed:', e.message));
  tellOwner(`PAID ${consult ? 'written plan' : 'payment'}: ${p.payer_name || 'Client'} (${rs(p.amount_inr)})`, `${p.payer_name || 'Client'} <${p.email}> paid ${rs(p.amount_inr)}${disc} (${p.kind}, Razorpay ${paymentId}).${p.note ? '\nNote: ' + p.note : ''}`);
}
