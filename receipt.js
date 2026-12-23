// receipt.js: the PDF a client receives for a payment. Used when a payment is
// recorded by hand and when one arrives online, so both look the same.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import PDFDocument from 'pdfkit';
import { dueOn, sayDate } from './dates.js';

const GSTIN = String(process.env.GSTIN || '').trim();
const SITE = () => (process.env.PUBLIC_URL || 'https://www.nextimaginations.com').replace(/\/$/, '');
const PAY_ONLINE = () => Boolean(process.env.RAZORPAY_KEY_ID && process.env.RAZORPAY_KEY_SECRET);
// Your bank account and UPI ID, printed on unpaid invoices. Optional: set PAYMENT_DETAILS in Render, with | between the lines.
const DETAILS = () => String(process.env.PAYMENT_DETAILS || '').split('|').map((x) => x.trim()).filter(Boolean).slice(0, 6);

/** How to pay an unpaid invoice. The email and the PDF both print these lines, so they always agree. */
export function howToPay(hasAccount) {
  const d = DETAILS(), out = [];
  if (PAY_ONLINE()) out.push(`To pay online, ${hasAccount ? 'sign in at' : 'create an account with this email address at'} ${SITE()}/account, open Payments and press Pay now.`);
  out.push(d.length ? `For a bank transfer or UPI: ${d.join(', ')}.` : 'To pay by bank transfer or UPI, write to nextimaginations@gmail.com or message +91 89300 06242 on WhatsApp, and we will send you the details.');
  return out;
}
export const kindOf = (p) => ({ received: 'Receipt', refunded: 'Refund note', cancelled: 'Cancelled invoice' }[p.status] || 'Invoice');
export const invNo = (id) => `NI-${String(id).slice(-6).toUpperCase()}`;
// The logo as drawing instructions, so receipts stay sharp and need no picture file.
const LOGO = {body: 'M0 0H26A42 58 0 0 1 68 58V40H94V96H68A42 58 0 0 1 26 38V96H0Z', dot: 'M95 14A14 14 0 1 1 67 14A14 14 0 0 1 95 14Z', word: 'M5.42 0V-54.6H25.12L42.53 -8.94H44.21V-54.6H54.5V0H34.68L17.32 -45.66H15.71V0ZM80.74 1.05Q70.87 1.05 65.7 -4.91Q60.53 -10.87 60.53 -21.06Q60.53 -27.89 62.85 -32.8Q65.18 -37.7 69.66 -40.38Q74.14 -43.05 80.61 -43.05Q89.91 -43.05 94.87 -37.39Q99.83 -31.72 99.83 -20.77V-18.41H71.22Q71.57 -13.01 74.02 -9.87Q76.48 -6.73 80.75 -6.73Q84.11 -6.73 86.15 -8.72Q88.19 -10.71 88.87 -13.44H99.28Q98.62 -9.55 96.46 -6.26Q94.3 -2.97 90.42 -0.96Q86.54 1.05 80.74 1.05ZM71.22 -25.38H89.14Q88.87 -30.28 86.7 -32.96Q84.54 -35.64 80.54 -35.64Q76.58 -35.64 74.19 -33.08Q71.79 -30.51 71.22 -25.38ZM101.05 0V-0.42L113.88 -21.89L102.42 -41.58V-42H114.34L121.25 -29.22H122.89L129.54 -42H140.54V-41.58L129.72 -22.16L142.3 -0.42V0H130.15L121.97 -14.94H120.33L112.4 0ZM152.65 0Q151.05 -1.89 150.1 -4.55Q149.16 -7.21 149.16 -12.53V-34.23H143.42V-42H149.3V-52.5H160.04V-42H166.87V-34.23H160.05V-13.72Q160.05 -8.17 161.31 -5.24Q162.57 -2.31 164.32 -0.42V0ZM187.52 0V-54.6H198.88V0ZM207.75 0V-42H217.87V-35.69H219.55Q220.72 -38.76 223.32 -40.9Q225.93 -43.05 230.77 -43.05Q235.13 -43.05 238.03 -41.12Q240.93 -39.19 242.45 -35.69H244.13Q245.38 -38.89 248.07 -40.97Q250.75 -43.05 255.42 -43.05Q262.23 -43.05 265.56 -38.63Q268.9 -34.21 268.9 -26.7V0H257.94V-24.84Q257.94 -29.23 256.5 -31.66Q255.07 -34.09 251.85 -34.09Q247.91 -34.09 245.86 -30.79Q243.8 -27.49 243.8 -22.67V0H232.84V-24.84Q232.84 -29.23 231.41 -31.66Q229.97 -34.09 226.75 -34.09Q222.88 -34.09 220.79 -30.79Q218.71 -27.49 218.71 -22.67V0ZM291.28 0.86Q285.45 0.86 281.67 -1.96Q277.89 -4.79 276.05 -9.75Q274.21 -14.72 274.21 -21.06Q274.21 -27.59 276.08 -32.5Q277.95 -37.4 281.73 -40.13Q285.52 -42.86 291.23 -42.86Q295.67 -42.86 298.51 -41.12Q301.34 -39.37 302.78 -36.54H304.46V-42H314.58V0H304.46V-5.46H302.78Q301.34 -2.81 298.54 -0.98Q295.73 0.86 291.28 0.86ZM294.06 -6.95Q298.42 -6.95 301.03 -10.76Q303.64 -14.56 303.64 -21Q303.64 -27.5 301.03 -31.28Q298.42 -35.05 294.06 -35.05Q290.08 -35.05 287.82 -31.52Q285.56 -27.99 285.56 -21Q285.56 -14.01 287.82 -10.48Q290.08 -6.95 294.06 -6.95ZM340.84 15.04Q335.1 15.04 331.55 13.64Q328 12.24 326.07 10.1Q324.14 7.97 323.35 5.75Q322.56 3.52 322.41 1.81H333.12Q333.47 3.87 335.15 5.57Q336.82 7.27 340.75 7.27Q345.16 7.27 347.39 4.69Q349.62 2.11 349.62 -2.73V-7.67H347.94Q346.95 -4.68 344.28 -2.95Q341.62 -1.22 337.25 -1.22Q329.11 -1.22 324.78 -6.93Q320.45 -12.63 320.45 -22.18Q320.45 -28.31 322.35 -33.03Q324.25 -37.75 328.03 -40.4Q331.81 -43.05 337.43 -43.05Q341.82 -43.05 344.44 -41.37Q347.07 -39.7 348.32 -36.92H350V-42H360.12V-3.07Q360.12 5.59 355.38 10.31Q350.64 15.04 340.84 15.04ZM340.12 -9.04Q344.37 -9.04 346.78 -12.6Q349.18 -16.17 349.18 -22.17Q349.18 -28.18 346.77 -31.71Q344.36 -35.24 340.12 -35.24Q336.17 -35.24 333.85 -31.96Q331.54 -28.67 331.54 -22.17Q331.54 -15.54 333.85 -12.29Q336.16 -9.04 340.12 -9.04ZM368.8 0V-42H379.76V0ZM374.28 -46.94Q371.36 -46.94 369.85 -48.48Q368.34 -50.02 368.34 -52.5Q368.34 -54.98 369.85 -56.52Q371.36 -58.06 374.28 -58.06Q377.22 -58.06 378.72 -56.52Q380.23 -54.98 380.23 -52.5Q380.23 -50.02 378.72 -48.48Q377.22 -46.94 374.28 -46.94ZM388.44 0V-42H398.57V-35.7H400.25Q401.5 -38.89 404.16 -40.97Q406.81 -43.05 411.87 -43.05Q418.9 -43.05 422.38 -38.63Q425.87 -34.21 425.87 -26.7V0H414.9V-24.84Q414.9 -29.29 413.32 -31.69Q411.74 -34.09 408.18 -34.09Q404.01 -34.09 401.71 -30.82Q399.41 -27.55 399.41 -22.67V0ZM448.25 0.86Q442.41 0.86 438.63 -1.96Q434.85 -4.79 433.02 -9.75Q431.18 -14.72 431.18 -21.06Q431.18 -27.59 433.05 -32.5Q434.92 -37.4 438.7 -40.13Q442.48 -42.86 448.2 -42.86Q452.64 -42.86 455.48 -41.12Q458.31 -39.37 459.75 -36.54H461.43V-42H471.55V0H461.43V-5.46H459.75Q458.31 -2.81 455.5 -0.98Q452.7 0.86 448.25 0.86ZM451.02 -6.95Q455.39 -6.95 458 -10.76Q460.61 -14.56 460.61 -21Q460.61 -27.5 458 -31.28Q455.39 -35.05 451.02 -35.05Q447.05 -35.05 444.79 -31.52Q442.53 -27.99 442.53 -21Q442.53 -14.01 444.79 -10.48Q447.05 -6.95 451.02 -6.95ZM486.3 0Q484.69 -1.89 483.75 -4.55Q482.8 -7.21 482.8 -12.53V-34.23H477.06V-42H482.94V-52.5H493.69V-42H500.51V-34.23H493.7V-13.72Q493.7 -8.17 494.96 -5.24Q496.22 -2.31 497.97 -0.42V0ZM506.03 0V-42H516.99V0ZM511.51 -46.94Q508.58 -46.94 507.08 -48.48Q505.57 -50.02 505.57 -52.5Q505.57 -54.98 507.08 -56.52Q508.58 -58.06 511.51 -58.06Q514.44 -58.06 515.95 -56.52Q517.45 -54.98 517.45 -52.5Q517.45 -50.02 515.95 -48.48Q514.44 -46.94 511.51 -46.94ZM543.4 1.05Q533.06 1.05 527.96 -4.94Q522.87 -10.92 522.87 -21Q522.87 -31.08 527.96 -37.07Q533.06 -43.05 543.4 -43.05Q553.75 -43.05 558.84 -37.07Q563.94 -31.08 563.94 -21Q563.94 -10.92 558.84 -4.94Q553.75 1.05 543.4 1.05ZM543.4 -6.37Q548.17 -6.37 550.38 -10.07Q552.59 -13.78 552.59 -21.03Q552.59 -28.29 550.38 -31.96Q548.17 -35.63 543.4 -35.63Q538.64 -35.63 536.43 -31.96Q534.22 -28.29 534.22 -21.03Q534.22 -13.78 536.43 -10.07Q538.64 -6.37 543.4 -6.37ZM569.81 0V-42H579.94V-35.7H581.62Q582.87 -38.89 585.53 -40.97Q588.18 -43.05 593.24 -43.05Q600.27 -43.05 603.75 -38.63Q607.24 -34.21 607.24 -26.7V0H596.27V-24.84Q596.27 -29.29 594.69 -31.69Q593.11 -34.09 589.55 -34.09Q585.38 -34.09 583.08 -30.82Q580.78 -27.55 580.78 -22.67V0ZM630.84 1.05Q623.96 1.05 619.83 -1.14Q615.71 -3.33 613.78 -6.69Q611.86 -10.04 611.59 -13.44H622.03Q622.37 -11.59 623.52 -10.04Q624.67 -8.48 626.62 -7.6Q628.57 -6.72 631.36 -6.72Q634.76 -6.72 636.29 -7.92Q637.81 -9.11 637.81 -11.01Q637.81 -12.75 636.43 -13.94Q635.04 -15.14 631.94 -16.14L626.91 -17.83Q623.29 -19.09 620.25 -20.59Q617.21 -22.1 615.38 -24.47Q613.55 -26.84 613.55 -30.59Q613.55 -36.17 617.78 -39.61Q622.01 -43.05 629.73 -43.05Q635.32 -43.05 638.88 -41.31Q642.45 -39.56 644.25 -36.66Q646.06 -33.75 646.34 -30.24H636.3Q635.96 -32.77 634.2 -34.22Q632.44 -35.66 629.32 -35.66Q626.53 -35.66 625.13 -34.57Q623.73 -33.48 623.73 -31.6Q623.73 -29.72 625.22 -28.5Q626.71 -27.27 629.75 -26.26L634.79 -24.65Q638.4 -23.51 641.41 -22.01Q644.41 -20.5 646.2 -18.11Q647.99 -15.71 647.99 -11.89Q647.99 -6.06 643.6 -2.51Q639.2 1.05 630.84 1.05Z'};

/* Names are written in the script the client uses. A PDF font holds only some
   scripts, so each stretch of text is set in the font that has its letters. */
const FONTS = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fonts');
const face = (name) => [path.join(FONTS, `${name}-Regular.ttf`), path.join(FONTS, `${name}-Bold.ttf`)];
const SCRIPTS = [
  { file: face('NotoSansDevanagari'), has: /[\u0900-\u097F\uA8E0-\uA8FF]/ },
  { file: face('MuktaMahee'), has: /[\u0A00-\u0A7F]/, scale: 1.2 }, // its letters are drawn smaller than Noto's
  { file: face('NotoSans'), has: /[\u0000-\u052F\u1E00-\u1FFF\u2000-\u206F\u20A0-\u20BF\u2100-\u214F]/ },
];
const LATIN = SCRIPTS.length - 1;
const canPrint = (s) => [...String(s ?? '')].every((ch) => SCRIPTS.some((f) => f.has.test(ch)));
function runs(text) {
  const out = [];
  for (const ch of String(text)) {
    const last = out[out.length - 1], own = SCRIPTS.findIndex((f) => f.has.test(ch));
    // spaces and joiners stay with the word before them, or its letters would come apart
    const f = last && /[\s\u200C\u200D.,'-]/.test(ch) ? last.f : own < 0 ? LATIN : own;
    if (last && last.f === f) last.s += ch; else out.push({ f, s: ch });
  }
  return out;
}

/** @returns {Promise<Buffer>} */
export async function buildInvoicePDF(p, user, o) {
  try { return await draw(p, user, o); }
  catch (e) { // a font that cannot set one name must never stop an invoice
    console.error('receipt drawn without the client’s name:', e.message);
    return draw(p, { ...user, name: 'Client', company: '' }, o && { ...o, title: 'Professional services', service: '' });
  }
}
function draw(p, user, o) {
  return new Promise((resolve, reject) => {
    const night = '#1C0A1F', ember = '#FF5A36', ink = '#1D0F21', mute = '#64566A';
    const doc = new PDFDocument({ size: 'A4', margin: 56, info: { Title: `${kindOf(p)} ${invNo(p.id)}`, Author: 'Next Imaginations' } });
    const chunks = [];
    doc.on('data', (c) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);
    SCRIPTS.forEach((f, i) => { doc.registerFont('r' + i, f.file[0]); doc.registerFont('b' + i, f.file[1]); });
    const plain = (size = 10, color = mute) => doc.font('r' + LATIN).fontSize(size).fillColor(color);
    const bold = (size = 10, color = ink) => doc.font('b' + LATIN).fontSize(size).fillColor(color);
    /** Text in any script we have letters for. Returns the height it took. */
    const write = (text, x, y, width, { size = 10, color = ink, weight = 'r' } = {}) => {
      const parts = runs(text);
      const tall = Math.max(...parts.map(({ f }) => doc.font(weight + f).fontSize(size * (SCRIPTS[f].scale || 1)).heightOfString(String(text), { width })));
      doc.fillColor(color);
      parts.forEach(({ f, s: part }, i) => {
        doc.font(weight + f).fontSize(size * (SCRIPTS[f].scale || 1));
        const more = { width, continued: i < parts.length - 1 };
        if (i === 0) doc.text(part, x, y, more); else doc.text(part, more);
      });
      return tall;
    };
    doc.rect(0, 0, doc.page.width, 118).fill(night);
    doc.save().translate(56, 38).scale(0.31);
    doc.path(LOGO.body).fill('#FFFFFF'); doc.path(LOGO.dot).fill(ember);
    doc.translate(123, 78).path(LOGO.word).fill('#FFFFFF').restore();
    plain(9, '#CDBFD0').text('IT company, Chandigarh, India  |  nextimaginations.com', 56, 80);
    bold(16).text(kindOf(p).toUpperCase(), 56, 148);
    plain().text(`No. ${invNo(p.id)}`, 56, 174).text(`Date: ${sayDate(p.paid_at || p.created_at)}`, 56, 189);
    if (p.status === 'pending') bold().text(`Pay by: ${sayDate(dueOn(p))}`, 56, 204);
    // the client: a name we have no letters for is better left out than printed as symbols
    plain().text('Billed to', 340, 150);
    let side = 165;
    side += write(canPrint(user.name) ? user.name : 'Client', 340, side, 199, { weight: 'b' });
    if (user.company && canPrint(user.company)) side += write(user.company, 340, side, 199, { color: mute });
    if (user.email) side += write(user.email, 340, side, 199, { color: mute });
    let y = Math.max(240, side + 18);
    doc.moveTo(56, y).lineTo(539, y).strokeColor(ember).lineWidth(1).stroke();
    y += 14;
    plain(9).text('DESCRIPTION', 56, y).text('METHOD', 330, y).text('AMOUNT', 460, y, { align: 'right', width: 79 });
    y += 18;
    const what = o ? `${o.title}${o.service ? ', ' + o.service : ''}` : p.kind === 'consultation' ? 'Written plan with a 45-minute session' : 'Professional services';
    const rs = (n) => '₹' + Number(n).toLocaleString('en-IN');
    const tall = write(canPrint(what) ? what : 'Professional services', 56, y, 260, { size: 11 });
    plain(11, ink).text(p.status === 'pending' ? '-' : { gateway: 'Online', online: 'Online', upi: 'UPI', bank: 'Bank transfer', card: 'Card', cash: 'Cash' }[p.method] || '-', 330, y);
    bold(11).text(rs(p.amount_inr), 400, y, { align: 'right', width: 139 });
    y += Math.max(40, tall + 24); // a long title takes more lines
    if (p.reference) { plain(9).text(`Reference: ${p.reference}`, 56, y); y += 16; }
    doc.moveTo(56, y).lineTo(539, y).strokeColor('#E6DFE7').lineWidth(0.5).stroke();
    y += 12;
    const part = p.status === 'received' && p.refunded_inr > 0;
    plain(9).text(`Status: ${{ received: part ? `Paid, ${rs(p.refunded_inr)} refunded` : 'Paid', pending: 'Not paid yet', refunded: 'Refunded', cancelled: 'Cancelled, nothing to pay' }[p.status] || p.status}`, 56, y);
    bold(13).text(`Total  ${rs(p.amount_inr)}`, 340, y, { align: 'right', width: 199 });
    y += 44;
    if (p.status === 'pending') {
      bold(11).text('How to pay', 56, y);
      plain().y = y + 18;
      for (const line of [`Please pay by ${sayDate(dueOn(p))}.`, ...howToPay(Boolean(user.id))]) doc.text(line, 56, doc.y, { width: 483, paragraphGap: 5 });
      y = doc.y + 18;
    }
    plain(9)
      .text(`${GSTIN ? `GSTIN ${GSTIN}. Amounts are exclusive of GST unless stated.` : ''} This document was created by Next Imaginations.`.trim(), 56, y, { width: 483 })
      .text('Questions? nextimaginations@gmail.com or +91 89300 06242', 56, y + 24);
    doc.end();
  });
}
