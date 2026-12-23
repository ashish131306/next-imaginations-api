// dates.js: dates that clients read are Indian dates. The database keeps UTC.
const IST = 5.5 * 3600_000;
/** '2026-03-31 20:10:00' in UTC is '2026-04-01' in India. A plain date is already a date. */
export function indianDay(v) {
  if (v instanceof Date) return new Date(v.getTime() + IST).toISOString().slice(0, 10);
  const s = String(v || '');
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return s;
  const t = Date.parse(s.replace(' ', 'T') + (/Z$|[+-]\d\d:?\d\d$/.test(s) ? '' : 'Z'));
  return Number.isNaN(t) ? '' : new Date(t + IST).toISOString().slice(0, 10);
}
const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
/** '2026-04-01' or a timestamp becomes '1 April 2026'. */
export function sayDate(v) {
  const [y, m, d] = indianDay(v).split('-').map(Number);
  return y ? `${d} ${MONTHS[m - 1]} ${y}` : '';
}
export const addDays = (day, n) => new Date(Date.parse(day + 'T00:00:00Z') + n * 86400_000).toISOString().slice(0, 10);
export const today = () => indianDay(new Date());

/** The terms on the website give clients 7 days to pay an invoice. */
export const DAYS_TO_PAY = 7;
export const dueOn = (p) => p.due_on || addDays(indianDay(p.created_at || new Date()), DAYS_TO_PAY);
export const isBill = (p) => p.status === 'pending' && !p.kind;
export const isOverdue = (p) => isBill(p) && dueOn(p) < today();
