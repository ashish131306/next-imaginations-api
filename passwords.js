// passwords.js: which passwords are refused.
import { createHash } from 'node:crypto';

const COMMON = new Set(['12345678', '123456789', '1234567890', 'password', 'password1',
  'qwerty123', 'iloveyou', 'admin123', '11111111', '00000000', 'abc12345', 'password123',
  'letmein1', 'welcome1', 'monkey12', 'football', 'baseball', 'superman', 'princess1']);

/** Looks a password up in the public list of leaked ones (haveibeenpwned.com).
 *  Only the first 5 of the 40 characters of its fingerprint are sent, so the
 *  list never learns the password. If the list cannot be reached, sign-up goes on. */
async function leaked(pw) {
  const print = createHash('sha1').update(pw).digest('hex').toUpperCase();
  try {
    const r = await fetch('https://api.pwnedpasswords.com/range/' + print.slice(0, 5), { headers: { 'Add-Padding': 'true' }, signal: AbortSignal.timeout(2500) });
    if (!r.ok) return false;
    return (await r.text()).split('\n').some((line) => { const [rest, n] = line.trim().split(':'); return rest === print.slice(5) && Number(n) > 0; });
  } catch { return false; }
}

export async function passwordProblem(pw) {
  const s = String(pw || '');
  if (s.length < 8) return 'Password must be at least 8 characters.';
  if (s.length > 200) return 'Password is too long.';
  if (COMMON.has(s.toLowerCase())) return 'That password is too common. Please choose a stronger one.';
  const kinds = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(s)).length;
  if (kinds < 2) return 'Use a mix of letters and numbers (or symbols) for a stronger password.';
  if (await leaked(s)) return 'That password has appeared in a data leak on another website, so it is not safe. Please choose a different one.';
  return null;
}
