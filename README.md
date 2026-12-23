# Next Imaginations: the server behind the website

The website is on Vercel. This server runs on Render and takes the website's
forms, its payments, the client accounts and the owner's dashboard. All data is in
MongoDB Atlas, so a restart loses nothing.

## Addresses

| Method | Path | Who | What it does |
|---|---|---|---|
| GET | `/api/health` | anyone | Says whether the server and the database answer |
| GET | `/api/ip` | anyone | Shows visitors their own address, the one the limits count |
| GET | `/api/human` | anyone | Gives the browser the small sum it solves before a form is sent |
| POST | `/api/enquiries` | anyone | Saves an enquiry. Needs consent and a solved sum |
| POST | `/api/tools/site-check` | anyone | Runs the free website check. Same needs |
| GET | `/api/pay/config` | anyone | The fee and limits for the payment page |
| POST | `/api/pay/order`, `/api/pay/verify` | anyone | Starts and confirms a payment |
| POST | `/api/razorpay/webhook` | Razorpay | Payments and refunds, each message signed |
| POST | `/api/newsletter/unsubscribe` | anyone | Removes an address. Sign-up is closed |
| POST | `/api/pv` | anyone | Counts a page view, with nothing about the visitor |
| any | `/api/auth/*` | clients | Sign-up, sign-in and the client account |
| any | `/api/auth/admin/*` | the owner | The dashboard. Needs an admin sign-in |

The admin password (`ADMIN_TOKEN`) is accepted only at `/api/auth/admin/login`.

## What each file does

| File | Job |
|---|---|
| `server.js` | Public addresses, limits, start and stop |
| `auth.js` | Client accounts, the owner's sign-in and dashboard |
| `db.js`, `account-db.js` | Everything that touches MongoDB |
| `mailer.js` | Email: daily limit, failed emails, trying again |
| `billing.js`, `settle.js`, `razorpay.js` | Invoices, payments, refunds, reminders |
| `receipt.js`, `dates.js`, `fonts/` | PDF receipts, in Indian dates, with Hindi and Punjabi letters |
| `jobs.js` | Work on a timer: unsent email, Razorpay check, clean-up, backup |
| `alerts.js` | Telling the owner once when something breaks |
| `backup.js`, `scripts/restore-backup.js` | Encrypted backups |
| `visitor.js`, `human.js`, `passwords.js`, `safe-fetch.js`, `crypto-fields.js` | Protection |

## Work on a timer

| Job | How often | What it does |
|---|---|---|
| mail | every minute | Sends failed emails again: after 1, 5 and 30 minutes, then 2, 8 and 24 hours |
| razorpay | 3 hours | Asks Razorpay for payments and refunds that no message reported |
| tidy | 6 hours | Unfinished checkouts leave the list after 7 days and are deleted a month later. Enquiries are deleted after 24 months |
| overdue | 12 hours | Tells the owner once about each overdue invoice |
| backup | 24 hours | Emails an encrypted copy to the owner, if anything changed |

On Render's free plan the server sleeps when nobody visits. A job that came due
in that time runs as soon as the server is awake. The hourly check in the website's
repository wakes it.

## Restoring a backup

You need the backup file and the `ENCRYPTION_KEY` that was in use when it was made.

```bash
# MONGODB_URI and ENCRYPTION_KEY go in .env
npm run restore -- next-imaginations-backup-2026-12-24.txt --into next-imaginations-restored
```

It writes only into a new, empty database. To use the result, set `DB_NAME` in
Render to the new name.

## Locked out of the dashboard

- **Phone lost:** use one of the eight recovery codes in place of the code.
- **Phone and recovery codes lost:** set `ADMIN_AUTHENTICATOR` to `off` in Render, sign
  in with the password, set up the authenticator again, then remove the setting.
- **Password forgotten or seen by somebody:** change `ADMIN_TOKEN` in Render. Every
  admin sign-in ends at once.

## On your own computer

```bash
npm install
cp .env.example .env    # point MONGODB_URI at a local MongoDB
npm start               # http://localhost:3000/api/health
npm test                # the real server against a real, temporary MongoDB
```

The tests replace Razorpay, Brevo and the leaked-password list with stand-ins, so
no order is created and no email is sent. They need `pdftotext` (poppler-utils).
One test runs only if the hosts file maps `internal.test` to `::ffff:127.0.0.1`.

GitHub runs the same tests on every change, and Render publishes a change only
when they pass.
