# RLA Finance Dashboard — Vercel TEST backend (BELUM DEPLOY)

Port of the production Cloudflare Worker
(`../worker/src/index.js`) to a Vercel Serverless Function.
Status: **TEST preparation only. DO NOT DEPLOY yet — Vercel is not
connected, and no deploy has been done from this directory.**

## Layout

- `api/dashboard.js` — the only function. Zero dependencies (Node builtins
  only: `node:crypto` + global `fetch`). On Vercel it is served at
  `/api/dashboard`, so the frontend URL change is only:
  - Worker: `POST https://<worker>.workers.dev/dashboard`
  - Vercel: `POST https://<project>.vercel.app/api/dashboard`
- No `package.json`, no `vercel.json` needed: Vercel auto-detects
  `api/*.js` as Serverless Functions. Node runtime should be 20+ (global
  `fetch` + `AbortSignal.timeout` are used, same as the Worker).

## Env vars (NAMES ONLY — never put values in files)

Set these in the Vercel project settings (Production + Preview as needed)
before any deploy. Values must be copied from the existing secure stores
(Cloudflare Worker secrets / service-account key file), never pasted here:

| Name | Format | Notes |
|---|---|---|
| `ALLOWED_IDS` | JSON array of Telegram user IDs | Allowlist; same as Worker |
| `BOT_TOKEN` | Telegram bot token | Used ONLY to derive the initData HMAC secret |
| `CODE_MAP` | JSON object, Telegram user ID → actor code | e.g. Boss → RPD, wife → LA |
| `SERVICE_ACCOUNT_EMAIL` | Service-account email | Read-only Sheets access |
| `SERVICE_ACCOUNT_PRIVATE_KEY` | PEM private key | May be pasted with real newlines OR literal `\n` escapes — the function normalises both |
| `SHEET_ID` | Google Sheet ID | Read-only; Sheet must be shared to the service account as Viewer |
| `PEGADAIAN_PRICE` | (optional) integer | If set, gold price is fixed to this value (Worker behaviour); leave UNSET for live spot |

Security: this function is **read-only**. It never writes to the Sheet,
never touches the bot Worker, D1, or Telegram. It validates Telegram
`initData` on every request (official HMAC: secret =
HMAC-SHA256(key=`"WebAppData"`, msg=bot token); `data_check_string` from
URL-decoded sorted pairs; `auth_date` max 24h; allowlist check) and uses
a `spreadsheets.readonly` service-account JWT — exactly like the Worker.

## Behaviour parity with the Worker

- Request: `POST /api/dashboard`, JSON body
  `{ initData, year, month, period }`; `period` is `'month'` (default)
  or `'year'`. Note: the Worker validates `month` 1–12 even in year mode;
  this port preserves that.
- Responses (identical shapes/codes): `OPTIONS` → 204 + CORS;
  non-POST → 405 `{ok:false,error:'method'}`;
  bad initData → 401 `{ok:false,error:'unauthorized'}`;
  bad year/month → 400 `{ok:false,error:'bad_month'}`;
  uncaught → 500 `{ok:false,error:'server_error'}` (message never leaked).
- CORS: single origin `https://rpdigdo.github.io` only (never reflected).
- Computed output is identical: KPI, categories, trend, insights,
  `recent` (10) + full `transactions`, `investment` (gold total +
  `gold_users` rpd/la/keluarga with the same average-cost chronological
  method, `other_net` = Investasi OR Hasil Investasi non-emas,
  `vs_avg_pct`), `debt` (rpd/la/keluarga), live gold spot
  (gold-api XAU/USD ÷ 31.1034768 × ECB USD/IDR via Frankfurter, fallback
  exchangerate-api; price-null still returns 200 with null price fields).
- Gold insight (macro) is intentionally NOT fetched, per Boss 21 Oct 2026.

## Porting differences (only these)

1. **JWT signing:** Worker uses WebCrypto `subtle` + pkcs8 DER import;
   Node uses `createSign('RSA-SHA256')` with the PEM directly. The
   resulting JWT is equivalent; the OAuth token exchange is unchanged.
2. **HMAC:** Worker uses WebCrypto `subtle`; Node uses
   `createHmac('sha256')`. Same algorithm, same bytes, same hex output.
3. **Body parsing:** Worker does `await request.json()`; Vercel already
   parses JSON into `req.body`. The function also accepts a raw string
   body and empty body (fallback `{}`), same as the Worker.
4. **Response API:** Worker returns `Response` objects; Vercel uses
   `res.status()/setHeader()/end()`. Headers, status codes and JSON
   bodies are the same.
5. **Preserved quirk:** `computeDashboard` sorts gold rows by a `date`
   field that does not exist on row objects (only `key`), so the sort
   is a no-op and Sheet order is kept — exactly as in the Worker.
   Do not "fix" this without re-verifying against the Worker, or the
   average-cost order could diverge.

## Risks / things to verify at deploy time (not done here)

- **Vercel timeouts:** Hobby Serverless Functions default to 10s (Pro
  60s). The Worker path (Sheets read + 2 gold-price fetches, 5s timeout
  each) normally finishes in ~2–4s, but a slow Sheets/gold API could
  push past 10s on Hobby. If timeouts appear, raise `maxDuration`
  (needs Pro) or keep the Worker as fallback — do NOT silently lengthen
  the frontend timeout.
- **Private-key formatting:** Vercel env-var paste can mangle newlines;
  the normaliser handles real newlines and `\n` escapes, but verify a
  real deploy returns 200 before cutover (a bad key gives 500
  `server_error`, indistinguishable from other failures by design).
- **Cold starts:** first request after idle may be slower than the
  Worker (Workers have no cold start in the same way). For 2 users this
  should still be well under the frontend's long-load pattern, but
  verify with a cold request, not just a warm one.
- **CORS preflight:** Vercel must not add its own CORS handling on top
  of this function; the function sets all CORS headers itself.
- **Frontend change is 1 URL only** (fetch target), but it must be
  deployed via the existing Pages push flow and verified live before
  announcing cutover. Keep the Worker URL as fallback until the Vercel
  cutover is verified by both Boss and wife on their own phones with
  default DNS (no Private DNS).

## Local test (done, read-only)

Run locally with Node (see `/tmp` test script used for verification —
not committed here, it reads secrets in-memory only). Synthetic
`initData` signed with the official HMAC algorithm, for both users.
No Sheet writes, no bot/D1 changes, no Telegram messages, no deploy.
