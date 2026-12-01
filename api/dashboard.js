// RLA Finance Dashboard — backend Vercel Serverless Function (TEST port).
// Port of ~/workspace/keuangan-dashboard/worker/src/index.js (Cloudflare Worker).
// DO NOT DEPLOY yet — Vercel is not connected. This file is TEST-only preparation.
// Secrets are ONLY Vercel env vars (names in README.md), NEVER in this file.
// Behaviour is intentionally identical to the Worker so the existing frontend
// works with only a URL change:
//   Worker:  POST https://<worker>.workers.dev/dashboard
//   Vercel:  POST https://<project>.vercel.app/api/dashboard
// Request:  POST /api/dashboard, body { initData, year, month, period }
//   period 'month' (default) or 'year'.
//   body.q (opsional, string): bila diisi, kembalikan hasil pencarian
//   SAJA { ok:true, search:{ keyword, total, results:[...] } } —
//   respons normal tanpa q tidak berubah bentuknya.
// Responses: OPTIONS 204 + CORS; non-POST 405 {ok:false,error:'method'};
//   invalid initData 401 {ok:false,error:'unauthorized'};
//   bad year/month 400 {ok:false,error:'bad_month'};
//   uncaught 500 {ok:false,error:'server_error'} (message never leaked).
// CORS: single origin https://rpdigdo.github.io (Telegram WebView origin),
//   same as the Worker. Do NOT reflect the request Origin.

import { createHmac, createSign } from 'node:crypto';

const ORIGIN = 'https://rpdigdo.github.io';

const MONTHS_ID = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
  'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': ORIGIN,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
  };
}

function sendJson(res, obj, status = 200) {
  res.status(status);
  res.setHeader('Content-Type', 'application/json');
  for (const [k, v] of Object.entries(corsHeaders())) res.setHeader(k, v);
  res.end(JSON.stringify(obj));
}

function hmacHex(key, msg) {
  return createHmac('sha256', key).update(msg).digest('hex');
}

// Validasi initData Telegram (algoritma resmi, sama persis dengan Worker).
// Kembalikan userId (number) atau null.
// secret = HMAC-SHA256(key="WebAppData", msg=bot token), lalu
// HMAC(secret, data_check_string dari pasangan URL-decoded yang di-sort).
function verifyInitData(initData, env) {
  if (!initData || !env.BOT_TOKEN) return null;
  let allowed = [];
  try { allowed = JSON.parse(env.ALLOWED_IDS || '[]'); } catch { allowed = []; }
  const pairs = {};
  for (const part of initData.split('&')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    pairs[decodeURIComponent(part.slice(0, eq))]
      = decodeURIComponent(part.slice(eq + 1));
  }
  if (!pairs.hash || !pairs.auth_date || !pairs.user) return null;
  const received = pairs.hash;
  delete pairs.hash;
  const dataCheckString = Object.keys(pairs).sort()
    .map((k) => k + '=' + pairs[k]).join('\n');
  const secret = createHmac('sha256', 'WebAppData').update(env.BOT_TOKEN).digest();
  if (hmacHex(secret, dataCheckString) !== received) return null;
  const authDate = parseInt(pairs.auth_date, 10);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!authDate || authDate > nowSec + 60 || nowSec - authDate > 24 * 3600) return null;
  let user = null;
  try { user = JSON.parse(pairs.user); } catch { return null; }
  if (!user || allowed.indexOf(user.id) < 0) return null;
  return user.id;
}

function base64urlJson(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

// Token akses Sheets API dari service account (JWT RS256, tanpa library).
// Perbedaan porting vs Worker: Worker memakai WebCrypto subtle + pkcs8 DER;
// di Node, createSign memakai PEM langsung (lebih sederhana, hasil JWT sama).
// Private key di env Vercel bisa berisi newline literal ATAU escape \n;
// keduanya dinormalisasi di sini.
function normalizePrivateKey(pem) {
  if (!pem) return '';
  let s = String(pem).trim();
  if (s.includes('\\n')) s = s.replace(/\\n/g, '\n');
  return s;
}

async function getAccessToken(env) {
  const nowSec = Math.floor(Date.now() / 1000);
  const unsigned = base64urlJson({ alg: 'RS256', typ: 'JWT' }) + '.'
    + base64urlJson({
      iss: env.SERVICE_ACCOUNT_EMAIL,
      scope: 'https://www.googleapis.com/auth/spreadsheets.readonly',
      aud: 'https://oauth2.googleapis.com/token',
      exp: nowSec + 3600,
      iat: nowSec,
    });
  const signer = createSign('RSA-SHA256');
  signer.update(unsigned);
  signer.end();
  const sig = signer.sign(normalizePrivateKey(env.SERVICE_ACCOUNT_PRIVATE_KEY), 'base64url');
  const jwt = unsigned + '.' + sig;
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer'
      + '&assertion=' + encodeURIComponent(jwt),
  });
  if (!res.ok) throw new Error('token_exchange_failed');
  const data = await res.json();
  if (!data.access_token) throw new Error('no_access_token');
  return data.access_token;
}

function parseSheetDate(v) {
  if (typeof v === 'number' && v > 30000 && v < 80000) {
    const d = new Date(Math.round((v - 25569) * 86400 * 1000));
    return { y: d.getUTCFullYear(), m: d.getUTCMonth() + 1, d: d.getUTCDate() };
  }
  const s = String(v || '').trim().slice(0, 10);
  let m = s.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (m) return { y: +m[1], m: +m[2], d: +m[3] };
  m = s.match(/^(\d{2})\/(\d{2})\/(\d{4})$/);
  if (m) return { y: +m[3], m: +m[2], d: +m[1] };
  return null;
}

function fmtDateKey(y, m, d) {
  return y + '-' + String(m).padStart(2, '0') + '-' + String(d).padStart(2, '0');
}

function daysInMonth(y, m) { return new Date(y, m, 0).getDate(); }

function rupiah(n) {
  return 'Rp' + String(n).replace(/\B(?=(\d{3})+(?!\d))/g, '.');
}

function parseGramsText(s) {
  if (!s) return null;
  const m = String(s).toLowerCase().replace(',', '.')
    .match(/(\d[\d.]*)\s*(gram|gr)\b/);
  if (!m) return null;
  const g = parseFloat(m[1]);
  return Number.isFinite(g) ? g : null;
}

// Pencarian transaksi (Boss 2026-12-01): by keyword, by relevance.
// Aturan cocok SAMA dengan bot Telegram (finance.js
// searchByUserFromRows): BUKAN substring mentah — kata kunci harus
// mengawali sebuah kata (atau, untuk frasa multi-kata, muncul dengan
// batas kata di kedua ujung). Jadi "emas" TIDAK cocok dengan
// "pemasukan", tapi "kop" tetap menemukan "koperasi".
// Case-insensitive. Dicocokkan di keterangan ATAU kategori, di SEMUA
// baris (semua bulan, semua user; tanpa cutoff November — ini alat
// cari, bukan hitungan kumulatif).
// Ranking relevansi (terbaru dulu bila seri):
//   (a) frasa utuh q muncul di keterangan — untuk satu kata, kata
//       utuh ("emas" di "Beli emas") di atas awalan kata saja
//       ("kop" di "koperasi");
//   (b) semua kata q cocok sebagai awalan kata di keterangan
//       (hanya relevan untuk frasa multi-kata);
//   (c) sebagian kata q cocok di keterangan;
//   (d) hanya cocok di kategori.
// Dibatasi 50 teratas; `total` = jumlah cocok sebelum batas.
function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Sama seperti matchesText bot: frasa -> batas kata di kedua ujung;
// satu kata -> ada kata yang diawali kw.
function matchText(text, kw) {
  const t = String(text || '').toLowerCase();
  if (!kw) return false;
  if (kw.includes(' ')) {
    return new RegExp('\\b' + escapeRegExp(kw) + '\\b').test(t);
  }
  return t.split(/[^a-z0-9]+/).some((w) => w.startsWith(kw));
}

function searchTransactions(values, codeMap, keyword, limit = 50) {
  const kw = String(keyword || '').toLowerCase().trim();
  if (!kw) return { total: 0, results: [] };
  const words = kw.split(/\s+/);
  const scored = [];
  for (let i = 1; i < values.length; i++) {
    const v = values[i];
    if (!v || v.length < 7) continue;
    const dt = parseSheetDate(v[0]);
    if (!dt) continue;
    const desc = v[6] || '';
    const cat = v[4] || '';
    let rank = -1;
    if (matchText(desc, kw)) {
      if (kw.includes(' ')) rank = 0;
      else {
        rank = new RegExp('\\b' + escapeRegExp(kw) + '\\b')
          .test(desc.toLowerCase()) ? 0 : 1;
      }
    } else if (!kw.includes(' ') ? false : words.every((w) => matchText(desc, w))) {
      rank = 1;
    } else if (!kw.includes(' ') ? false : words.some((w) => matchText(desc, w))) {
      rank = 2;
    } else if (matchText(cat, kw)) {
      rank = 3;
    }
    if (rank < 0) continue;
    const amount = Number(String(v[5] || '').replace(/[^\d-]/g, '')) || 0;
    const date = fmtDateKey(dt.y, dt.m, dt.d);
    scored.push({
      rank, date, rowIndex: i + 1,
      result: {
        date,
        code: codeMap[String(v[7] || '')] || '?',
        desc,
        cat,
        type: v[3] || 'Pengeluaran',
        amount,
      },
    });
  }
  scored.sort((a, b) => (a.rank - b.rank)
    || (a.date < b.date ? 1 : a.date > b.date ? -1 : 0)
    || (b.rowIndex - a.rowIndex));
  return { total: scored.length, results: scored.slice(0, limit).map((s) => s.result) };
}

// Harga emas spot (sama persis dengan Worker, termasuk urutan fallback
// gold-api -> Frankfurter/ECB, cadangan exchangerate-api, dan var
// opsional PEGADAIAN_PRICE bila di-set — lihat README).
async function fetchGoldPrice(env) {
  const peg = env && env.PEGADAIAN_PRICE
    ? parseInt(env.PEGADAIAN_PRICE, 10) : 0;
  if (peg > 0) {
    return {
      price: peg,
      date: (env && env.PEGADAIAN_PRICE_DATE)
        || new Date().toISOString().slice(0, 10),
      source: 'Pegadaian',
    };
  }
  async function fetchJson(url, ms) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(ms) });
      if (!res.ok) return null;
      return await res.json();
    } catch {
      return null;
    }
  }
  const [gold, fr] = await Promise.all([
    fetchJson('https://api.gold-api.com/price/XAU', 5000),
    fetchJson('https://api.frankfurter.app/latest?from=EUR&to=IDR,USD', 5000),
  ]);
  const usdPerOz = gold ? Number(gold.price) : 0;
  let idrPerUsd = 0;
  let fxDate = null;
  if (fr && fr.rates && Number(fr.rates.IDR) && Number(fr.rates.USD)) {
    idrPerUsd = Number(fr.rates.IDR) / Number(fr.rates.USD);
    fxDate = fr.date || null;
  }
  if (usdPerOz && idrPerUsd) {
    return {
      price: Math.round(usdPerOz / 31.1034768 * idrPerUsd),
      date: fxDate || new Date().toISOString().slice(0, 10),
      source: 'Spot (ECB rate)',
    };
  }
  const fx2 = await fetchJson(
    'https://api.exchangerate-api.com/v4/latest/USD', 5000);
  const idr2 = fx2 && fx2.rates ? Number(fx2.rates.IDR) : 0;
  if (usdPerOz && idr2) {
    return {
      price: Math.round(usdPerOz / 31.1034768 * idr2),
      date: fx2.date || new Date().toISOString().slice(0, 10),
      source: 'Spot',
    };
  }
  return null;
}

// Salinan logika computeDashboard Worker, tanpa perubahan perilaku.
// Termasuk quirk yang dipertahankan: sort goldRows memakai field `date`
// yang tidak ada di objek baris (hanya `key`), sehingga sort adalah no-op
// dan urutan baris Sheet dipertahankan — sama seperti Worker.
function computeDashboard(values, year, month, codeMap, period) {
  const rows = [];
  for (let i = 1; i < values.length; i++) {
    const v = values[i];
    const dt = parseSheetDate(v[0]);
    if (!dt) continue;
    const amount = Number(String(v[5] || '').replace(/[^\d-]/g, '')) || 0;
    rows.push({
      y: dt.y, m: dt.m, d: dt.d, key: fmtDateKey(dt.y, dt.m, dt.d),
      rowIndex: i + 1,
      type: v[3] || 'Pengeluaran',
      cat: v[4] || 'Lainnya',
      amount,
      desc: v[6] || '',
      code: codeMap[String(v[7] || '')] || '?',
      grams: parseGramsText(v[8]) ?? parseGramsText(v[6] || ''),
    });
  }

  let goldGrams = 0;
  let goldModal = 0;
  let otherNet = 0;
  const goldRows = rows.filter(
    (r) => r.cat !== 'Utang' && r.desc.toLowerCase().includes('emas') && r.grams != null)
    .sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : 0));
  for (const r of goldRows) {
    if (r.type !== 'Pemasukan') {
      goldGrams += r.grams;
      goldModal += r.amount;
    } else if (goldGrams > 0) {
      const avg = goldModal / goldGrams;
      const sold = Math.min(r.grams, goldGrams);
      goldModal -= sold * avg;
      goldGrams -= r.grams;
      if (goldGrams < 0) { goldGrams = 0; goldModal = 0; }
    }
  }
  for (const r of rows) {
    const isEmas = r.desc.toLowerCase().includes('emas');
    if ((r.cat === 'Investasi' || r.cat === 'Hasil Investasi') && !isEmas) {
      otherNet += r.type !== 'Pemasukan' ? r.amount : -r.amount;
    }
  }
  goldGrams = Math.round(goldGrams * 10000) / 10000;
  goldModal = Math.round(goldModal);
  function goldSubset(list) {
    let g = 0, m = 0;
    for (const r of list) {
      if (r.type !== 'Pemasukan') {
        g += r.grams;
        m += r.amount;
      } else if (g > 0) {
        const avg = m / g;
        const sold = Math.min(r.grams, g);
        m -= sold * avg;
        g -= r.grams;
        if (g < 0) { g = 0; m = 0; }
      }
    }
    g = Math.round(g * 10000) / 10000;
    m = Math.round(m);
    return { grams: g, gold_modal: m, value: null, gain: null,
      gain_pct: null,
      avg_buy_price: (g > 0 && m > 0) ? Math.round(m / g) : null };
  }
  const goldUsers = {
    rpd: goldSubset(goldRows.filter((r) => r.code === 'RPD')),
    la: goldSubset(goldRows.filter((r) => r.code === 'LA')),
    keluarga: goldSubset(goldRows),
  };
  const investment = { grams: goldGrams, gold_modal: goldModal,
    other_net: otherNet, price: null, price_date: null, price_source: null,
    value: null, gain: null, gain_pct: null, total: otherNet,
    avg_buy_price: (goldGrams > 0 && goldModal > 0)
      ? Math.round(goldModal / goldGrams) : null,
    gold_users: goldUsers };

  let debtRpd = 0, debtLa = 0, debtFam = 0;
  for (const r of rows) {
    if (r.cat !== 'Utang') continue;
    let d = 0;
    if (r.type === 'Utang') d = r.amount;
    else if (r.type === 'Pengeluaran') d = -r.amount;
    else continue;
    debtFam += d;
    if (r.code === 'RPD') debtRpd += d;
    else if (r.code === 'LA') debtLa += d;
  }
  const debt = { rpd: debtRpd, la: debtLa, keluarga: debtFam };

  // Sisa Tabungan kumulatif (Boss 2026-12-01): total Pemasukan -
  // Pengeluaran dari awal data sampai akhir periode yang dibuka,
  // bukan hanya periode itu — jadi saldonya nyambung antar bulan
  // (Desember sudah termasuk sisa bulan-bulan sebelumnya).
  // LIVE PER NOVEMBER (Boss 2026-12-01): data Oktober (trial)
  // TIDAK masuk hitungan — kumulatif mulai 1 Nov 2026.
  // key berupa tanggal ISO, jadi perbandingan string = perbandingan tanggal.
  const LIVE_START_KEY = '2026-11-01';
  const periodEndKey = period === 'year'
    ? fmtDateKey(year, 12, 31)
    : fmtDateKey(year, month, daysInMonth(year, month));
  let cumMasuk = 0, cumKeluar = 0;
  for (const r of rows) {
    if (r.key < LIVE_START_KEY || r.key > periodEndKey) continue;
    if (r.type === 'Pemasukan') cumMasuk += r.amount;
    else if (r.type === 'Pengeluaran') cumKeluar += r.amount;
  }
  const sisaTotal = cumMasuk - cumKeluar;

  if (period === 'year') {
    const cur = rows.filter((r) => r.y === year);
    const prv = rows.filter((r) => r.y === year - 1);
    const sumY = (list, type) => list.reduce(
      (s, r) => s + ((!type || r.type === type) ? r.amount : 0), 0);
    const masukY = sumY(cur, 'Pemasukan');
    const keluarY = cur.reduce((s, r) => s + (r.type === 'Pengeluaran' ? r.amount : 0), 0);
    const prevKeluarY = prv.reduce((s, r) => s + (r.type === 'Pengeluaran' ? r.amount : 0), 0);
    const byCatY = {};
    for (const r of cur) {
      if (r.type !== 'Pengeluaran') continue;
      byCatY[r.cat] = (byCatY[r.cat] || 0) + r.amount;
    }
    const categoriesY = Object.keys(byCatY).map((name) => ({
      name, amount: byCatY[name], pct: keluarY > 0 ? byCatY[name] / keluarY : 0,
    })).sort((a, b) => b.amount - a.amount);
    const trendLabelsY = MONTHS_ID.slice();
    const trendValuesY = [];
    for (let m = 1; m <= 12; m++) {
      trendValuesY.push(rows.reduce((s, r) => s
        + (r.y === year && r.m === m && r.type === 'Pengeluaran' ? r.amount : 0), 0));
    }
    const monthsWithData = new Set(cur.map((r) => r.m)).size;
    const trendAvgY = monthsWithData > 0 ? keluarY / monthsWithData : 0;
    const insightsY = [];
    if (cur.length > 0) {
      if (prevKeluarY > 0) {
        const pctY = (keluarY - prevKeluarY) / prevKeluarY * 100;
        const pctTxtY = Math.abs(pctY).toFixed(0) + '%';
        if (pctY > 0) insightsY.push('Pengeluaran ▲ ' + pctTxtY + ' vs tahun lalu');
        else if (pctY < 0) insightsY.push('Pengeluaran ▼ ' + pctTxtY + ' vs tahun lalu');
        else insightsY.push('Pengeluaran sama dengan tahun lalu');
        const prevByCatY = {};
        for (const r of prv) {
          if (r.type !== 'Pengeluaran') continue;
          prevByCatY[r.cat] = (prevByCatY[r.cat] || 0) + r.amount;
        }
        let bestCatY = null, bestDiffY = 0;
        for (const name of Object.keys(byCatY)) {
          const diffY = byCatY[name] - (prevByCatY[name] || 0);
          if (diffY > bestDiffY) { bestDiffY = diffY; bestCatY = name; }
        }
        if (bestCatY) {
          insightsY.push('Kategori ' + bestCatY + ' naik paling besar ▲ '
            + rupiah(bestDiffY) + ' vs tahun lalu');
        }
      }
      if (monthsWithData > 0 && keluarY > 0) {
        insightsY.push('Rata-rata pengeluaran ' + rupiah(Math.round(trendAvgY))
          + '/bulan (' + monthsWithData + ' bulan)');
      }
    }
    return {
      ok: true, period: 'year',
      year: { year, label: String(year) },
      kpi: { masuk: masukY, keluar: keluarY, selisih: masukY - keluarY, n: cur.length,
        sisa_total: sisaTotal, cum_masuk: cumMasuk, cum_keluar: cumKeluar },
      categories: categoriesY,
      trend: { labels: trendLabelsY, values: trendValuesY, avg: trendAvgY },
      insights: insightsY,
      recent: [],
      transactions: [],
      investment,
      debt,
    };
  }

  const prev = month === 1 ? { y: year - 1, m: 12 } : { y: year, m: month - 1 };
  const cur = rows.filter((r) => r.y === year && r.m === month);
  const prv = rows.filter((r) => r.y === prev.y && r.m === prev.m);

  const sum = (list, type) => list.reduce(
    (s, r) => s + ((!type || r.type === type) ? r.amount : 0), 0);
  const masuk = sum(cur, 'Pemasukan');
  const keluar = cur.reduce((s, r) => s + (r.type === 'Pengeluaran' ? r.amount : 0), 0);
  const prevKeluar = prv.reduce((s, r) => s + (r.type === 'Pengeluaran' ? r.amount : 0), 0);

  const byCat = {};
  for (const r of cur) {
    if (r.type !== 'Pengeluaran') continue;
    byCat[r.cat] = (byCat[r.cat] || 0) + r.amount;
  }
  const categories = Object.keys(byCat).map((name) => ({
    name, amount: byCat[name], pct: keluar > 0 ? byCat[name] / keluar : 0,
  })).sort((a, b) => b.amount - a.amount);

  const now = new Date();
  const isCurrent = (year === now.getFullYear() && month === now.getMonth() + 1);
  const trendLastDay = isCurrent ? now.getDate() : daysInMonth(year, month);
  const trendLabels = [];
  const trendValues = [];
  for (let d = 1; d <= trendLastDay; d++) {
    const key = fmtDateKey(year, month, d);
    trendLabels.push(d + ' ' + MONTHS_ID[month - 1]);
    trendValues.push(rows.reduce(
      (s, r) => s + (r.key === key && r.type === 'Pengeluaran' ? r.amount : 0), 0));
  }
  const trendAvg = trendValues.length
    ? trendValues.reduce((s, v) => s + v, 0) / trendValues.length : 0;

  const insights = [];
  if (cur.length > 0) {
    if (prevKeluar > 0) {
      const pct = (keluar - prevKeluar) / prevKeluar * 100;
      const pctTxt = Math.abs(pct).toFixed(0) + '%';
      if (pct > 0) insights.push('Pengeluaran ▲ ' + pctTxt + ' vs bulan lalu');
      else if (pct < 0) insights.push('Pengeluaran ▼ ' + pctTxt + ' vs bulan lalu');
      else insights.push('Pengeluaran sama dengan bulan lalu');
      const prevByCat = {};
      for (const r of prv) {
        if (r.type !== 'Pengeluaran') continue;
        prevByCat[r.cat] = (prevByCat[r.cat] || 0) + r.amount;
      }
      let bestCat = null, bestDiff = 0;
      for (const name of Object.keys(byCat)) {
        const diff = byCat[name] - (prevByCat[name] || 0);
        if (diff > bestDiff) { bestDiff = diff; bestCat = name; }
      }
      if (bestCat) {
        insights.push('Kategori ' + bestCat + ' naik paling besar ▲ '
          + rupiah(bestDiff) + ' vs bulan lalu');
      }
    }
    const daysElapsed = isCurrent ? now.getDate() : daysInMonth(year, month);
    if (daysElapsed > 0 && keluar > 0) {
      insights.push('Rata-rata pengeluaran '
        + rupiah(Math.round(keluar / daysElapsed)) + '/hari');
    }
  }

  const transactions = cur.slice().sort((a, b) => {
    if (a.key !== b.key) return a.key < b.key ? 1 : -1;
    return b.rowIndex - a.rowIndex;
  }).map((r) => ({
    date: r.key, code: r.code, desc: r.desc, cat: r.cat,
    type: r.type, amount: r.amount,
  }));
  const recent = transactions.slice(0, 10);

  return {
    ok: true, period: 'month',
    month: { year, month, label: MONTHS_ID[month - 1] + ' ' + year },
    kpi: { masuk, keluar, selisih: masuk - keluar, n: cur.length,
      sisa_total: sisaTotal, cum_masuk: cumMasuk, cum_keluar: cumKeluar },
    categories,
    trend: { labels: trendLabels, values: trendValues, avg: trendAvg },
    insights,
    recent,
    transactions,
    investment,
    debt,
  };
}

export default async function handler(req, res) {
  for (const [k, v] of Object.entries(corsHeaders())) res.setHeader(k, v);
  if (req.method === 'OPTIONS') {
    res.status(204);
    res.end();
    return;
  }
  if (req.method !== 'POST') {
    sendJson(res, { ok: false, error: 'method' }, 405);
    return;
  }
  // Vercel sudah parse JSON body ke req.body (object). Terima juga
  // string mentah / body kosong, sama seperti Worker yang fallback {}.
  let body = {};
  try {
    if (typeof req.body === 'string') body = req.body ? JSON.parse(req.body) : {};
    else if (req.body && typeof req.body === 'object') body = req.body;
  } catch { body = {}; }
  const env = process.env;
  const userId = verifyInitData(body.initData || '', env);
  if (!userId) {
    sendJson(res, { ok: false, error: 'unauthorized' }, 401);
    return;
  }
  const year = parseInt(body.year, 10);
  const month = parseInt(body.month, 10);
  const period = body.period === 'year' ? 'year' : 'month';
  if (!year || month < 1 || month > 12) {
    sendJson(res, { ok: false, error: 'bad_month' }, 400);
    return;
  }
  let codeMap = {};
  try { codeMap = JSON.parse(env.CODE_MAP || '{}'); } catch { codeMap = {}; }
  // Pencarian transaksi (Boss 2026-12-01): body.q non-kosong
  // mengembalikan hasil pencarian saja — tanpa hitung dashboard
  // dan tanpa harga emas (tidak dibutuhkan di sini).
  const q = typeof body.q === 'string' ? body.q.trim().slice(0, 100) : '';
  try {
    const token = await getAccessToken(env);
    const sheetRes = await fetch(
      'https://sheets.googleapis.com/v4/spreadsheets/' + env.SHEET_ID
      + '/values/Transaksi!A:I',
      { headers: { Authorization: 'Bearer ' + token } });
    if (!sheetRes.ok) throw new Error('sheets_read_failed');
    const data = await sheetRes.json();
    if (q) {
      const found = searchTransactions(data.values || [], codeMap, q);
      sendJson(res, { ok: true, search: { keyword: q, total: found.total, results: found.results } }, 200);
      return;
    }
    const out = computeDashboard(data.values || [], year, month, codeMap, period);
    const gp = await fetchGoldPrice(env);
    if (gp) {
      out.investment.price = gp.price;
      out.investment.price_date = gp.date;
      out.investment.price_source = gp.source;
      out.investment.value = Math.round(out.investment.grams * gp.price);
      out.investment.gain = out.investment.value - out.investment.gold_modal;
      out.investment.gain_pct = out.investment.gold_modal > 0
        ? out.investment.gain / out.investment.gold_modal * 100 : null;
      out.investment.total = out.investment.value + out.investment.other_net;
      if (out.investment.gold_users) {
        for (const k of ['rpd', 'la', 'keluarga']) {
          const u = out.investment.gold_users[k];
          if (!u) continue;
          u.value = Math.round(u.grams * gp.price);
          u.gain = u.value - u.gold_modal;
          u.gain_pct = u.gold_modal > 0 ? u.gain / u.gold_modal * 100 : null;
        }
      }
      if (out.investment.avg_buy_price) {
        out.investment.vs_avg_pct = Math.round(
          (gp.price / out.investment.avg_buy_price - 1) * 10000) / 100;
      }
    }
    // Insight emas macro sengaja TIDAK diambil (perintah Boss 21 Okt 2026),
    // sama seperti Worker — itu penyebab lambatnya dashboard dulu.
    sendJson(res, out, 200);
  } catch (e) {
    sendJson(res, { ok: false, error: 'server_error' }, 500);
  }
}
