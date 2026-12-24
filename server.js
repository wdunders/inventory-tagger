/*
 * Inventory Tagger — backend (Phase 1)
 * - Serves the app (public/index.html)
 * - Stores your data in Postgres (or in-memory if no DATABASE_URL, for local testing)
 * - Single-password login -> token; all data routes require the token
 */
const express = require('express');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const PASSWORD = process.env.APP_PASSWORD || 'changeme';
const SECRET = process.env.SECRET || crypto.createHash('sha256').update('it::' + PASSWORD).digest('hex');
const TOKEN = crypto.createHmac('sha256', SECRET).update('inventory-tagger').digest('hex');

let pool = null;     // Postgres connection (production)
let mem = null;      // in-memory fallback (local testing only)

const app = express();
app.use(express.json({ limit: '50mb' }));
// Serve the app (index.html sits next to server.js — flat layout, no public/ folder)
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

async function initDB() {
  if (process.env.DATABASE_URL) {
    pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false }
    });
    await pool.query('CREATE TABLE IF NOT EXISTS app_state (id INT PRIMARY KEY, data JSONB, updated_at TIMESTAMPTZ DEFAULT now())');
    await pool.query('CREATE TABLE IF NOT EXISTS ebay_tokens (id INT PRIMARY KEY, refresh_token TEXT, access_token TEXT, expires_at BIGINT)');
    await pool.query('CREATE TABLE IF NOT EXISTS backups (id SERIAL PRIMARY KEY, ts TIMESTAMPTZ DEFAULT now(), data JSONB)');
    await pool.query('CREATE TABLE IF NOT EXISTS item_images (key TEXT PRIMARY KEY, img TEXT, created_at TIMESTAMPTZ DEFAULT now())');
    console.log('Postgres connected.');
    await migrateImages();
  } else {
    console.warn('!! No DATABASE_URL set — using in-memory store. Data will NOT survive a restart. (Fine for local testing.)');
  }
}

function auth(req, res, next) {
  if (req.headers['x-auth'] === TOKEN) return next();
  res.status(401).json({ error: 'unauthorized' });
}

// timing-safe password check
function passwordOk(input) {
  const a = Buffer.from(String(input || ''));
  const b = Buffer.from(PASSWORD);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

app.post('/api/login', (req, res) => {
  if (passwordOk(req.body && req.body.password)) return res.json({ token: TOKEN });
  res.status(401).json({ error: 'bad password' });
});

/* ---- item photos live in their own table (item_images), keyed by a fingerprint of the picture ----
   The saved state only holds each item's imgRef, so a save is ~1–2 MB instead of ~22 MB, and the page
   uploads only photos the server doesn't have yet. Loading still returns every item with its img filled in.
   A page that still sends photos inside the items (older version) works too: they're pulled out here. */
let memImgs = {};
function imgHash(str) { // cyrb53 — same function as the page uses
  let h1 = 0xdeadbeef, h2 = 0x41c6ce57;
  for (let i = 0, ch; i < str.length; i++) { ch = str.charCodeAt(i); h1 = Math.imul(h1 ^ ch, 2654435761); h2 = Math.imul(h2 ^ ch, 1597334677); }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507); h1 ^= Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507); h2 ^= Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return 4294967296 * (2097151 & h2) + (h1 >>> 0);
}
function imgKey(img) { return 'i' + imgHash(img).toString(36) + '-' + img.length.toString(36); }
function eachItem(data, fn) { ((data && data.transactions) || []).forEach(t => ((t && t.items) || []).forEach(it => { if (it && typeof it === 'object') fn(it); })); }
// move any photos stored inside items out into a {key: img} map (mutates data: img removed, imgRef set)
function takeImages(data) {
  const imgs = {};
  eachItem(data, it => {
    if (typeof it.img === 'string' && it.img) { const k = imgKey(it.img); imgs[k] = it.img; it.imgRef = k; }
    if ('img' in it) delete it.img;
  });
  return imgs;
}
async function storeImages(map) {
  const keys = Object.keys(map).filter(k => typeof map[k] === 'string' && map[k] && /^[A-Za-z0-9_-]{1,80}$/.test(k));
  if (!pool) { keys.forEach(k => { memImgs[k] = map[k]; }); return keys.length; }
  for (const k of keys) await pool.query('INSERT INTO item_images(key, img) VALUES($1, $2) ON CONFLICT (key) DO NOTHING', [k, map[k]]);
  return keys.length;
}
async function haveImages(keys) {
  if (!keys.length) return new Set();
  if (!pool) return new Set(keys.filter(k => memImgs[k]));
  const r = await pool.query('SELECT key FROM item_images WHERE key = ANY($1)', [keys]);
  return new Set(r.rows.map(x => x.key));
}
// fill every item's img from the table (for sending state to the page)
async function attachImages(data) {
  const refs = new Set(); eachItem(data, it => { if (it.imgRef && !it.img) refs.add(it.imgRef); });
  if (!refs.size) return data;
  let map = {};
  if (pool) { const r = await pool.query('SELECT key, img FROM item_images WHERE key = ANY($1)', [[...refs]]); r.rows.forEach(x => { map[x.key] = x.img; }); }
  else map = memImgs;
  eachItem(data, it => { if (it.imgRef && !it.img && map[it.imgRef]) it.img = map[it.imgRef]; });
  return data;
}
// one-off at startup: move photos still inside the saved state into item_images
async function migrateImages() {
  try {
    const r = await pool.query('SELECT data FROM app_state WHERE id = 1');
    const data = r.rows[0] && r.rows[0].data; if (!data) return;
    const imgs = takeImages(data); const n = Object.keys(imgs).length; if (!n) return;
    await storeImages(imgs);
    await pool.query('UPDATE app_state SET data = $1 WHERE id = 1', [data]);
    console.log('moved', n, 'item photos into item_images');
  } catch (e) { console.error('image migration failed (state left as it was):', e.message); }
}

app.get('/api/state', auth, async (req, res) => {
  try {
    if (pool) {
      const r = await pool.query('SELECT data FROM app_state WHERE id = 1');
      const data = r.rows[0] ? r.rows[0].data : null;
      return res.json({ data: data ? await attachImages(data) : null, imgStore: true });
    }
    res.json({ data: mem ? await attachImages(JSON.parse(JSON.stringify(mem))) : mem, imgStore: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'load failed' });
  }
});

app.put('/api/state', auth, async (req, res) => {
  const data = req.body && req.body.data;
  if (!data || typeof data !== 'object' || !Array.isArray(data.transactions)) return res.status(400).json({ error: 'no data' });
  try {
    if (pool) {
      // Wipe guard: refuse a save that would drop most of the deals (e.g. a page saving its empty startup state over real data).
      // Import sends ?force=1 to replace the data on purpose.
      if (req.query.force !== '1') {
        const cur = await pool.query("SELECT jsonb_array_length(COALESCE(data->'transactions','[]'::jsonb)) AS n FROM app_state WHERE id = 1");
        const curN = cur.rows[0] ? Number(cur.rows[0].n) || 0 : 0;
        if (curN >= 5 && data.transactions.length < curN * 0.5) {
          console.warn('refused shrinking save:', curN, '->', data.transactions.length);
          return res.status(409).json({ error: 'refusing to replace ' + curN + ' deals with ' + data.transactions.length + ' (reload the page, or Import to replace on purpose)' });
        }
      }
    }
    // photos: ones sent separately + any still inside items (older page) go to item_images; state keeps only imgRef
    const imgs = Object.assign(takeImages(data), (req.body.images && typeof req.body.images === 'object') ? req.body.images : {});
    await storeImages(imgs);
    const refs = new Set(); eachItem(data, it => { if (it.imgRef) refs.add(it.imgRef); });
    const have = await haveImages([...refs]);
    const missing = [...refs].filter(k => !have.has(k));   // the page thought we had these: it will send them on its next save
    if (pool) {
      await snapshotBackup();
      await pool.query(
        'INSERT INTO app_state (id, data, updated_at) VALUES (1, $1, now()) ON CONFLICT (id) DO UPDATE SET data = $1, updated_at = now()',
        [data]
      );
    } else {
      mem = data;
    }
    res.json({ ok: true, missing });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'save failed' });
  }
});

// list recent auto-backups (browser: ?pw=YOURCODE)
app.get('/api/backups', async (req, res) => {
  if (!(req.headers['x-auth'] === TOKEN || passwordOk(req.query.pw))) return res.status(401).json({ error: 'unauthorized — add ?pw=YOURCODE' });
  if (!pool) return res.json({ backups: [] });
  try {
    const r = await pool.query('SELECT id, ts, jsonb_array_length(COALESCE(data->\'transactions\',\'[]\'::jsonb)) AS deals FROM backups ORDER BY ts DESC LIMIT $1', [BACKUP_RETENTION]);
    res.json({ backups: r.rows });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// download one backup as JSON (browser: ?pw=YOURCODE  or &id=123 ; defaults to latest)
app.get('/api/backup', async (req, res) => {
  if (!(req.headers['x-auth'] === TOKEN || passwordOk(req.query.pw))) return res.status(401).json({ error: 'unauthorized — add ?pw=YOURCODE' });
  if (!pool) return res.status(400).json({ error: 'no database' });
  try {
    const id = req.query.id;
    const r = (id && id !== 'latest')
      ? await pool.query('SELECT data FROM backups WHERE id=$1', [id])
      : await pool.query('SELECT data FROM backups ORDER BY ts DESC LIMIT 1');
    if (!r.rows[0]) return res.status(404).json({ error: 'not found' });
    res.setHeader('Content-Disposition', 'attachment; filename="williams-backup.json"');
    res.json(r.rows[0].data);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

/* ===================== eBay integration (Phase 2) ===================== */
const EBAY_CLIENT_ID = (process.env.EBAY_CLIENT_ID || '').trim();
const EBAY_CLIENT_SECRET = (process.env.EBAY_CLIENT_SECRET || '').trim();
const EBAY_RUNAME = (process.env.EBAY_RUNAME || '').trim();
const EBAY_VERIFICATION_TOKEN = (process.env.EBAY_VERIFICATION_TOKEN || '').trim();
const APP_URL = (process.env.APP_URL || 'https://williams.up.railway.app').replace(/\/$/, '');
const EBAY_SCOPES = 'https://api.ebay.com/oauth/api_scope/sell.fulfillment.readonly https://api.ebay.com/oauth/api_scope/sell.finances';
// The base api_scope is added at connect time so the read-only Trading API call (GetMyeBaySelling, used
// to read your active listings' prices for the FB lot lists) is authorised. Token refreshes send no scope,
// so they keep whatever was consented — an older connection keeps working exactly as before.
const EBAY_CONSENT_SCOPES = 'https://api.ebay.com/oauth/api_scope ' + EBAY_SCOPES;
let memTok = null;

async function ebayLoadTok() {
  if (pool) { const r = await pool.query('SELECT refresh_token, access_token, expires_at FROM ebay_tokens WHERE id=1'); return r.rows[0] || null; }
  return memTok;
}
async function ebaySaveTok(t) {
  if (pool) { await pool.query('INSERT INTO ebay_tokens(id,refresh_token,access_token,expires_at) VALUES(1,$1,$2,$3) ON CONFLICT(id) DO UPDATE SET refresh_token=$1,access_token=$2,expires_at=$3', [t.refresh_token, t.access_token, t.expires_at]); }
  else memTok = t;
}
async function loadStateInternal() {
  if (pool) { const r = await pool.query('SELECT data FROM app_state WHERE id=1'); return r.rows[0] ? r.rows[0].data : null; }
  return mem;
}
const BACKUP_RETENTION = 12; // how many auto-snapshots to keep (was 72 — that plus full photo
// duplication in every snapshot is what filled the Postgres volume)

// snapshot the CURRENT stored state into backups (throttled ~hourly, keeps last BACKUP_RETENTION)
// so any bad overwrite is always recoverable. Photos are stripped out of the snapshot — they're by
// far the largest part of the data, and duplicating every photo on every snapshot is what was
// filling the disk. The live app_state row (and your manual Exports) still have full photos.
async function snapshotBackup() {
  if (!pool) return;
  try {
    const last = await pool.query('SELECT ts FROM backups ORDER BY ts DESC LIMIT 1');
    const lastMs = last.rows[0] ? new Date(last.rows[0].ts).getTime() : 0;
    if (Date.now() - lastMs < 55 * 60 * 1000) return;
    const cur = await pool.query('SELECT data FROM app_state WHERE id=1');
    if (!cur.rows[0] || !cur.rows[0].data) return;
    await pool.query('INSERT INTO backups(data) VALUES($1)', [stripImages(cur.rows[0].data)]);
    await pool.query('DELETE FROM backups WHERE id NOT IN (SELECT id FROM backups ORDER BY ts DESC LIMIT $1)', [BACKUP_RETENTION]);
  } catch (e) { console.error('backup:', e.message); }
}
// deep-clone state with every item's photo removed (see snapshotBackup above)
function stripImages(data) {
  const clone = JSON.parse(JSON.stringify(data));
  (clone.transactions || []).forEach(t => (t.items || []).forEach(it => { if (it.img) it.img = null; }));
  return clone;
}
async function saveStateInternal(d) {
  await storeImages(takeImages(d));
  if (pool) { await snapshotBackup(); await pool.query('INSERT INTO app_state(id,data,updated_at) VALUES(1,$1,now()) ON CONFLICT(id) DO UPDATE SET data=$1,updated_at=now()', [d]); }
  else mem = d;
}
function ebayBasicAuth() { return 'Basic ' + Buffer.from(EBAY_CLIENT_ID + ':' + EBAY_CLIENT_SECRET).toString('base64'); }
async function ebayTokenRequest(params) {
  const r = await fetch('https://api.ebay.com/identity/v1/oauth2/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: ebayBasicAuth() },
    body: new URLSearchParams(params).toString()
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error('eBay token error: ' + (j.error_description || j.error || r.status));
  return j;
}
async function ebayAccessToken() {
  const t = await ebayLoadTok();
  if (!t || !t.refresh_token) return null;
  if (t.access_token && t.expires_at && Date.now() < Number(t.expires_at) - 60000) return t.access_token;
  const j = await ebayTokenRequest({ grant_type: 'refresh_token', refresh_token: t.refresh_token });
  const nt = { refresh_token: t.refresh_token, access_token: j.access_token, expires_at: Date.now() + (j.expires_in * 1000) };
  await ebaySaveTok(nt);
  return nt.access_token;
}
async function ebayGet(url, at) {
  const r = await fetch(url, { headers: { Authorization: 'Bearer ' + at, 'X-EBAY-C-MARKETPLACE-ID': 'EBAY_AU', 'Content-Type': 'application/json' } });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error('eBay API ' + r.status + ': ' + JSON.stringify(j).slice(0, 300));
  return j;
}

// Marketplace account-deletion notification endpoint (required to enable the Production keyset)
app.get('/api/ebay/deletion', (req, res) => {
  const challenge = req.query.challenge_code;
  if (!challenge) return res.status(400).json({ error: 'missing challenge_code' });
  const endpoint = APP_URL + '/api/ebay/deletion';
  const h = crypto.createHash('sha256');
  h.update(challenge); h.update(EBAY_VERIFICATION_TOKEN); h.update(endpoint);
  res.status(200).json({ challengeResponse: h.digest('hex') });
});
app.post('/api/ebay/deletion', (req, res) => res.status(200).send()); // we don't store other users' data; just acknowledge

// connection status
app.get('/api/ebay/status', auth, async (req, res) => {
  let connected = false;
  try { const t = await ebayLoadTok(); connected = !!(t && t.refresh_token); } catch (e) {}
  res.json({ connected, configured: !!(EBAY_CLIENT_ID && EBAY_RUNAME) });
});

// start OAuth — returns the eBay consent URL for the browser to open
app.get('/api/ebay/connect', auth, (req, res) => {
  if (!EBAY_CLIENT_ID || !EBAY_RUNAME) return res.status(400).json({ error: 'eBay keys not configured yet' });
  const state = crypto.randomBytes(8).toString('hex');
  const url = 'https://auth.ebay.com/oauth2/authorize?' + new URLSearchParams({
    client_id: EBAY_CLIENT_ID, response_type: 'code', redirect_uri: EBAY_RUNAME, scope: EBAY_CONSENT_SCOPES, state
  }).toString();
  res.json({ url });
});

// OAuth callback — eBay redirects the user here after consent
app.get('/api/ebay/callback', async (req, res) => {
  if (req.query.error) { console.error('eBay auth error:', req.query.error, req.query.error_description); return res.redirect('/?ebay=error&reason=' + encodeURIComponent(req.query.error_description || req.query.error)); }
  const code = req.query.code;
  if (!code) return res.redirect('/?ebay=declined');
  try {
    const j = await ebayTokenRequest({ grant_type: 'authorization_code', code, redirect_uri: EBAY_RUNAME });
    await ebaySaveTok({ refresh_token: j.refresh_token, access_token: j.access_token, expires_at: Date.now() + (j.expires_in * 1000) });
    res.redirect('/?ebay=connected');
  } catch (e) { console.error('eBay callback:', e.message); res.redirect('/?ebay=error&reason=' + encodeURIComponent(e.message)); }
});

// simple privacy policy page (eBay OAuth consent requires a privacy policy URL)
app.get('/privacy', (req, res) => res.send('<!doctype html><html><head><meta charset="utf-8"><title>Williams — Privacy Policy</title></head><body style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:680px;margin:48px auto;padding:0 18px;line-height:1.6;color:#222"><h1>Williams — Privacy Policy</h1><p>Williams is a private, single-user inventory and bookkeeping tool used by its owner. When connected to eBay, it accesses <strong>only the owner\'s own eBay account</strong> on a read-only basis to import the owner\'s own orders and fee data.</p><p>It does <strong>not</strong> collect, store, share, or sell any other person\'s personal information. eBay marketplace account-deletion notifications are acknowledged and no third-party user data is retained.</p><p>For any questions, contact the account owner.</p></body></html>'));

app.post('/api/ebay/disconnect', auth, async (req, res) => {
  if (pool) await pool.query('DELETE FROM ebay_tokens WHERE id=1'); else memTok = null;
  res.json({ ok: true });
});

// Match eBay sales to inventory by SKU. A listing's SKU can be a comma-separated, left-to-right
// list of refs (multi-quantity listing). We count how many UNITS eBay has sold for each listing,
// then mark the first N *available* refs sold (earliest sale -> leftmost ref) and revert any we'd
// wrongly marked beyond that count.
//
// Guard against stale/duplicate SKUs across listings: if you relist/restock an item and the new
// listing's SKU field still has old refs left in it from a previous (now sold-out) listing, those
// refs are skipped rather than re-claimed — a ref that's already sold (via a DIFFERENT listing's
// order) is permanently off-limits to every other listing. This means it no longer matters if a
// new listing's SKU accidentally repeats refs that already sold elsewhere; the app will correctly
// skip past them and assign the new sale to the next genuinely-unsold ref instead.
function applyEbayOrders(state, orders, feeByOrder) {
  // refs are unique (txnNumber + label), so index every item by ref
  const byRef = {};
  state.transactions.forEach(t => t.items.forEach(it => { byRef[String(t.txnNumber) + String(it.label || '').toLowerCase()] = it; }));

  // group sold units by listing (same comma-SKU string = same listing)
  const groups = {}; let skippedUnpaid = 0;
  orders.forEach(o => {
    if (o.orderPaymentStatus && o.orderPaymentStatus !== 'PAID' && o.orderPaymentStatus !== 'PARTIALLY_REFUNDED') { skippedUnpaid++; return; }
    if (o.cancelStatus && o.cancelStatus.cancelState && o.cancelStatus.cancelState !== 'NONE_REQUESTED') { skippedUnpaid++; return; }
    const date = (o.creationDate || '').slice(0, 10);
    const orderTotal = Number((o.pricingSummary && o.pricingSummary.total && o.pricingSummary.total.value) || 0);
    const f = feeByOrder[o.orderId] || { broker: 0, shipping: 0 };
    (o.lineItems || []).forEach(li => {
      const sku = String(li.sku || '').trim().toLowerCase();
      if (!sku) return;
      const skuRefs = sku.split(',').map(s => s.trim()).filter(Boolean);
      // group by the eBay LISTING id (not the SKU text) so editing the custom
      // label mid-listing still counts every sale as the same multi-qty listing
      const key = String(li.legacyItemId || li.listingId || sku);
      const qty = Math.max(1, Number(li.quantity || 1));
      const lineTotal = Number((li.total && li.total.value) || (li.lineItemCost && li.lineItemCost.value) || 0);
      const unitPrice = Math.round((lineTotal / qty) * 100) / 100;
      const lineShare = orderTotal > 0 ? (lineTotal / orderTotal) : 1;
      const unitBroker = Math.round((f.broker * lineShare / qty) * 100) / 100;
      const unitShipping = Math.round((f.shipping * lineShare / qty) * 100) / 100;
      const g = groups[key] || (groups[key] = { refs: [], units: [], orderIds: new Set() });
      skuRefs.forEach(r => { if (!g.refs.includes(r)) g.refs.push(r); });  // union of refs across all this listing's orders, in order
      g.orderIds.add(o.orderId);
      for (let u = 0; u < qty; u++) g.units.push({ price: unitPrice, broker: unitBroker, shipping: unitShipping, date, orderId: o.orderId });
    });
  });

  let matched = 0, updated = 0, unmatched = 0, reverted = 0, skuOverlap = 0;
  Object.values(groups).forEach(g => {
    g.units.sort((a, b) => (a.date || '').localeCompare(b.date || '') || (a.orderId || '').localeCompare(b.orderId || ''));
    // A ref is only "eligible" for this listing if it isn't already sold under a DIFFERENT
    // listing's order. Refs already sold elsewhere are left completely untouched (protected) and
    // don't consume a slot, so a later ref in the same SKU string can still be matched correctly.
    const eligible = [];
    g.refs.forEach(ref => {
      const it = byRef[ref];
      const soldElsewhere = it && it.status === 'sold' && it.sale && it.sale.ebayOrderId && !g.orderIds.has(it.sale.ebayOrderId);
      if (soldElsewhere) { skuOverlap++; return; }
      eligible.push(ref);
    });
    eligible.forEach((ref, i) => {
      const it = byRef[ref];
      if (i < g.units.length) {
        // one of the first N available refs -> SOLD (leftmost = earliest sale)
        if (!it) { unmatched++; return; }
        const u = g.units[i];
        const wasEbay = it.sale && it.sale.ebayOrderId;
        it.status = 'sold';
        it.sale = { broker: 'eBay', date: u.date, salePrice: u.price, saleAmount: u.price, fees: u.broker, shipping: u.shipping || ((it.sale && it.sale.shipping) || 0), other: (it.sale && it.sale.other) || 0, ebayOrderId: u.orderId };
        if (wasEbay) updated++; else matched++;
      } else if (it && it.sale && it.sale.ebayOrderId && g.orderIds.has(it.sale.ebayOrderId)) {
        // beyond the units sold, but we'd previously marked it sold for this listing -> revert (it's still active)
        it.status = 'listed'; it.sale = null; reverted++;
      }
    });
    if (g.units.length > eligible.length) unmatched += (g.units.length - eligible.length);
  });
  return { orders: orders.length, matched, updated, unmatched, reverted, skippedUnpaid, skuOverlap };
}

// pull sold orders + fees, match by SKU, save
app.post('/api/ebay/sync', auth, async (req, res) => {
  try {
    const at = await ebayAccessToken();
    if (!at) return res.status(400).json({ error: 'eBay not connected' });
    let orders = [], offset = 0;
    for (let p = 0; p < 15; p++) {
      const j = await ebayGet('https://api.ebay.com/sell/fulfillment/v1/order?limit=200&offset=' + offset, at);
      const batch = j.orders || [];
      orders = orders.concat(batch);
      if (batch.length < 200) break; offset += batch.length;
    }
    let txns = [], fo = 0;
    for (let p = 0; p < 15; p++) {
      let j; try { j = await ebayGet('https://apiz.ebay.com/sell/finances/v1/transaction?limit=200&offset=' + fo, at); } catch (e) { console.error('finances:', e.message); break; }
      const batch = j.transactions || [];
      txns = txns.concat(batch);
      if (batch.length < 200) break; fo += batch.length;
    }
    // Classify eBay fees per order:
    //  broker  = all eBay selling fees: SALE.totalFeeAmount (final value, fixed, international, regulatory)
    //            + NON_SALE_CHARGE transactions tied to the order (promoted-listing AD fees & separately-billed fees)
    //  shipping = SHIPPING_LABEL transactions (eBay-purchased postage)
    const feeByOrder = {};
    const addFee = (oid, kind, amt) => { if (!oid || !amt) return; (feeByOrder[oid] = feeByOrder[oid] || { broker: 0, shipping: 0 }); feeByOrder[oid][kind] += amt; };
    txns.forEach(tx => {
      let orderId = tx.orderId || null;
      if (!orderId && Array.isArray(tx.references)) { const r = tx.references.find(x => x.referenceType === 'ORDER_ID'); orderId = r ? r.referenceId : null; }
      if (!orderId) return;
      const amt = Number((tx.amount && tx.amount.value) || 0);
      if (tx.transactionType === 'SALE') addFee(orderId, 'broker', Number((tx.totalFeeAmount && tx.totalFeeAmount.value) || 0));
      else if (tx.transactionType === 'NON_SALE_CHARGE') addFee(orderId, 'broker', amt);
      else if (tx.transactionType === 'SHIPPING_LABEL') addFee(orderId, 'shipping', amt);
    });
    const state = await loadStateInternal();
    if (!state || !Array.isArray(state.transactions)) return res.status(400).json({ error: 'no inventory data' });
    const summary = applyEbayOrders(state, orders, feeByOrder);
    await saveStateInternal(state);
    res.json(summary);
  } catch (e) { console.error('eBay sync:', e); res.status(500).json({ error: e.message }); }
});

// diagnostic — viewable in a browser with ?pw=<your login code>&sku=<ref>
app.get('/api/ebay/debug', async (req, res) => {
  if (!(req.headers['x-auth'] === TOKEN || passwordOk(req.query.pw))) return res.status(401).json({ error: 'unauthorized — add ?pw=YOURCODE' });
  try {
    const at = await ebayAccessToken();
    if (!at) return res.json({ connected: false });
    const sku = String(req.query.sku || '').toLowerCase();
    const o = await ebayGet('https://api.ebay.com/sell/fulfillment/v1/order?limit=200', at);
    let tx = { transactions: [] };
    try { tx = await ebayGet('https://apiz.ebay.com/sell/finances/v1/transaction?limit=200', at); } catch (e) { tx = { error: e.message }; }
    let orders = (o.orders || []).map(x => ({
      orderId: x.orderId, pay: x.orderPaymentStatus, cancel: x.cancelStatus && x.cancelStatus.cancelState,
      date: (x.creationDate || '').slice(0, 10), total: x.pricingSummary && x.pricingSummary.total,
      lines: (x.lineItems || []).map(l => ({ sku: l.sku, qty: l.quantity, listingId: String(l.legacyItemId || l.listingId || ''), total: l.total }))
    }));
    if (sku) orders = orders.filter(x => x.lines.some(l => String(l.sku || '').toLowerCase().includes(sku)));
    const ids = new Set(orders.map(x => x.orderId));
    let txns = (tx.transactions || []).map(t => ({
      type: t.transactionType, amount: t.amount, totalFee: t.totalFeeAmount,
      refs: (t.references || []).map(r => r.referenceType + ':' + r.referenceId),
      lineFees: (t.orderLineItems || []).flatMap(li => (li.marketplaceFees || []).map(f => f.feeType + '=' + (f.amount && f.amount.value)))
    }));
    if (sku) txns = txns.filter(t => t.refs.some(r => [...ids].some(id => r.includes(id))) || t.lineFees.some(f => /AD_FEE/i.test(f)));
    res.json({ connected: true, totalOrders: o.total, finances: tx.error || 'ok', orders, relatedTransactions: txns.slice(0, 40) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

/* ===================== eBay active-listing prices (read-only) ===================== */
// Reads your ACTIVE eBay listings with the Trading API's GetMyeBaySelling call (read-only — it never
// lists, edits or ends anything). Each listing's custom label (SKU) holds item refs ("34a" or "34a, 45c"),
// so every ref in a listing's SKU gets that listing's current price. Cached for 10 minutes.
let ebayPriceCache = { at: 0, prices: null, error: null };
function xmlTag(xml, tag) { const m = xml.match(new RegExp('<' + tag + '(?:\\s[^>]*)?>([\\s\\S]*?)</' + tag + '>')); return m ? m[1] : null; }
function xmlDecode(s) { return String(s || '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&'); }
async function ebayActivePrices(force) {
  if (!force && ebayPriceCache.prices && Date.now() - ebayPriceCache.at < 10 * 60 * 1000) return ebayPriceCache;
  try {
    const at = await ebayAccessToken();
    if (!at) throw new Error('eBay not connected');
    const prices = {};
    let pages = 1;
    for (let page = 1; page <= pages && page <= 20; page++) {
      const body = '<?xml version="1.0" encoding="utf-8"?><GetMyeBaySellingRequest xmlns="urn:ebay:apis:eBLBaseComponents">' +
        '<ActiveList><Include>true</Include><Pagination><EntriesPerPage>200</EntriesPerPage><PageNumber>' + page + '</PageNumber></Pagination></ActiveList>' +
        '<SoldList><Include>false</Include></SoldList><UnsoldList><Include>false</Include></UnsoldList></GetMyeBaySellingRequest>';
      const r = await fetch('https://api.ebay.com/ws/api.dll', {
        method: 'POST',
        headers: { 'X-EBAY-API-IAF-TOKEN': at, 'X-EBAY-API-CALL-NAME': 'GetMyeBaySelling', 'X-EBAY-API-SITEID': '15', 'X-EBAY-API-COMPATIBILITY-LEVEL': '1225', 'Content-Type': 'text/xml' },
        body
      });
      const xml = await r.text();
      const ack = xmlTag(xml, 'Ack');
      if (!r.ok || ack === 'Failure') throw new Error('eBay listings: ' + xmlDecode(xmlTag(xml, 'LongMessage') || xmlTag(xml, 'ShortMessage') || ('HTTP ' + r.status)));
      const active = xmlTag(xml, 'ActiveList') || '';
      const tp = Number(xmlTag(xmlTag(active, 'PaginationResult') || '', 'TotalNumberOfPages') || 1);
      pages = Math.max(1, tp);
      const items = active.match(/<Item>[\s\S]*?<\/Item>/g) || [];
      items.forEach(x => {
        const sku = xmlDecode(xmlTag(x, 'SKU') || '').toLowerCase();
        if (!sku) return;
        const ss = xmlTag(x, 'SellingStatus') || '';
        const price = Number(xmlTag(ss, 'CurrentPrice') || xmlTag(x, 'BuyItNowPrice') || 0);
        if (!(price > 0)) return;
        sku.split(',').map(s => s.trim()).filter(Boolean).forEach(ref => { prices[ref] = { price, itemId: xmlTag(x, 'ItemID') || '' }; });
      });
    }
    ebayPriceCache = { at: Date.now(), prices, error: null };
  } catch (e) {
    // keep the last good prices if we have them, but report the error
    ebayPriceCache = { at: Date.now(), prices: ebayPriceCache.prices, error: e.message };
  }
  return ebayPriceCache;
}

/* ===================== Facebook Marketplace per-deal game listings ===================== */
// One Facebook listing per (deal, type): e.g. deal 105's DS games in one listing, its PS4 games in another.
// A deal is "complete" once none of its (non-void) items is still incoming or unlisted. From then on, each of
// its type groups with at least `minGames` games becomes "ready", and the scheduled Claude task creates the
// Facebook listing (with photos) and reports back the listing id. After that, the description's list block
//    AVAILABLE (n)  — the group's games still listed (eBay listed price, else expected)
//    RECENTLY SOLD  — the group's games that have sold, newest first
//    Updated as of DD/MM
// is kept current. Text above "AVAILABLE (n)" / below the "Updated as of" line is left alone.
// Settings live in state.fbDeals (edited on the "FB Listings" tab). What has been created/pushed on Facebook is
// stored in its own table (fb_deal_listing), NOT in the app state, so whole-state saves never overwrite it.
const FB_START = 'AVAILABLE';
const FB_END = 'Updated as of';
// Where the list block starts/ends in an existing description. Also matches the older wording, which had a symbol
// in front and ended with "List updated", so those lists get replaced rather than duplicated.
const FB_START_RE = /^(?:\u2705 ?)?AVAILABLE \(\d+\)/m;
const FB_END_RE = /^(?:(?:\u{1F504} ?)?List updated|Updated as of) \d.*$/mu;
const FB_DEFAULT_INTRO = '{platform} games for sale — prices listed below, message me for any of them.\n\nGot other listings on my page as well with other games.\n\nPickup Taringa 4068 or can Post if covered.';
let memFbDeal = {};
let fbTableReady = false;
async function fbTable() {
  if (!pool || fbTableReady) return;
  await pool.query('CREATE TABLE IF NOT EXISTS fb_deal_listing (key TEXT PRIMARY KEY, listing_id TEXT, created_at TIMESTAMPTZ, hash TEXT, pushed_at TIMESTAMPTZ)');
  fbTableReady = true;
}
async function fbLoadRecs() {
  if (!pool) return memFbDeal;
  await fbTable();
  const r = await pool.query('SELECT key, listing_id, created_at, hash, pushed_at FROM fb_deal_listing');
  const o = {}; r.rows.forEach(x => { o[x.key] = { listingId: x.listing_id, createdAt: x.created_at, hash: x.hash, pushedAt: x.pushed_at }; }); return o;
}
async function fbSaveRec(key, fields) {
  if (!pool) { memFbDeal[key] = Object.assign(memFbDeal[key] || {}, fields); return; }
  await fbTable();
  if (fields.listingId !== undefined) {
    await pool.query('INSERT INTO fb_deal_listing(key,listing_id,created_at,hash,pushed_at) VALUES($1,$2,now(),$3,now()) ON CONFLICT(key) DO UPDATE SET listing_id=$2,created_at=now(),hash=$3,pushed_at=now()', [key, fields.listingId, fields.hash || null]);
  } else {
    await pool.query('UPDATE fb_deal_listing SET hash=$2, pushed_at=now() WHERE key=$1', [key, fields.hash || null]);
  }
}
async function fbForgetRec(key) {
  if (!pool) { delete memFbDeal[key]; return; }
  await fbTable(); await pool.query('DELETE FROM fb_deal_listing WHERE key=$1', [key]);
}
// Facebook prices: round to the whole dollar, then to a multiple of $5. Prices ending in 1 or 6 go DOWN
// ($21 -> $20, $36 -> $35); everything else goes UP ($22 -> $25, $39 -> $40, $28.55 -> $29 -> $30). Never below $5.
function fbMoney(n) {
  const d = Math.round(Number(n));
  const r = (d % 5 === 1) ? d - 1 : Math.ceil(d / 5) * 5;
  return '$' + Math.max(5, r);
}
function fbTodayAU() { return new Date().toLocaleDateString('en-AU', { day: '2-digit', month: '2-digit', timeZone: 'Australia/Brisbane' }); }
function fbSplit(s) { return String(s || '').split(',').map(x => x.trim()).filter(Boolean); }
function fbPlatform(type) {
  const m = { 'ds games': 'DS / 3DS', 'nintendo 64': 'N64', 'gamecube': 'GameCube', 'sega': 'SEGA', 'xbox': 'Xbox', 'gameboy': 'Game Boy' };
  const k = String(type || '').toLowerCase();
  return m[k] || String(type || '').replace(/\s+games?$/i, '');
}
// The listing title is just the game type, e.g. "Wii Games", "DS / 3DS Games", "N64 Games".
function fbTitle(type) {
  return fbPlatform(type) + ' Games';
}
function fbSettings(state) {
  const s = Object.assign({ enabled: false, fromDeal: null, types: [], exclude: 'console, controller, oled, 500gb', minGames: 2, soldCount: 15, showPrices: true, intro: FB_DEFAULT_INTRO, include: [], skip: [] }, (state && state.fbDeals) || {});
  s.minGames = Math.max(1, Number(s.minGames) || 1);
  s.soldCount = Math.max(0, Math.min(50, Number(s.soldCount != null ? s.soldCount : 15)));
  return s;
}
function fbBlock(avail, sold, cfg) {
  const lines = [FB_START + ' (' + avail.length + ')'];
  if (!avail.length) lines.push('All sold — check my other listings!');
  avail.forEach(a => lines.push('• ' + a.name + (cfg.showPrices !== false && a.price != null ? ' – ' + fbMoney(a.price) : '')));
  const recent = sold.slice(0, cfg.soldCount);
  if (recent.length) { lines.push('', 'RECENTLY SOLD'); recent.forEach(x => lines.push('• ' + x.name)); }
  const core = lines.join('\n');
  return { core, hash: crypto.createHash('sha1').update(core).digest('hex').slice(0, 16), block: core + '\n\n' + FB_END + ' ' + fbTodayAU() };
}
function buildFbDeals(state, prices, recs) {
  const cfg = fbSettings(state);
  const types = new Set((cfg.types || []).map(t => String(t).toLowerCase()));
  const excl = fbSplit(cfg.exclude).map(x => x.toLowerCase());
  const include = new Set(cfg.include || []), skip = new Set(cfg.skip || []);
  const groups = [];
  (state.transactions || []).forEach(t => {
    const items = (t.items || []).filter(it => it.status !== 'void');
    // only GAMES count: items of the chosen types whose names aren't excluded (consoles etc. don't hold a deal up)
    const games = items.filter(it => {
      const ty = (it.tags && it.tags[0]) || '';
      const name = String(it.name || '').trim();
      return name && types.has(ty.toLowerCase()) && !excl.some(w => name.toLowerCase().includes(w));
    });
    const pending = games.filter(it => it.status === 'incoming' || it.status === 'unlisted');
    const byType = {};
    games.forEach(it => { const ty = it.tags[0]; (byType[ty] = byType[ty] || []).push(it); });
    Object.entries(byType).forEach(([ty, its]) => {
      if (its.length < cfg.minGames) return;
      const key = String(t.txnNumber) + '|' + ty;
      const avail = [], sold = [];
      its.forEach(it => {
        const ref = String(t.txnNumber) + String(it.label || '').toLowerCase();
        if (it.status === 'sold') sold.push({ ref, name: it.name.trim(), date: (it.sale && it.sale.date) || t.date || '' });
        else {
          let price = null, src = null;
          if (prices && prices[ref]) { price = prices[ref].price; src = 'ebay'; }
          else if (it.expected != null && it.expected !== '' && Number(it.expected) > 0) { price = Number(it.expected); src = 'expected'; }
          avail.push({ ref, label: String(it.label || ''), name: it.name.trim(), price, src, status: it.status });
        }
      });
      avail.sort((a, b) => a.name.localeCompare(b.name, 'en', { sensitivity: 'base' }));
      sold.sort((a, b) => (b.date || '').localeCompare(a.date || '') || b.ref.localeCompare(a.ref));
      const num = Number(t.txnNumber) || 0;
      if (!avail.length && !(recs[key] && recs[key].listingId)) return;   // everything has sold and it was never posted: nothing to show
      const scope = (cfg.fromDeal != null && num >= Number(cfg.fromDeal)) ? 'auto' : include.has(key) ? 'included' : 'older';
      const rec = recs[key] || null;
      const b = fbBlock(avail, sold, cfg);
      let status;
      if (rec && rec.listingId) status = 'live';
      else if (skip.has(key)) status = 'skipped';
      else if (pending.length) status = 'waiting';
      else if (scope === 'older') status = 'older';
      else status = cfg.enabled ? 'ready' : 'paused';
      // older deals only show up when there's something you could still post (or you skipped/posted them)
      if (scope === 'older' && !['older', 'live', 'skipped'].includes(status)) return;
      const platform = fbPlatform(ty);
      groups.push({
        key, deal: String(t.txnNumber), dealDate: t.date || '', type: ty, platform, scope, status,
        pendingCount: pending.length,
        title: fbTitle(ty),
        intro: String(cfg.intro || FB_DEFAULT_INTRO).replace(/\{platform\}/g, platform),
        block: b.block, hash: b.hash,
        description: String(cfg.intro || FB_DEFAULT_INTRO).replace(/\{platform\}/g, platform) + '\n\n' + b.block,
        available: avail, soldCount: sold.length,
        priced: { ebay: avail.filter(a => a.src === 'ebay').length, expected: avail.filter(a => a.src === 'expected').length, none: avail.filter(a => a.price == null).length },
        listingId: rec ? rec.listingId : null, createdAt: rec ? rec.createdAt : null, pushedAt: rec ? rec.pushedAt : null,
        needsUpdate: !!(rec && rec.listingId && rec.hash !== b.hash)
      });
    });
  });
  groups.sort((a, b) => (Number(b.deal) || 0) - (Number(a.deal) || 0) || a.type.localeCompare(b.type));
  return { settings: cfg, groups };
}
// Put a fresh block into an existing Facebook description, keeping your own text around it.
function fbMerge(current, block) {
  const cur = String(current || '').replace(/\r\n/g, '\n');
  const s = cur.search(FB_START_RE);
  if (s < 0) return (cur.trimEnd() ? cur.trimEnd() + '\n\n' : '') + block;
  const before = cur.slice(0, s);
  const m = cur.slice(s).match(FB_END_RE);
  const after = m ? cur.slice(s + m.index + m[0].length) : '';
  return before + block + after;
}
function fbAuthed(req) { return req.headers['x-auth'] === TOKEN || passwordOk(req.query.pw); }

// Every deal/type group, its status and its generated title/description.
//   status: ready (create it now) · live (on Facebook; needsUpdate = list changed) · waiting (deal not fully listed yet)
//           paused (auto-create is off) · older (before the start deal; can be added) · skipped
app.get('/api/fb/deals', async (req, res) => {
  if (!fbAuthed(req)) return res.status(401).json({ error: 'unauthorized' });
  try {
    const state = await loadStateInternal();
    if (!state || !Array.isArray(state.transactions)) return res.status(400).json({ error: 'no inventory data' });
    const pr = await ebayActivePrices(req.query.refresh === '1');
    const out = buildFbDeals(state, pr.prices, await fbLoadRecs());
    res.json(Object.assign(out, { prices: { ok: !!pr.prices && !pr.error, count: pr.prices ? Object.keys(pr.prices).length : 0, error: pr.error || null } }));
  } catch (e) { console.error('fb deals:', e); res.status(500).json({ error: e.message }); }
});
// Merge helper for the updater: current description + block -> new description.
app.post('/api/fb/merge', (req, res) => {
  if (!fbAuthed(req)) return res.status(401).json({ error: 'unauthorized' });
  const b = req.body || {};
  res.json({ description: fbMerge(b.current, b.block) });
});
// The scheduled task reports a newly created listing ...
app.post('/api/fb/deals/created', async (req, res) => {
  if (!fbAuthed(req)) return res.status(401).json({ error: 'unauthorized' });
  const b = req.body || {};
  if (!b.key || !/^\d{6,}$/.test(String(b.listingId || ''))) return res.status(400).json({ error: 'key and numeric listingId required' });
  try { await fbSaveRec(String(b.key), { listingId: String(b.listingId), hash: String(b.hash || '') }); res.json({ ok: true }); }
  catch (e) { res.status(500).json({ error: e.message }); }
});
// ... and an updated description.
app.post('/api/fb/deals/pushed', async (req, res) => {
  if (!fbAuthed(req)) return res.status(401).json({ error: 'unauthorized' });
  const b = req.body || {};
  if (!b.key || !b.hash) return res.status(400).json({ error: 'key and hash required' });
  try { await fbSaveRec(String(b.key), { hash: String(b.hash) }); res.json({ ok: true }); }
  catch (e) { res.status(500).json({ error: e.message }); }
});
// Forget the Facebook listing link for a group (e.g. you deleted the listing and want it re-created).
app.post('/api/fb/deals/forget', async (req, res) => {
  if (!fbAuthed(req)) return res.status(401).json({ error: 'unauthorized' });
  const b = req.body || {};
  if (!b.key) return res.status(400).json({ error: 'key required' });
  try { await fbForgetRec(String(b.key)); res.json({ ok: true }); }
  catch (e) { res.status(500).json({ error: e.message }); }
});


/* ===================== eBay draft queue (blanket-price hold) ===================== */
// "Blanket price" items (expected value $5/$10/$15/$20) are low value, so they are NOT drafted on eBay until
// BLANKET_HOLD_DAYS after they went up on Facebook. Everything else: drafted once it is `unlisted`.
const BLANKET_PRICES = [5, 10, 15, 20];
const BLANKET_HOLD_DAYS = 10;
function isBlanketItem(it) { return it.expected != null && it.expected !== '' && BLANKET_PRICES.includes(Number(it.expected)); }
function auDate(d) { return new Date(d).toLocaleDateString('en-CA', { timeZone: 'Australia/Brisbane' }); }
function addDaysISO(iso, n) { const d = new Date(iso + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); }
function buildDraftQueue(state, prices, recs, today) {
  const eligible = [], held = [];
  (state.transactions || []).forEach(t => (t.items || []).forEach(it => {
    if (it.status === 'void' || it.status === 'sold' || it.status === 'incoming') return;
    const ref = String(t.txnNumber) + String(it.label || '').toLowerCase();
    const type = (it.tags && it.tags[0]) || '';
    const row = { ref, name: it.name, type, status: it.status, expected: it.expected == null ? null : Number(it.expected), blanket: false };
    if (!isBlanketItem(it)) { if (it.status === 'unlisted') eligible.push(row); return; }
    row.blanket = true;
    if (prices && prices[ref]) return;                          // already live on eBay
    const rec = recs && recs[String(t.txnNumber) + '|' + type];
    const fbDate = (rec && rec.createdAt) ? auDate(rec.createdAt) : (it.listedAt || null);
    row.fbListed = fbDate;
    if (!fbDate) { held.push(Object.assign(row, { eligibleOn: null, reason: 'not on Facebook yet' })); return; }
    const on = addDaysISO(fbDate, BLANKET_HOLD_DAYS);
    if (today >= on) eligible.push(row);
    else held.push(Object.assign(row, { eligibleOn: on, reason: 'blanket price - waiting ' + BLANKET_HOLD_DAYS + ' days after Facebook' }));
  }));
  return { today, holdDays: BLANKET_HOLD_DAYS, eligible, held };
}
app.get('/api/ebay/draft-queue', async (req, res) => {
  if (!fbAuthed(req)) return res.status(401).json({ error: 'unauthorized' });
  try {
    const state = await loadStateInternal();
    if (!state || !Array.isArray(state.transactions)) return res.status(400).json({ error: 'no inventory data' });
    let prices = null, pricesOk = false;
    try { const pr = await ebayActivePrices(req.query.refresh === '1'); prices = pr.prices || null; pricesOk = !!pr.prices && !pr.error; } catch (e) {}
    res.json(Object.assign(buildDraftQueue(state, prices, await fbLoadRecs(), auDate(Date.now())), { ebayChecked: pricesOk }));
  } catch (e) { console.error('draft queue:', e); res.status(500).json({ error: e.message }); }
});

// Current price of each active eBay listing, keyed by item ref (read-only; same 10-minute cache as the FB lots).
// Used by the Insights tab. Never lists, edits or ends anything.
app.get('/api/ebay/prices', auth, async (req, res) => {
  try {
    const pr = await ebayActivePrices(req.query.refresh === '1');
    res.json({ ok: !!pr.prices && !pr.error, prices: pr.prices || {}, error: pr.error || null, at: pr.at });
  } catch (e) { res.status(500).json({ ok: false, prices: {}, error: e.message }); }
});
app.get('/api/health', (req, res) => res.json({ ok: true, db: !!pool }));

const PORT = process.env.PORT || 3000;
initDB()
  .then(() => app.listen(PORT, () => console.log('Inventory Tagger listening on port ' + PORT)))
  .catch(err => { console.error('DB init failed:', err); process.exit(1); });
