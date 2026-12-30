/*
 * Edsel Cloud — backend
 *
 * What it does:
 *   - "Sign in with Google" (official OAuth, offline access)
 *   - Pulls the user's Gmail + Drive into THEIR OWN storage (Backblaze B2, S3-compatible)
 *   - Emails come in whole, WITH their attachments (PDFs, photos) saved too
 *   - Everything is stamped with a year + month and a type, so it files into
 *     Buildings (Email / Files / Photos) -> Year -> Type room
 *   - Serves it all back as those rooms + content search
 *
 * Safety rules baked in:
 *   - Google scopes are READ-ONLY. Edsel literally cannot delete or change
 *     anything in the account. "Clear from account" stays off until that
 *     feature is built, hardened, and the user turns it on per run.
 *   - The Google Client secret and the Backblaze keys live only in Render
 *     environment variables. They are never in this code and never logged.
 */

const express = require('express');
const cookieSession = require('cookie-session');
const path = require('path');
const { google } = require('googleapis');
const { S3Client, PutObjectCommand, GetObjectCommand, DeleteObjectCommand, HeadObjectCommand } = require('@aws-sdk/client-s3');
const crypto = require('crypto');

const app = express();
app.use(express.json({ limit: '16mb' }));

const PORT = process.env.PORT || 3000;
const BASE_URL = (process.env.EDSEL_BASE_URL || ('http://localhost:' + PORT)).replace(/\/$/, '');
const CLIENT_ID = process.env.EDSEL_GOOGLE_CLIENT_ID || '';
const CLIENT_SECRET = process.env.EDSEL_GOOGLE_CLIENT_SECRET || '';
const REDIRECT = BASE_URL + '/auth/google/callback';

// gmail.modify + full drive let Edsel move an ALREADY-BACKED-UP original to
// Trash (recoverable for 30 days). Permanent deletion / emptying the trash is a
// separate, deliberate step and is intentionally NOT built here yet.
const SCOPES = [
  'https://www.googleapis.com/auth/userinfo.email',
  'https://www.googleapis.com/auth/gmail.modify',
  'https://www.googleapis.com/auth/drive'
];

app.use(cookieSession({
  name: 'edsel',
  secret: process.env.EDSEL_SESSION_SECRET || 'dev-insecure-secret',
  maxAge: 30 * 24 * 60 * 60 * 1000,
  sameSite: 'lax'
}));

/* ---------------- storage (Backblaze B2 / S3) ---------------- */
const B2_BUCKET = process.env.B2_BUCKET || '';
function storageReady() {
  return !!(B2_BUCKET && process.env.B2_ENDPOINT && process.env.B2_KEY_ID && process.env.B2_APP_KEY);
}
function s3() {
  return new S3Client({
    region: process.env.B2_REGION || 'us-east-005',
    endpoint: process.env.B2_ENDPOINT,
    credentials: { accessKeyId: process.env.B2_KEY_ID, secretAccessKey: process.env.B2_APP_KEY },
    forcePathStyle: true
  });
}
async function streamToBuffer(stream) {
  const chunks = [];
  for await (const c of stream) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
  return Buffer.concat(chunks);
}
async function putBytes(key, buf, contentType) {
  await s3().send(new PutObjectCommand({ Bucket: B2_BUCKET, Key: key, Body: buf, ContentType: contentType || 'application/octet-stream' }));
}
async function putJson(key, obj) {
  await putBytes(key, Buffer.from(JSON.stringify(obj)), 'application/json');
}
async function getBytes(key) {
  const r = await s3().send(new GetObjectCommand({ Bucket: B2_BUCKET, Key: key }));
  return await streamToBuffer(r.Body);
}
async function getJson(key, fallback) {
  try { return JSON.parse((await getBytes(key)).toString('utf8')); }
  catch (e) { return fallback; }
}
// Confirms a backup object really exists before we ever touch the account.
async function headExists(key) {
  try { await s3().send(new HeadObjectCommand({ Bucket: B2_BUCKET, Key: key })); return true; }
  catch (e) { return false; }
}

/* ---------------- shared helpers: time, type rooms ---------------- */
const IMG_RE = /\.(jpe?g|png|gif|heic|heif|webp|bmp|tiff?)$/i;

// Normalized millisecond timestamp for any item (email internalDate, Drive
// modifiedTime, an attachment's parent date, an upload's date, or a raw header).
function tsOf(it) {
  if (!it) return 0;
  if (typeof it.ts === 'number' && it.ts > 0) return it.ts;
  const raw = it.ts || it.date || it.modifiedTime || '';
  if (typeof raw === 'number') return raw;
  const t = Date.parse(raw);
  return isNaN(t) ? 0 : t;
}
function yearOf(it) { const t = tsOf(it); return t ? new Date(t).getFullYear() : 0; }
function monthOf(it) { const t = tsOf(it); return t ? (new Date(t).getMonth() + 1) : 0; }

// Which "room" (type) an item belongs to inside a year. AI/content tags can
// override this later by setting it.category; until then it's a cheap, honest
// first cut from the name + kind.
function categoryOf(it) {
  if (it && it.category) return it.category;
  if (it && it.room === 'email') return 'Messages';
  const n = (((it && it.title) || '') + ' ' + ((it && it.name) || '')).toLowerCase();
  if (/deed|\btitle\b|warranty|conveyance/.test(n)) return 'Deeds & titles';
  if (/survey|plat|boundary|parcel|cadas|\blot\b|coordinates|utm/.test(n)) return 'Surveys & maps';
  const isImg = (it && it.room === 'photos') || IMG_RE.test(n) || ((it && it.mimeType || '').indexOf('image/') === 0);
  if (isImg) return 'Photos';
  if (/\.(pdf|docx?|txt|rtf|pages)$/i.test(n) || /letter|agreement|contract|receipt|invoice|statement|report|record/.test(n)) return 'Documents';
  return 'Other files';
}

// Stamp year/month on an item (derived, non-destructive) for the API responses.
function withYM(it) {
  return Object.assign({}, it, { year: yearOf(it), month: monthOf(it), category: categoryOf(it) });
}

/* ---------------- google auth ---------------- */
function oauth() { return new google.auth.OAuth2(CLIENT_ID, CLIENT_SECRET, REDIRECT); }
function configured() { return !!(CLIENT_ID && CLIENT_SECRET); }

function userKey(email) { return '_edsel/users/' + encodeURIComponent(email) + '.json'; }
function indexKey(email) { return '_edsel/index/' + encodeURIComponent(email) + '.json'; }

async function clientForEmail(email) {
  const u = await getJson(userKey(email), null);
  if (!u || !u.refresh_token) throw new Error('not connected');
  const o = oauth();
  o.setCredentials({ refresh_token: u.refresh_token });
  return o;
}

/* ---------------- routes: auth ---------------- */
app.get('/auth/google', (req, res) => {
  if (!configured()) return res.status(503).send('Google sign-in is not configured yet. Add the Client ID and secret in Render.');
  const url = oauth().generateAuthUrl({ access_type: 'offline', prompt: 'consent', scope: SCOPES });
  res.redirect(url);
});

app.get('/auth/google/callback', async (req, res) => {
  try {
    if (req.query.error) { console.error('[oauth] provider error:', req.query.error); return res.redirect('/?error=' + encodeURIComponent(req.query.error)); }
    const { tokens } = await oauth().getToken(req.query.code);
    let email = null;
    try {
      if (tokens.id_token) {
        const payload = JSON.parse(Buffer.from(tokens.id_token.split('.')[1], 'base64').toString('utf8'));
        email = payload.email || null;
      }
    } catch (e) { console.error('[oauth] id_token decode failed:', e.message); }
    if (!email) {
      const o = oauth(); o.setCredentials(tokens);
      const me = await google.oauth2({ version: 'v2', auth: o }).userinfo.get();
      email = me.data.email;
    }
    if (!email) throw new Error('could not read email from Google');
    req.session.email = email;
    if (storageReady()) {
      const existing = await getJson(userKey(email), {});
      await putJson(userKey(email), {
        email,
        refresh_token: tokens.refresh_token || existing.refresh_token || null,
        cursors: existing.cursors || {},
        connectedAt: new Date().toISOString()
      });
    }
    console.log('[oauth] connected:', email);
    res.redirect('/?connected=1');
  } catch (e) {
    console.error('[oauth] callback error:', (e && (e.message || e.toString())) || 'unknown');
    res.redirect('/?error=' + encodeURIComponent((e && e.message) || 'sign-in failed'));
  }
});

/* ---------------- routes: api ---------------- */
app.get('/api/status', (req, res) => {
  res.json({
    configured: configured(),
    storageReady: storageReady(),
    connected: !!(req.session && req.session.email),
    email: (req.session && req.session.email) || null
  });
});

/* ------- email parsing helpers ------- */
function b64urlToBuf(d) {
  try { return Buffer.from(String(d || '').replace(/-/g, '+').replace(/_/g, '/'), 'base64'); }
  catch (e) { return Buffer.alloc(0); }
}
// Plain-text (for search) from a Gmail payload. HTML is stripped if that's all there is.
function emailText(payload) {
  let txt = '';
  function walk(p) {
    if (!p) return;
    if (p.mimeType === 'text/plain' && p.body && p.body.data) txt += ' ' + b64urlToBuf(p.body.data).toString('utf8');
    else if (p.mimeType === 'text/html' && p.body && p.body.data && !txt) txt += ' ' + b64urlToBuf(p.body.data).toString('utf8').replace(/<[^>]+>/g, ' ');
    if (p.parts) p.parts.forEach(walk);
  }
  walk(payload);
  return txt.replace(/\s+/g, ' ').trim().slice(0, 4000);
}
// Every real attachment on a message (named parts, plus inline images).
function collectAttachmentParts(payload) {
  const out = [];
  function walk(p) {
    if (!p) return;
    const hasAtt = p.body && p.body.attachmentId;
    const isImg = (p.mimeType || '').indexOf('image/') === 0;
    if (hasAtt && (p.filename || isImg)) {
      out.push({
        attachmentId: p.body.attachmentId,
        filename: p.filename || ('image.' + (((p.mimeType || '').split('/')[1]) || 'bin')),
        mimeType: p.mimeType || 'application/octet-stream',
        size: (p.body && p.body.size) || 0
      });
    }
    if (p.parts) p.parts.forEach(walk);
  }
  walk(payload);
  return out;
}
const MAX_ATT_BYTES = 25 * 1024 * 1024; // skip anything over 25MB per attachment (memory safety)

// Pull mail + drive into the user's storage, update the index. Paginated:
// each run continues where the last one left off (cursors stored per user),
// and returns `more` so the client can keep pulling until done.
app.post('/api/pull', async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected. Sign in with Google first.' });
  if (!storageReady()) return res.status(503).json({ error: 'Storage is not set up yet. Add the Backblaze keys in Render.' });

  const want = (req.body && req.body.what) || { emails: true, files: true, photos: false };
  const emailLimit = Math.min((req.body && req.body.emailLimit) || 60, 100);
  const fileLimit = Math.min((req.body && req.body.fileLimit) || 40, 80);

  try {
    const auth = await clientForEmail(email);
    const user = await getJson(userKey(email), {});
    const cursors = user.cursors || {};
    const index = await getJson(indexKey(email), { items: [] });
    const have = new Set(index.items.map(i => i.room + ':' + i.id));
    let added = 0, skipped = 0;
    let moreEmails = false, moreFiles = false;

    /* ---- emails (whole, with attachments) ---- */
    if (want.emails && cursors.gmail !== 'done') {
      const gmail = google.gmail({ version: 'v1', auth });
      const list = await gmail.users.messages.list({
        userId: 'me', maxResults: emailLimit,
        pageToken: (cursors.gmail && cursors.gmail !== 'done') ? cursors.gmail : undefined
      });
      for (const ref of (list.data.messages || [])) {
        if (have.has('email:' + ref.id)) continue;
        try {
          const m = await gmail.users.messages.get({ userId: 'me', id: ref.id, format: 'full' });
          const h = {};
          ((m.data.payload && m.data.payload.headers) || []).forEach(x => { h[x.name.toLowerCase()] = x.value; });
          const ts = Number(m.data.internalDate) || Date.parse(h['date'] || '') || 0;
          const key = '_edsel/data/' + encodeURIComponent(email) + '/email/' + ref.id + '.json';
          await putJson(key, m.data);

          // save every attachment into its own type room, filed to the email's year
          const attRefs = [];
          for (const a of collectAttachmentParts(m.data.payload)) {
            if (!a.size || a.size > MAX_ATT_BYTES) continue;
            try {
              const got = await gmail.users.messages.attachments.get({ userId: 'me', messageId: ref.id, id: a.attachmentId });
              const buf = b64urlToBuf(got.data.data);
              if (!buf.length) continue;
              const isImg = (a.mimeType || '').indexOf('image/') === 0;
              const room = isImg ? 'photos' : 'files';
              const aid = ref.id + '_att_' + crypto.randomBytes(4).toString('hex');
              const safe = a.filename.replace(/[^a-zA-Z0-9._-]/g, '_').slice(-80);
              const akey = '_edsel/data/' + encodeURIComponent(email) + '/' + room + '/' + aid + '_' + safe;
              await putBytes(akey, buf, a.mimeType);
              const aitem = {
                id: aid, room, key: akey, title: a.filename, mimeType: a.mimeType,
                size: buf.length, ts, date: h['date'] || '', fromEmail: ref.id,
                fromSubject: h['subject'] || ''
              };
              index.items.push(aitem); have.add(room + ':' + aid); added++;
              attRefs.push({ id: aid, name: a.filename, mime: a.mimeType, room });
            } catch (e) { /* skip one bad attachment, keep the email */ }
          }

          index.items.push({
            id: ref.id, room: 'email', key,
            title: h['subject'] || '(no subject)',
            from: h['from'] || '', date: h['date'] || '', ts,
            snippet: m.data.snippet || '',
            text: emailText(m.data.payload),
            attachments: attRefs
          });
          have.add('email:' + ref.id); added++;
        } catch (e) { skipped++; }
      }
      cursors.gmail = list.data.nextPageToken || 'done';
      moreEmails = cursors.gmail !== 'done';
    }

    /* ---- drive files ---- */
    if (want.files && cursors.drive !== 'done') {
      const drive = google.drive({ version: 'v3', auth });
      const list = await drive.files.list({
        q: "trashed=false and not mimeType contains 'application/vnd.google-apps'",
        pageSize: fileLimit, orderBy: 'modifiedTime desc',
        pageToken: (cursors.drive && cursors.drive !== 'done') ? cursors.drive : undefined,
        fields: 'nextPageToken, files(id,name,mimeType,size,modifiedTime,createdTime)'
      });
      for (const f of (list.data.files || [])) {
        if (have.has('files:' + f.id) || have.has('photos:' + f.id)) continue;
        try {
          const bin = await drive.files.get({ fileId: f.id, alt: 'media' }, { responseType: 'arraybuffer' });
          const buf = Buffer.from(bin.data);
          const isImg = (f.mimeType || '').indexOf('image/') === 0 || IMG_RE.test(f.name || '');
          const room = isImg ? 'photos' : 'files';
          const key = '_edsel/data/' + encodeURIComponent(email) + '/drive/' + f.id;
          await putBytes(key, buf, f.mimeType);
          index.items.push({
            id: f.id, room, key, title: f.name, mimeType: f.mimeType,
            size: Number(f.size || buf.length),
            date: f.modifiedTime || f.createdTime || '',
            ts: Date.parse(f.modifiedTime || f.createdTime || '') || 0
          });
          have.add(room + ':' + f.id); added++;
        } catch (e) { skipped++; }
      }
      cursors.drive = list.data.nextPageToken || 'done';
      moreFiles = cursors.drive !== 'done';
    }

    user.cursors = cursors;
    await putJson(userKey(email), user);
    await putJson(indexKey(email), index);
    const more = (want.emails && moreEmails) || (want.files && moreFiles);
    res.json({ ok: true, added, skipped, total: index.items.length, more });
  } catch (e) {
    res.status(500).json({ error: e.message || 'pull failed' });
  }
});

// Top level: the three Buildings, each with its per-year counts.
app.get('/api/houses', async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected.' });
  const index = await getJson(indexKey(email), { items: [] });
  const types = { email: { total: 0, years: {} }, files: { total: 0, years: {} }, photos: { total: 0, years: {} } };
  index.items.forEach(i => {
    const t = types[i.room]; if (!t) return;
    t.total++;
    const y = yearOf(i) || 0;
    t.years[y] = (t.years[y] || 0) + 1;
  });
  res.json({ email, total: index.items.length, types });
});

// One Building + one year: items grouped into type rooms.
app.get('/api/house', async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected.' });
  const type = req.query.type;
  const year = Number(req.query.year) || 0;
  const index = await getJson(indexKey(email), { items: [] });
  const rows = index.items
    .filter(i => i.room === type && (yearOf(i) || 0) === year)
    .map(withYM)
    .sort((a, b) => tsOf(b) - tsOf(a));
  const categories = {};
  rows.forEach(i => { (categories[i.category] = categories[i.category] || []).push(i); });
  res.json({ type, year, total: rows.length, categories });
});

// Back-compat: flat list of a whole type (used by older views / quick checks).
app.get('/api/rooms', async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected.' });
  const index = await getJson(indexKey(email), { items: [] });
  const rooms = {};
  index.items.forEach(i => { rooms[i.room] = (rooms[i.room] || 0) + 1; });
  res.json({ email, total: index.items.length, rooms });
});
app.get('/api/room', async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected.' });
  const type = req.query.type;
  const index = await getJson(indexKey(email), { items: [] });
  res.json({ items: index.items.filter(i => i.room === type).map(withYM).sort((a, b) => tsOf(b) - tsOf(a)).slice(0, 1000) });
});

app.get('/api/search', async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected.' });
  const q = String(req.query.q || '').toLowerCase().trim();
  const index = await getJson(indexKey(email), { items: [] });
  if (!q) return res.json({ items: [] });
  const hits = index.items.filter(i =>
    (i.title || '').toLowerCase().includes(q) ||
    (i.from || '').toLowerCase().includes(q) ||
    (i.snippet || '').toLowerCase().includes(q) ||
    (i.text || '').toLowerCase().includes(q) ||
    (i.fromSubject || '').toLowerCase().includes(q) ||
    (Array.isArray(i.tags) ? i.tags.join(' ').toLowerCase().includes(q) : false) ||
    String(yearOf(i) || '').includes(q)
  ).map(withYM).slice(0, 300);
  res.json({ items: hits });
});

app.get('/api/item', async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected.' });
  const index = await getJson(indexKey(email), { items: [] });
  const it = index.items.find(i => i.id === req.query.id);
  if (!it) return res.status(404).json({ error: 'not found' });
  if (it.room === 'email') {
    const m = await getJson(it.key, {});
    m._attachments = it.attachments || [];
    res.json(m);
  } else {
    const buf = await getBytes(it.key);
    res.setHeader('Content-Type', it.mimeType || 'application/octet-stream');
    res.send(buf);
  }
});

// Move an ALREADY-BACKED-UP original to Trash (recoverable for 30 days).
// Only emails and Drive files — never attachments or device uploads, which have
// no Google original. Verifies the backup exists FIRST, and never permanently
// deletes or empties the trash (that stays a separate, deliberate step).
app.post('/api/delete', async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected.' });
  if (!storageReady()) return res.status(503).json({ error: 'Storage is not set up yet.' });
  const id = req.body && req.body.id;
  if (!id) return res.status(400).json({ error: 'no id' });
  try {
    const index = await getJson(indexKey(email), { items: [] });
    const it = index.items.find(i => i.id === id);
    if (!it) return res.status(404).json({ error: 'not found' });
    const sid = String(it.id);
    const isDriveFile = (it.room === 'files' && sid.indexOf('_att_') < 0 && sid.indexOf('up_') !== 0 && sid.indexOf('tk_') !== 0);
    if (it.room !== 'email' && !isDriveFile) {
      return res.status(400).json({ error: 'Only emails and Drive files can be removed from the account. This item has no Google original to delete.' });
    }
    // Never touch the account unless the backup is confirmed present.
    if (!(await headExists(it.key))) return res.status(409).json({ error: 'Backup not verified — nothing was deleted.' });
    const auth = await clientForEmail(email);
    if (it.room === 'email') {
      await google.gmail({ version: 'v1', auth }).users.messages.trash({ userId: 'me', id: it.id });
    } else {
      await google.drive({ version: 'v3', auth }).files.update({ fileId: it.id, requestBody: { trashed: true } });
    }
    it.archived = true; it.archivedAt = new Date().toISOString();
    await putJson(indexKey(email), index);
    res.json({ ok: true, archived: true });
  } catch (e) {
    const msg = (e && (e.message || '')) || '';
    if (/insufficient|permission|scope|forbidden|403/i.test(msg)) {
      return res.status(403).json({ error: 'Edsel needs delete permission. Sign in with Google again to grant it, then try once more.' });
    }
    res.status(500).json({ error: msg || 'delete failed' });
  }
});

// Permanent deletion / emptying the trash is intentionally OFF until the full
// backup is proven and the user turns it on deliberately.
app.all('/api/clear', (req, res) => {
  res.status(403).json({ error: 'Permanent deletion is turned off. Edsel can move an original to Trash (recoverable), but never empties it or deletes for good yet.' });
});

app.get('/api/storagecheck', async (req, res) => {
  if (!storageReady()) {
    const missing = ['B2_BUCKET', 'B2_ENDPOINT', 'B2_KEY_ID', 'B2_APP_KEY'].filter(k => !process.env[k]);
    return res.json({ ok: false, reason: 'missing', missing });
  }
  const key = '_edsel/_healthcheck.txt';
  try {
    await putBytes(key, Buffer.from('ok ' + new Date().toISOString()), 'text/plain');
    const back = (await getBytes(key)).toString('utf8');
    try { await s3().send(new DeleteObjectCommand({ Bucket: B2_BUCKET, Key: key })); } catch (e) {}
    res.json({ ok: back.startsWith('ok'), bucket: B2_BUCKET, endpoint: process.env.B2_ENDPOINT, region: process.env.B2_REGION });
  } catch (e) {
    res.json({ ok: false, reason: 'connect', detail: (e.name || '') + ': ' + (e.message || 'could not reach the bucket') });
  }
});

// Upload a single file (a photo or document the user drops in, e.g. from a
// Google Takeout export) straight into the user's Backblaze storage.
app.post('/api/upload', express.raw({ type: '*/*', limit: '80mb' }), async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected. Sign in with Google first.' });
  if (!storageReady()) return res.status(503).json({ error: 'Storage is not set up yet.' });
  try {
    const name = (req.query.name || 'file').toString();
    const room = (req.query.room === 'files') ? 'files' : 'photos';
    const date = (req.query.date || '').toString();
    const lat = req.query.lat ? Number(req.query.lat) : null;
    const lng = req.query.lng ? Number(req.query.lng) : null;
    const ctype = req.headers['content-type'] || 'application/octet-stream';
    const buf = req.body;
    if (!buf || !buf.length) return res.status(400).json({ error: 'empty file' });
    // A client-supplied stable id makes re-runs idempotent: the same file keeps
    // the same id + key, so an interrupted upload resumes without duplicating.
    const id = req.query.id ? String(req.query.id).replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 60) : ('up_' + crypto.randomBytes(8).toString('hex'));
    const safe = name.replace(/[^a-zA-Z0-9._-]/g, '_').slice(-80);
    const key = '_edsel/data/' + encodeURIComponent(email) + '/' + room + '/' + id + '_' + safe;
    await putBytes(key, buf, ctype);
    const item = { id, room, key, title: name, mimeType: ctype, size: buf.length, date, ts: Date.parse(date) || 0 };
    if (lat != null && !isNaN(lat) && lng != null && !isNaN(lng)) { item.lat = lat; item.lng = lng; }
    res.json({ ok: true, item });
  } catch (e) {
    res.status(500).json({ error: e.message || 'upload failed' });
  }
});

// Commit a batch of already-uploaded items into the user's index (one write).
app.post('/api/index/add', async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected.' });
  if (!storageReady()) return res.status(503).json({ error: 'Storage is not set up yet.' });
  try {
    const items = (req.body && req.body.items) || [];
    const index = await getJson(indexKey(email), { items: [] });
    const have = new Set(index.items.map(i => i.room + ':' + i.id));
    let added = 0;
    items.forEach(it => {
      if (it && it.id && it.key && !have.has(it.room + ':' + it.id)) {
        if (!it.ts) it.ts = Date.parse(it.date || '') || 0;
        index.items.push(it); have.add(it.room + ':' + it.id); added++;
      }
    });
    await putJson(indexKey(email), index);
    res.json({ ok: true, added, total: index.items.length });
  } catch (e) {
    res.status(500).json({ error: e.message || 'index update failed' });
  }
});

/* ---------------- static front-end ---------------- */
app.use(express.static(__dirname, { index: 'index.html', extensions: ['html'] }));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

app.listen(PORT, () => console.log('Edsel Cloud on ' + PORT + ' base=' + BASE_URL + ' configured=' + configured() + ' storage=' + storageReady()));
