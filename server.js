/*
 * Edsel Cloud — backend
 *
 * What it does:
 *   - "Sign in with Google" (official OAuth, offline access)
 *   - Pulls the user's Gmail + Drive into THEIR OWN storage (Backblaze B2, S3-compatible)
 *   - Serves what it stored back as rooms + search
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
const { S3Client, PutObjectCommand, GetObjectCommand } = require('@aws-sdk/client-s3');

const app = express();
app.use(express.json({ limit: '1mb' }));

const PORT = process.env.PORT || 3000;
const BASE_URL = (process.env.EDSEL_BASE_URL || ('http://localhost:' + PORT)).replace(/\/$/, '');
const CLIENT_ID = process.env.EDSEL_GOOGLE_CLIENT_ID || '';
const CLIENT_SECRET = process.env.EDSEL_GOOGLE_CLIENT_SECRET || '';
const REDIRECT = BASE_URL + '/auth/google/callback';

const SCOPES = [
  'https://www.googleapis.com/auth/userinfo.email',
  'https://www.googleapis.com/auth/gmail.readonly',
  'https://www.googleapis.com/auth/drive.readonly'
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

/* ---------------- google auth ---------------- */
function oauth() { return new google.auth.OAuth2(CLIENT_ID, CLIENT_SECRET, REDIRECT); }
function configured() { return !!(CLIENT_ID && CLIENT_SECRET); }

async function clientForEmail(email) {
  const u = await getJson('_edsel/users/' + encodeURIComponent(email) + '.json', null);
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
    const { tokens } = await oauth().getToken(req.query.code);
    const o = oauth(); o.setCredentials(tokens);
    const me = await google.oauth2({ version: 'v2', auth: o }).userinfo.get();
    const email = me.data.email;
    req.session.email = email;
    if (storageReady()) {
      const existing = await getJson('_edsel/users/' + encodeURIComponent(email) + '.json', {});
      await putJson('_edsel/users/' + encodeURIComponent(email) + '.json', {
        email,
        refresh_token: tokens.refresh_token || existing.refresh_token || null,
        connectedAt: new Date().toISOString()
      });
    }
    res.redirect('/?connected=1');
  } catch (e) {
    res.redirect('/?error=' + encodeURIComponent(e.message || 'sign-in failed'));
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

// Pull a batch of mail + drive into the user's storage, update the index.
app.post('/api/pull', async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected. Sign in with Google first.' });
  if (!storageReady()) return res.status(503).json({ error: 'Storage is not set up yet. Add the Backblaze keys in Render.' });

  const want = (req.body && req.body.what) || { emails: true, files: true, photos: false };
  const limit = Math.min((req.body && req.body.limit) || 25, 100); // first-batch cap; lifted once a test run is clean

  try {
    const auth = await clientForEmail(email);
    const index = await getJson('_edsel/index/' + encodeURIComponent(email) + '.json', { items: [] });
    const have = new Set(index.items.map(i => i.room + ':' + i.id));
    let added = 0, skipped = 0;

    if (want.emails) {
      const gmail = google.gmail({ version: 'v1', auth });
      const list = await gmail.users.messages.list({ userId: 'me', maxResults: limit });
      for (const ref of (list.data.messages || [])) {
        if (have.has('email:' + ref.id)) continue;
        try {
          const m = await gmail.users.messages.get({ userId: 'me', id: ref.id, format: 'full' });
          const h = {};
          ((m.data.payload && m.data.payload.headers) || []).forEach(x => { h[x.name.toLowerCase()] = x.value; });
          const key = '_edsel/data/' + encodeURIComponent(email) + '/email/' + ref.id + '.json';
          await putJson(key, m.data);
          index.items.push({
            id: ref.id, room: 'email', key,
            title: h['subject'] || '(no subject)',
            from: h['from'] || '', date: h['date'] || '',
            snippet: m.data.snippet || ''
          });
          added++;
        } catch (e) { skipped++; }
      }
    }

    if (want.files) {
      const drive = google.drive({ version: 'v3', auth });
      const list = await drive.files.list({
        q: "trashed=false and not mimeType contains 'application/vnd.google-apps'",
        pageSize: limit, orderBy: 'modifiedTime desc',
        fields: 'files(id,name,mimeType,size,modifiedTime)'
      });
      for (const f of (list.data.files || [])) {
        if (have.has('files:' + f.id)) continue;
        try {
          const bin = await drive.files.get({ fileId: f.id, alt: 'media' }, { responseType: 'arraybuffer' });
          const buf = Buffer.from(bin.data);
          const key = '_edsel/data/' + encodeURIComponent(email) + '/drive/' + f.id;
          await putBytes(key, buf, f.mimeType);
          index.items.push({
            id: f.id, room: 'files', key,
            title: f.name, mimeType: f.mimeType,
            size: Number(f.size || buf.length), date: f.modifiedTime || ''
          });
          added++;
        } catch (e) { skipped++; }
      }
    }

    await putJson('_edsel/index/' + encodeURIComponent(email) + '.json', index);
    res.json({ ok: true, added, skipped, total: index.items.length });
  } catch (e) {
    res.status(500).json({ error: e.message || 'pull failed' });
  }
});

app.get('/api/rooms', async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected.' });
  const index = await getJson('_edsel/index/' + encodeURIComponent(email) + '.json', { items: [] });
  const rooms = {};
  index.items.forEach(i => { rooms[i.room] = (rooms[i.room] || 0) + 1; });
  res.json({ email, total: index.items.length, rooms });
});

app.get('/api/room', async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected.' });
  const type = req.query.type;
  const index = await getJson('_edsel/index/' + encodeURIComponent(email) + '.json', { items: [] });
  res.json({ items: index.items.filter(i => i.room === type).slice(0, 500) });
});

app.get('/api/search', async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected.' });
  const q = String(req.query.q || '').toLowerCase().trim();
  const index = await getJson('_edsel/index/' + encodeURIComponent(email) + '.json', { items: [] });
  if (!q) return res.json({ items: [] });
  const hits = index.items.filter(i =>
    (i.title || '').toLowerCase().includes(q) ||
    (i.from || '').toLowerCase().includes(q) ||
    (i.snippet || '').toLowerCase().includes(q)
  ).slice(0, 200);
  res.json({ items: hits });
});

app.get('/api/item', async (req, res) => {
  const email = req.session && req.session.email;
  if (!email) return res.status(401).json({ error: 'Not connected.' });
  const index = await getJson('_edsel/index/' + encodeURIComponent(email) + '.json', { items: [] });
  const it = index.items.find(i => i.id === req.query.id);
  if (!it) return res.status(404).json({ error: 'not found' });
  if (it.room === 'email') {
    res.json(await getJson(it.key, {}));
  } else {
    const buf = await getBytes(it.key);
    res.setHeader('Content-Type', it.mimeType || 'application/octet-stream');
    res.send(buf);
  }
});

// Clearing from the account is intentionally OFF. Read-only scopes mean Edsel
// cannot delete anything yet; this will be built and gated behind a verified
// backup and an explicit per-run okay before it is ever enabled.
app.all('/api/clear', (req, res) => {
  res.status(403).json({ error: 'Clearing is turned off. Edsel is read-only right now and cannot delete anything from your account.' });
});

// Real storage self-test: proves the Backblaze keyID, applicationKey, bucket,
// endpoint and region are all correct by actually writing + reading + deleting
// a tiny object. Never returns any secret value.
const { DeleteObjectCommand } = require('@aws-sdk/client-s3');
app.get('/api/storagecheck', async (req, res) => {
  if (!storageReady()) {
    const missing = ['B2_BUCKET','B2_ENDPOINT','B2_KEY_ID','B2_APP_KEY'].filter(k => !process.env[k]);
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

/* ---------------- static front-end ---------------- */
app.use(express.static(__dirname, { index: 'index.html', extensions: ['html'] }));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

app.listen(PORT, () => console.log('Edsel Cloud on ' + PORT + ' base=' + BASE_URL + ' configured=' + configured() + ' storage=' + storageReady()));
