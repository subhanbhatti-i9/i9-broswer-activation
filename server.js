// i9 Broswer — Admin Panel + Pro Licensing Server
// Publisher/Dev: SubhanBhatti
// No external dependencies: run with `node server.js`
// Env: PORT (default 8787), ADMIN_USERNAME + ADMIN_PASSWORD (REQUIRED in production), DATA_FILE (default ./data.json)
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const PLANS = require('./plans.json');

const PORT = process.env.PORT || 8787;
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const ADMIN_HTML = path.join(__dirname, 'public', 'index.html');

if (!process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD) {
  console.warn('\n⚠️  ADMIN_USERNAME / ADMIN_PASSWORD set nahi hain — default "admin" / "admin123" chal rahe hain.');
  console.warn('   Live server par lazmi set karen:  ADMIN_USERNAME=apna-username ADMIN_PASSWORD=apna-strong-password node server.js\n');
}

// ---------- Storage ----------
let db = { codes: [], update: null };
try { db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch { /* first run */ }
db.codes = db.codes || [];
function saveDb() {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DATA_FILE);
}

// ---------- Helpers ----------
const uid = () => crypto.randomUUID();
const CODE_CHARS = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // no confusing 0/O, 1/I/L
function makeCode() {
  const block = () => Array.from({ length: 3 }, () => CODE_CHARS[crypto.randomInt(CODE_CHARS.length)]).join('');
  let code;
  do { code = `${block()}-${block()}`; } while (db.codes.some(c => c.code === code));
  return code;
}
function derivedStatus(c) {
  if (c.disabled) return 'disabled';
  if (!c.activatedAt) return 'not_activated';
  if (c.expiresAt && Date.now() > c.expiresAt) return 'expired';
  return 'active';
}
function publicCode(c) {
  return { ...c, status: derivedStatus(c), planLabel: PLANS[c.plan]?.label || c.plan };
}
function stats() {
  const s = {
    total: db.codes.length, active: 0, notActivated: 0, disabled: 0, expired: 0,
    registeredDevices: db.codes.filter(c => c.deviceId).length, plans: {}
  };
  for (const key of Object.keys(PLANS)) if (key !== 'free') s.plans[key] = { total: 0, active: 0, devices: 0 };
  for (const c of db.codes) {
    const st = derivedStatus(c);
    if (st === 'active') s.active++;
    else if (st === 'not_activated') s.notActivated++;
    else if (st === 'disabled') s.disabled++;
    else if (st === 'expired') s.expired++;
    if (s.plans[c.plan]) {
      s.plans[c.plan].total++;
      if (st === 'active') s.plans[c.plan].active++;
      if (c.deviceId) s.plans[c.plan].devices++;
    }
  }
  return s;
}

// Admin sessions (in-memory tokens)
const sessions = new Map(); // token -> expiry
function issueToken() {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, Date.now() + 12 * 3600 * 1000);
  return token;
}
function isAdmin(req) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const expiry = sessions.get(token);
  return !!expiry && Date.now() < expiry;
}

// Simple rate limit for activation attempts
const attempts = new Map(); // ip -> [timestamps]
function rateLimited(ip) {
  const now = Date.now();
  const list = (attempts.get(ip) || []).filter(t => now - t < 10 * 60 * 1000);
  list.push(now);
  attempts.set(ip, list);
  return list.length > 30;
}

function sendJson(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
  });
  res.end(payload);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 1_000_000) { reject(new Error('Body too large')); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}); }
      catch { reject(new Error('Invalid JSON')); }
    });
    req.on('error', reject);
  });
}
const csvCell = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
const fmtTs = (ts) => ts ? new Date(ts).toISOString() : '';

// ---------- License logic (1 code = 1 device, validity from first activation) ----------
function checkLicense(body, { activate }) {
  const code = String(body.code || '').trim().toUpperCase();
  const deviceId = String(body.deviceId || body.device_id || '').trim();
  if (!code || !deviceId) return { status: 400, error: 'Code and device are required' };
  const record = db.codes.find(c => c.code === code);
  if (!record) return { status: 404, error: 'Invalid code — code not found' };
  if (record.disabled) return { status: 403, error: 'This code is disabled. WhatsApp: 03372738485' };
  if (record.deviceId && record.deviceId !== deviceId) {
    return { status: 403, error: 'This code is already active on another device (1 code = 1 device)' };
  }
  if (!record.activatedAt) {
    if (!activate) return { status: 403, error: 'Code is not activated yet' };
    record.activatedAt = Date.now();
    record.expiresAt = record.activatedAt + (record.validityDays || 30) * 24 * 3600 * 1000;
    record.deviceId = deviceId;
    record.deviceName = String(body.deviceName || body.device_name || '').slice(0, 120);
  }
  if (record.expiresAt && Date.now() > record.expiresAt) {
    return { status: 403, error: 'This code has expired. Renew on WhatsApp: 03372738485' };
  }
  record.deviceId = deviceId;
  record.deviceName = String(body.deviceName || body.device_name || record.deviceName || '').slice(0, 120);
  record.lastSeenAt = Date.now();
  record.appVersion = String(body.appVersion || '').slice(0, 30);
  saveDb();
  return {
    status: 200,
    body: {
      ok: true, plan: record.plan, planLabel: PLANS[record.plan].label,
      activatedAt: record.activatedAt, expiresAt: record.expiresAt
    }
  };
}

// ---------- Server ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const route = url.pathname;
  try {
    if (req.method === 'OPTIONS') return sendJson(res, 204, {});

    if (route === '/logo.png') {
      const img = fs.readFileSync(path.join(__dirname, 'public', 'logo.png'));
      res.writeHead(200, { 'Content-Type': 'image/png', 'Cache-Control': 'public, max-age=86400' });
      return res.end(img);
    }
    if (route === '/' || route === '/admin') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(fs.readFileSync(ADMIN_HTML));
    }
    if (route === '/api/health') return sendJson(res, 200, { ok: true, app: 'i9 Broswer', publisher: 'SubhanBhatti' });
    if (route === '/api/update' && req.method === 'GET') {
      return sendJson(res, 200, { ok: true, update: db.update });
    }
    if ((route === '/api/activate' || route === '/api/validate') && req.method === 'POST') {
      const ip = req.socket.remoteAddress || 'unknown';
      if (rateLimited(ip)) return sendJson(res, 429, { ok: false, error: 'Too many attempts — thodi der baad try karen' });
      const body = await readBody(req);
      const result = checkLicense(body, { activate: route === '/api/activate' });
      return sendJson(res, result.status, result.body || { ok: false, error: result.error });
    }

    // ----- Admin -----
    if (route === '/api/admin/login' && req.method === 'POST') {
      const body = await readBody(req);
      const safeEqual = (a, b) => {
        const ba = Buffer.from(String(a || '')), bb = Buffer.from(String(b || ''));
        return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
      };
      const match = safeEqual(body.username, ADMIN_USERNAME) && safeEqual(body.password, ADMIN_PASSWORD);
      if (!match) return sendJson(res, 401, { ok: false, error: 'Wrong username or password' });
      return sendJson(res, 200, { ok: true, token: issueToken() });
    }
    if (route.startsWith('/api/admin/')) {
      if (!isAdmin(req)) return sendJson(res, 401, { ok: false, error: 'Admin login required' });

      if (route === '/api/admin/codes' && req.method === 'GET') {
        const planFilter = url.searchParams.get('plan') || 'all';
        const q = (url.searchParams.get('q') || '').toLowerCase();
        let codes = db.codes.map(publicCode).sort((a, b) => b.createdAt - a.createdAt);
        if (planFilter !== 'all') codes = codes.filter(c => c.plan === planFilter);
        if (q) codes = codes.filter(c =>
          [c.code, c.customerName, c.customerPhone, c.deviceName].join(' ').toLowerCase().includes(q));
        return sendJson(res, 200, { ok: true, codes, stats: stats(), plans: PLANS, update: db.update });
      }

      if (route === '/api/admin/codes/generate' && req.method === 'POST') {
        const body = await readBody(req);
        const quantity = Math.min(500, Math.max(1, parseInt(body.quantity) || 1));
        const plan = PLANS[body.plan] && body.plan !== 'free' ? body.plan : null;
        if (!plan) return sendJson(res, 400, { ok: false, error: 'Valid plan select karen' });
        const validityDays = Math.min(3650, Math.max(1, parseInt(body.validityDays) || 30));
        const created = [];
        for (let i = 0; i < quantity; i++) {
          const record = {
            id: uid(), code: makeCode(), plan,
            customerName: String(body.customerName || '').trim().slice(0, 80),
            customerPhone: String(body.customerPhone || '').trim().slice(0, 30),
            validityDays, createdAt: Date.now(),
            activatedAt: null, expiresAt: null, deviceId: null, deviceName: '',
            disabled: false, lastSeenAt: null
          };
          db.codes.push(record);
          created.push(publicCode(record));
        }
        saveDb();
        return sendJson(res, 200, { ok: true, created, stats: stats() });
      }

      const actionMatch = route.match(/^\/api\/admin\/codes\/([\w-]+)\/(enable|disable|reset-device|delete|extend)$/);
      if (actionMatch && req.method === 'POST') {
        const [, id, action] = actionMatch;
        const record = db.codes.find(c => c.id === id);
        if (!record) return sendJson(res, 404, { ok: false, error: 'Code not found' });
        if (action === 'disable') record.disabled = true;
        else if (action === 'enable') record.disabled = false;
        else if (action === 'reset-device') { record.deviceId = null; record.deviceName = ''; }
        else if (action === 'extend') {
          const body = await readBody(req).catch(() => ({}));
          const days = Math.min(3650, Math.max(1, parseInt(body.days) || 30));
          const base = Math.max(Date.now(), record.expiresAt || 0);
          record.expiresAt = base + days * 24 * 3600 * 1000;
          if (!record.activatedAt) record.activatedAt = Date.now();
          record.disabled = false;
        } else if (action === 'delete') {
          db.codes = db.codes.filter(c => c.id !== id);
        }
        saveDb();
        return sendJson(res, 200, { ok: true, stats: stats() });
      }

      if (route === '/api/admin/export.csv' && req.method === 'GET') {
        const rows = [['Code', 'Plan', 'Status', 'Customer Name', 'Customer Phone', 'Validity Days',
          'Created', 'Activated', 'Expires', 'Device', 'Last Seen']];
        for (const c of db.codes.map(publicCode)) {
          rows.push([c.code, c.planLabel, c.status, c.customerName, c.customerPhone, c.validityDays,
            fmtTs(c.createdAt), fmtTs(c.activatedAt), fmtTs(c.expiresAt), c.deviceName, fmtTs(c.lastSeenAt)]);
        }
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="i9-broswer-codes.csv"',
          'Access-Control-Allow-Origin': '*'
        });
        return res.end(rows.map(r => r.map(csvCell).join(',')).join('\n'));
      }

      if (route === '/api/admin/publish-update' && req.method === 'POST') {
        const body = await readBody(req);
        const version = String(body.version || '').trim();
        const downloadUrl = String(body.downloadUrl || '').trim();
        if (!/^\d+\.\d+\.\d+$/.test(version)) return sendJson(res, 400, { ok: false, error: 'Version is tarah likhen: 1.0.1' });
        if (!/^https?:\/\//i.test(downloadUrl)) return sendJson(res, 400, { ok: false, error: 'Download link http/https se shuru hona chahiye' });
        db.update = { version, downloadUrl, notes: String(body.notes || '').trim().slice(0, 300), publishedAt: Date.now() };
        saveDb();
        return sendJson(res, 200, { ok: true, update: db.update });
      }
    }

    return sendJson(res, 404, { ok: false, error: 'Not found' });
  } catch (e) {
    return sendJson(res, 500, { ok: false, error: e.message });
  }
});

server.listen(PORT, () => {
  console.log(`i9 Broswer server chal raha hai: http://localhost:${PORT}/admin`);
  console.log('Publisher/Dev: SubhanBhatti');
});
