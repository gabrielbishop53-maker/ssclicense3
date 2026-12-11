const express = require('express'), crypto = require('crypto');
const { createClient } = require('@libsql/client');
const db = createClient({ url: process.env.TURSO_DATABASE_URL, authToken: process.env.TURSO_AUTH_TOKEN });

const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'f22raptor&scarnhost';
const SECRET = process.env.TOKEN_SECRET || ('ss:' + ADMIN_PASS);

let ready;
const init = () => ready || (ready = db.batch([
  `CREATE TABLE IF NOT EXISTS licenses(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL, hwid TEXT DEFAULT '', status TEXT DEFAULT 'active', expires_at INTEGER DEFAULT 0, created_at INTEGER, last_login INTEGER DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS banned_hwid(hwid TEXT PRIMARY KEY)`,
  `CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT)`], 'write'));
const q = async (sql, args = []) => (await db.execute({ sql, args })).rows.map(r => ({ ...r }));
const now = () => Math.floor(Date.now() / 1000);

const setApiKey = async () => {
  const k = 'SHADOW-' + crypto.randomBytes(16).toString('hex').toUpperCase();
  await q("INSERT OR REPLACE INTO settings VALUES('apikey',?)", [k]); return k;
};
const getApiKey = async () => { const r = await q("SELECT v FROM settings WHERE k='apikey'"); return r[0] ? r[0].v : setApiKey(); };
const dur = (unit, amount, days) => {
  if (unit === 'lifetime') return 0;
  if (!unit && days !== undefined) { unit = 'days'; amount = days; }
  const n = Math.floor(Number(amount));
  if (!(n > 0) || n > 100000) return null;
  return unit === 'hours' ? n * 3600 : unit === 'days' ? n * 86400 : null;
};
const maint = async () => {
  const m = Object.fromEntries((await q("SELECT k,v FROM settings WHERE k LIKE 'maint_%'")).map(x => [x.k, x.v]));
  return { on: m.maint_on === '1', message: m.maint_msg || '', since: +m.maint_since || 0, compensate: m.maint_comp === '1' };
};
const hashPw = p => { const s = crypto.randomBytes(16).toString('hex'); return s + ':' + crypto.scryptSync(p, s, 64).toString('hex'); };
const checkPw = (p, h) => { const [s, x] = h.split(':'); return safeEq(crypto.scryptSync(p, s, 64).toString('hex'), x); };
const safeEq = (a, b) => { a = Buffer.from(String(a)); b = Buffer.from(String(b)); return a.length === b.length && crypto.timingSafeEqual(a, b); };

// token admin stateless (HMAC) - aman untuk serverless
const mac = s => crypto.createHmac('sha256', SECRET).update(s).digest('hex');
const makeToken = () => { const e = String(Date.now() + 12 * 3600e3); return e + '.' + mac(e); };
const okToken = t => { const [e, s] = String(t).split('.'); return e && s && safeEq(mac(e), s) && +e > Date.now(); };
const adminOnly = (req, res, next) => okToken((req.headers.authorization || '').replace('Bearer ', '')) ? next() : res.status(401).json({ error: 'Unauthorized' });

// rate limit sederhana (per instance)
const hits = new Map();
const limit = max => (req, res, next) => {
  const k = req.ip + req.path, t = Date.now(), h = hits.get(k) || { n: 0, t };
  if (t - h.t > 60000) { h.n = 0; h.t = t; }
  if (++h.n > max) return res.status(429).json({ success: false, message: 'Terlalu banyak request' });
  hits.set(k, h); next();
};
const w = fn => (req, res, next) => fn(req, res).catch(next);

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.use((req, res, next) => init().then(() => next()).catch(e => res.status(500).json({ error: 'DB error: ' + e.message })));

// ===== API software C# =====
app.post('/api/v1/auth', limit(30), w(async (req, res) => {
  const { apikey, username, password, hwid } = req.body || {};
  const fail = m => res.json({ success: false, message: m });
  if (!apikey || !safeEq(apikey, await getApiKey())) return fail('API key tidak valid');
  const mt = await maint();
  if (mt.on) return res.json({ success: false, maintenance: true, message: mt.message || 'Sedang maintenance, coba lagi nanti' });
  if (!username || !password || !hwid) return fail('Data tidak lengkap');
  if ((await q('SELECT 1 FROM banned_hwid WHERE hwid=?', [hwid])).length) return fail('HWID kamu diban');
  const u = (await q('SELECT * FROM licenses WHERE username=?', [username]))[0];
  if (!u || !checkPw(password, u.pass_hash)) return fail('Username atau password salah');
  if (u.status === 'banned') return fail('Akun diban');
  if (u.status === 'paused') return fail('License sedang di-pause');
  if (u.expires_at && u.expires_at < now()) return fail('License sudah expired');
  // 1 HWID = 1 device = 1 license
  if (u.hwid && u.hwid !== hwid) return fail('HWID tidak cocok, license terkunci di device lain');
  if (!u.hwid && (await q('SELECT 1 FROM licenses WHERE hwid=? AND id!=?', [hwid, u.id])).length) return fail('Device ini sudah terkunci di license lain');
  const up = await db.execute({ sql: "UPDATE licenses SET hwid=?, last_login=? WHERE id=? AND (hwid='' OR hwid=?)", args: [hwid, now(), u.id, hwid] });
  if (!up.rowsAffected) return fail('HWID tidak cocok, license terkunci di device lain');
  res.json({ success: true, message: 'Login berhasil', username: u.username, expires: u.expires_at });
}));

// ===== API admin =====
app.post('/admin/api/login', limit(10), (req, res) => {
  const { username, password } = req.body || {};
  if (safeEq(username || '', ADMIN_USER) && safeEq(password || '', ADMIN_PASS)) return res.json({ token: makeToken() });
  res.status(401).json({ error: 'Login salah' });
});

app.get('/admin/api/licenses', adminOnly, w(async (req, res) => {
  const t = now();
  const rows = (await q('SELECT id,username,hwid,status,expires_at,created_at,last_login FROM licenses ORDER BY id DESC'))
    .map(r => ({ ...r, display: r.status === 'active' && r.expires_at && r.expires_at < t ? 'expired' : r.status }));
  const c = s => rows.filter(r => r.display === s).length;
  res.json({ rows, apikey: await getApiKey(), maintenance: await maint(), stats: { total: rows.length, active: c('active'), paused: c('paused'), banned: c('banned'), expired: c('expired') } });
}));

app.post('/admin/api/licenses', adminOnly, w(async (req, res) => {
  let { username, password, unit, amount, days } = req.body || {};
  username = String(username || '').trim();
  if (!/^[\w.-]{3,32}$/.test(username)) return res.status(400).json({ error: 'Username 3-32 karakter (huruf/angka/._-)' });
  password = password || crypto.randomBytes(6).toString('base64url');
  const sec = dur(unit, amount, days);
  if (sec === null) return res.status(400).json({ error: 'Durasi tidak valid' });
  try {
    await q('INSERT INTO licenses(username,pass_hash,status,expires_at,created_at) VALUES(?,?,?,?,?)',
      [username, hashPw(password), 'active', sec ? now() + sec : 0, now()]);
    res.json({ username, password });
  } catch { res.status(409).json({ error: 'Username sudah ada' }); }
}));

app.post('/admin/api/licenses/:id/:action', adminOnly, w(async (req, res) => {
  const id = +req.params.id, u = (await q('SELECT * FROM licenses WHERE id=?', [id]))[0];
  if (!u) return res.status(404).json({ error: 'Tidak ditemukan' });
  switch (req.params.action) {
    case 'pause': await q("UPDATE licenses SET status='paused' WHERE id=?", [id]); break;
    case 'resume': await q("UPDATE licenses SET status='active' WHERE id=?", [id]); break;
    case 'ban':
      await q("UPDATE licenses SET status='banned' WHERE id=?", [id]);
      if (u.hwid) await q('INSERT OR IGNORE INTO banned_hwid VALUES(?)', [u.hwid]); break;
    case 'unban':
      await q("UPDATE licenses SET status='active' WHERE id=?", [id]);
      if (u.hwid) await q('DELETE FROM banned_hwid WHERE hwid=?', [u.hwid]); break;
    case 'extend': {
      const sec = dur((req.body || {}).unit, (req.body || {}).amount, (req.body || {}).days);
      if (!sec) return res.status(400).json({ error: 'Isi jumlah jam atau hari' });
      if (!u.expires_at) return res.status(400).json({ error: 'License lifetime tidak perlu diperpanjang' });
      await q('UPDATE licenses SET expires_at=? WHERE id=?', [Math.max(u.expires_at, now()) + sec, id]); break;
    }
    case 'resethwid': await q("UPDATE licenses SET hwid='' WHERE id=?", [id]); break;
    case 'delete': await q('DELETE FROM licenses WHERE id=?', [id]); break;
    default: return res.status(400).json({ error: 'Action tidak valid' });
  }
  res.json({ ok: true });
}));

app.post('/admin/api/maintenance', adminOnly, w(async (req, res) => {
  const { on, message, compensate } = req.body || {}, m = await maint();
  const set = (k, v) => q('INSERT OR REPLACE INTO settings VALUES(?,?)', [k, String(v)]);
  if (on && !m.on) {
    await set('maint_on', 1); await set('maint_msg', String(message || '').slice(0, 200));
    await set('maint_since', now()); await set('maint_comp', compensate ? 1 : 0);
  } else if (!on && m.on) {
    // waktu license tidak terpakai selama maintenance
    if (m.compensate && m.since) await q('UPDATE licenses SET expires_at = expires_at + ? WHERE expires_at >= ?', [now() - m.since, m.since]);
    await set('maint_on', 0);
  }
  res.json(await maint());
}));
app.post('/admin/api/apikey/regen', adminOnly, w(async (req, res) => res.json({ apikey: await setApiKey() })));
app.use((e, req, res, next) => res.status(500).json({ error: e.message }));

module.exports = app;
if (require.main === module) app.listen(process.env.PORT || 3000, () => console.log('SHADOWSEC LICENSE jalan'));
