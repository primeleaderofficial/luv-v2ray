// LUV V2Ray backend. Supplier URLs stay here and in D1; customers never receive them.
// ============ ME PELI DEKA WITHARAK WENAS KARANNA ============
const ADMIN_EMAIL = 'geenathhasinidu100@gmail.com';
const GOOGLE_CLIENT_ID = '84163872687-qsvo0kdge01km2rs2o585dcttuj66f53.apps.googleusercontent.com';
// ============================================================
const enc = new TextEncoder();
const GB = 1073741824;
const SESSION_MS = 8 * 3600 * 1000;

const HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-Robots-Tag': 'noindex, nofollow',
};
const json = (data, status = 200, extra = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...HEADERS, ...extra },
  });
const fail = (msg, status = 400) => json({ error: msg }, status);

function randomToken(bytes = 18) {
  const a = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...a)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}
async function hmac(secret, text) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(text));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function same(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
// The session key is generated once and kept in the database.
async function secret(env) {
  await env.DB.prepare("INSERT OR IGNORE INTO settings (key,value) VALUES ('secret',?)").bind(randomToken(32)).run();
  return (await env.DB.prepare("SELECT value FROM settings WHERE key='secret'").first()).value;
}
async function isAdmin(req, env) {
  const m = (req.headers.get('Cookie') || '').match(/(?:^|; )luv_session=(\d+)\.([a-f0-9]+)/);
  if (!m || Number(m[1]) < Date.now()) return false;
  return same(m[2], await hmac(await secret(env), m[1] + '|' + ADMIN_EMAIL));
}
// Google checks the signature and expiry; we check who it was issued to.
async function isMyGmail(credential) {
  const res = await fetch('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(credential));
  if (!res.ok) return false;
  const t = await res.json();
  return t.aud === GOOGLE_CLIENT_ID && ['accounts.google.com', 'https://accounts.google.com'].includes(t.iss)
    && String(t.email_verified) === 'true' && String(t.email).toLowerCase() === ADMIN_EMAIL.toLowerCase();
}
async function limited(env, key, max, windowMs) {
  const now = Date.now();
  const row = await env.DB.prepare(
    `INSERT INTO hits (key,count,reset) VALUES (?1,1,?2)
     ON CONFLICT(key) DO UPDATE SET
       count = CASE WHEN reset < ?3 THEN 1 ELSE count + 1 END,
       reset = CASE WHEN reset < ?3 THEN ?2 ELSE reset END
     RETURNING count`
  ).bind(key, now + windowMs, now).first();
  return row.count > max;
}

function parseInfo(header) {
  if (!header) return null;
  const out = {};
  for (const part of header.split(';')) {
    const [k, v] = part.split('=').map(s => (s || '').trim().toLowerCase());
    if (['upload', 'download', 'total', 'expire'].includes(k) && v !== '' && Number.isFinite(Number(v))) out[k] = Number(v);
  }
  return Object.keys(out).length ? out : null;
}
async function askSupplier(url) {
  try {
    const res = await fetch(url, {
      headers: { 'User-Agent': 'v2rayN/6.0' },
      signal: AbortSignal.timeout(10000),
    });
    const header = res.headers.get('subscription-userinfo');
    await res.body?.cancel();
    if (!res.ok) return { error: `Supplier returned HTTP ${res.status}` };
    const info = parseInfo(header);
    return info ? { info } : { error: 'Supplier does not send usage information (no subscription-userinfo header)' };
  } catch {
    return { error: 'Could not connect to supplier' };
  }
}
// At most one supplier request per subscription every 55 seconds.
async function refresh(env, sub) {
  const now = Date.now();
  if (now - sub.tried < 55000) return sub;
  const { info, error } = await askSupplier(sub.url);
  const next = info
    ? { ...sub, upload: info.upload ?? null, download: info.download ?? null, total: info.total ?? null, expire: info.expire ?? null, fetched: now, tried: now, error: '' }
    : { ...sub, tried: now, error };
  await env.DB.prepare('UPDATE subscriptions SET upload=?,download=?,total=?,expire=?,fetched=?,tried=?,error=? WHERE id=? AND url=?')
    .bind(next.upload, next.download, next.total, next.expire, next.fetched, next.tried, next.error, sub.id, sub.url).run();
  return next;
}

// What a browser is allowed to see about a subscription (never the URL).
function view(sub) {
  const manualTotal = sub.quota_gb ? Math.round(sub.quota_gb * GB) : null;
  const total = sub.total > 0 ? sub.total : manualTotal;
  const manualExpiry = sub.expiry ? Date.parse(sub.expiry + 'T23:59:59+05:30') : null;
  const expiresAt = sub.expire > 0 ? sub.expire * 1000 : manualExpiry;
  const upload = sub.upload ?? null, download = sub.download ?? null;
  const used = upload === null && download === null ? null : (upload || 0) + (download || 0);
  const remaining = total && used !== null ? Math.max(0, total - used) : null;
  const expired = !!((expiresAt && expiresAt < Date.now()) || (total && used !== null && used >= total));
  const verified = !!sub.fetched;
  return {
    label: sub.label, upload, download, used, total, remaining,
    percent: total && used !== null ? Math.min(100, (used / total) * 100) : null,
    expiresAt,
    daysLeft: expiresAt ? Math.max(0, Math.ceil((expiresAt - Date.now()) / 86400000)) : null,
    status: expired ? 'expired' : verified || expiresAt ? 'active' : 'unknown',
    updatedAt: sub.fetched || null,
    error: sub.error || '',
  };
}

const refreshCustomer = async (env, id) => Promise.all((await subsOf(env, id)).map(s => refresh(env, s)));
const subsOf = async (env, id) =>
  (await env.DB.prepare('SELECT * FROM subscriptions WHERE customer_id=? ORDER BY rowid').bind(id).all()).results;

function cleanInput(b) {
  const name = String(b.name || '').trim().slice(0, 80);
  if (!name) return { bad: 'Customer name is required' };
  const subs = Array.isArray(b.subscriptions) ? b.subscriptions.slice(0, 5) : [];
  if (!subs.length) return { bad: 'Add at least one subscription URL' };
  const list = [];
  for (const s of subs) {
    const url = String(s.url || '').trim();
    if (!/^https?:\/\/[^\s]+$/i.test(url) || url.length > 2000) return { bad: 'Subscription URL must start with http:// or https://' };
    const quota = s.quota_gb === '' || s.quota_gb == null ? null : Number(s.quota_gb);
    if (quota !== null && !(quota > 0)) return { bad: 'Quota must be a positive number' };
    const expiry = /^\d{4}-\d{2}-\d{2}$/.test(s.expiry || '') ? s.expiry : null;
    list.push({ id: s.id ? String(s.id) : null, label: String(s.label || '').slice(0, 40), url, quota_gb: quota, expiry });
  }
  return {
    name, phone: String(b.phone || '').slice(0, 30), enabled: b.enabled === false ? 0 : 1,
    activated: /^\d{4}-\d{2}-\d{2}$/.test(b.activated || '') ? b.activated : null, list,
  };
}

async function saveCustomer(env, id, data) {
  const old = id ? await subsOf(env, id) : [];
  const cid = id || randomToken(9);
  const stmts = [];
  if (id) {
    stmts.push(env.DB.prepare('UPDATE customers SET name=?,phone=?,enabled=?,activated=? WHERE id=?')
      .bind(data.name, data.phone, data.enabled, data.activated, id));
  } else {
    stmts.push(env.DB.prepare('INSERT INTO customers (id,name,phone,token,enabled,activated,created) VALUES (?,?,?,?,?,?,?)')
      .bind(cid, data.name, data.phone, randomToken(), data.enabled, data.activated, Date.now()));
  }
  const keep = new Set();
  for (const s of data.list) {
    const prev = old.find(o => o.id === s.id);
    if (prev) {
      keep.add(prev.id);
      // A replaced URL must not keep the old URL's statistics.
      const reset = prev.url !== s.url ? ',upload=NULL,download=NULL,total=NULL,expire=NULL,fetched=0,tried=0,error=\'\'' : '';
      stmts.push(env.DB.prepare(`UPDATE subscriptions SET label=?,url=?,quota_gb=?,expiry=?${reset} WHERE id=?`)
        .bind(s.label, s.url, s.quota_gb, s.expiry, prev.id));
    } else {
      stmts.push(env.DB.prepare('INSERT INTO subscriptions (id,customer_id,label,url,quota_gb,expiry) VALUES (?,?,?,?,?,?)')
        .bind(randomToken(9), cid, s.label, s.url, s.quota_gb, s.expiry));
    }
  }
  for (const o of old) if (!keep.has(o.id)) stmts.push(env.DB.prepare('DELETE FROM subscriptions WHERE id=?').bind(o.id));
  await env.DB.batch(stmts);
  return cid;
}

async function adminList(env) {
  const customers = (await env.DB.prepare('SELECT * FROM customers ORDER BY created DESC').all()).results;
  const subs = (await env.DB.prepare('SELECT * FROM subscriptions ORDER BY rowid').all()).results;
  const support = await env.DB.prepare("SELECT value FROM settings WHERE key='support'").first();
  return {
    support: support?.value || '',
    customers: customers.map(c => ({
      id: c.id, name: c.name, phone: c.phone, token: c.token, enabled: !!c.enabled, activated: c.activated, created: c.created,
      subscriptions: subs.filter(s => s.customer_id === c.id)
        .map(s => ({ id: s.id, url: s.url, quota_gb: s.quota_gb, expiry: s.expiry, ...view(s) })),
    })),
  };
}

async function api(req, env, url) {
  const path = url.pathname;
  const ip = req.headers.get('CF-Connecting-IP') || 'local';
  const method = req.method;

  const pub = path.match(/^\/api\/customer\/([A-Za-z0-9_-]{20,40})$/);
  if (pub && method === 'GET') {
    if (await limited(env, 'view:' + ip, 60, 60000)) return fail('Too many requests. Wait a minute.', 429);
    const c = await env.DB.prepare('SELECT * FROM customers WHERE token=?').bind(pub[1]).first();
    if (!c) return fail('This link is not valid', 404);
    const support = (await env.DB.prepare("SELECT value FROM settings WHERE key='support'").first())?.value || '';
    if (!c.enabled) return json({ disabled: true, support });
    const subs = await Promise.all((await subsOf(env, c.id)).map(s => refresh(env, s)));
    return json({ name: c.name, activated: c.activated, support, subscriptions: subs.map(view) });
  }

  if (!path.startsWith('/api/admin/')) return fail('Not found', 404);
  if (path === '/api/admin/config') return json({ clientId: GOOGLE_CLIENT_ID });

  let body = {};
  if (method !== 'GET') {
    // JSON-only + same origin blocks cross-site form posts.
    const origin = req.headers.get('Origin');
    if (origin && new URL(origin).host !== url.host) return fail('Forbidden', 403);
    if (!(req.headers.get('Content-Type') || '').startsWith('application/json')) return fail('JSON required', 415);
    body = await req.json().catch(() => ({}));
  }

  if (path === '/api/admin/login' && method === 'POST') {
    if (await limited(env, 'login:' + ip, 5, 15 * 60000)) return fail('Too many attempts. Try again in 15 minutes.', 429);
    if (!(await isMyGmail(String(body.credential || '')))) return fail('This Gmail account is not the admin', 401);
    const exp = Date.now() + SESSION_MS;
    const sig = await hmac(await secret(env), exp + '|' + ADMIN_EMAIL);
    return json({ ok: true }, 200, {
      'Set-Cookie': `luv_session=${exp}.${sig}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_MS / 1000}`,
    });
  }
  if (!(await isAdmin(req, env))) return fail('Please log in', 401);

  if (path === '/api/admin/logout') {
    return json({ ok: true }, 200, { 'Set-Cookie': 'luv_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0' });
  }
  if (path === '/api/admin/data' && method === 'GET') return json(await adminList(env));
  if (path === '/api/admin/test' && method === 'POST') {
    if (!/^https?:\/\//i.test(body.url || '')) return fail('Enter a URL first');
    return json(await askSupplier(body.url));
  }
  if (path === '/api/admin/refresh' && method === 'POST') {
    // Workers free plan limits outgoing requests per call, so refresh the oldest 40.
    const due = (await env.DB.prepare('SELECT * FROM subscriptions ORDER BY tried LIMIT 40').all()).results;
    await Promise.all(due.map(s => refresh(env, s)));
    return json({ ok: true });
  }
  if (path === '/api/admin/settings' && method === 'PUT') {
    await env.DB.prepare("INSERT OR REPLACE INTO settings (key,value) VALUES ('support',?)")
      .bind(String(body.support || '').slice(0, 300)).run();
    return json({ ok: true });
  }
  if (path === '/api/admin/customers' && method === 'POST') {
    const data = cleanInput(body);
    if (data.bad) return fail(data.bad);
    const id = await saveCustomer(env, null, data);
    await refreshCustomer(env, id);
    return json({ id }, 201);
  }
  const m = path.match(/^\/api\/admin\/customers\/([A-Za-z0-9_-]+)(\/regenerate|\/toggle)?$/);
  if (m) {
    const c = await env.DB.prepare('SELECT * FROM customers WHERE id=?').bind(m[1]).first();
    if (!c) return fail('Customer not found', 404);
    if (m[2] === '/regenerate' && method === 'POST') {
      await env.DB.prepare('UPDATE customers SET token=? WHERE id=?').bind(randomToken(), c.id).run();
      return json({ ok: true });
    }
    if (m[2] === '/toggle' && method === 'POST') {
      await env.DB.prepare('UPDATE customers SET enabled=1-enabled WHERE id=?').bind(c.id).run();
      return json({ ok: true });
    }
    if (!m[2] && method === 'PUT') {
      const data = cleanInput(body);
      if (data.bad) return fail(data.bad);
      await saveCustomer(env, c.id, data);
      await refreshCustomer(env, c.id);
      return json({ ok: true });
    }
    if (!m[2] && method === 'DELETE') {
      await env.DB.batch([
        env.DB.prepare('DELETE FROM subscriptions WHERE customer_id=?').bind(c.id),
        env.DB.prepare('DELETE FROM customers WHERE id=?').bind(c.id),
      ]);
      return json({ ok: true });
    }
  }
  return fail('Not found', 404);
}

const SCHEMA = ["CREATE TABLE IF NOT EXISTS customers (\n  id TEXT PRIMARY KEY,\n  name TEXT NOT NULL,\n  phone TEXT DEFAULT '',\n  token TEXT NOT NULL UNIQUE,\n  enabled INTEGER NOT NULL DEFAULT 1,\n  activated TEXT,\n  created INTEGER NOT NULL\n)", "CREATE TABLE IF NOT EXISTS subscriptions (\n  id TEXT PRIMARY KEY,\n  customer_id TEXT NOT NULL,\n  label TEXT DEFAULT '',\n  url TEXT NOT NULL,\n  quota_gb REAL,\n  expiry TEXT,\n  upload INTEGER,\n  download INTEGER,\n  total INTEGER,\n  expire INTEGER,\n  fetched INTEGER DEFAULT 0,\n  tried INTEGER DEFAULT 0,\n  error TEXT DEFAULT ''\n)", "CREATE INDEX IF NOT EXISTS subs_customer ON subscriptions(customer_id)", "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)", "CREATE TABLE IF NOT EXISTS hits (key TEXT PRIMARY KEY, count INTEGER, reset INTEGER)"];
let ready = false;
const TYPES = { css: 'text/css', js: 'text/javascript' };
function serve(path) {
  const body = FILES[path];
  if (body === undefined) return new Response('Not found', { status: 404 });
  const type = TYPES[path.split('.').pop()] || 'text/html';
  return new Response(body, { headers: { 'Content-Type': type + '; charset=utf-8', ...HEADERS } });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith('/api/')) {
      if (!env.DB) return fail('Database not connected. Add a D1 binding named DB.', 500);
      try {
        if (!ready) { await env.DB.batch(SCHEMA.map(s => env.DB.prepare(s))); ready = true; }
        return await api(req, env, url);
      } catch (e) { console.error(e); return fail('Server error', 500); }
    }
    return serve(/^\/v\/[A-Za-z0-9_-]+$/.test(url.pathname) ? '/customer' : url.pathname);
  },
};

// ===== Web pages (wenas karanna epa) =====
const FILES = {"/": "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<meta name=\"robots\" content=\"noindex,nofollow\">\n<title>LUV V2Ray</title>\n<link rel=\"preconnect\" href=\"https://fonts.googleapis.com\">\n<link href=\"https://fonts.googleapis.com/css2?family=Outfit:wght@400;600;800&display=swap\" rel=\"stylesheet\">\n<link rel=\"stylesheet\" href=\"/css/style.css\">\n</head>\n<body>\n<div class=\"aurora\"><i></i><i></i><i></i></div>\n<canvas id=\"sky\"></canvas>\n<div id=\"loader\"><div><small>HAPPY NEW YEAR</small><br><b>2027</b><br><small>LUV V2RAY</small></div></div>\n<div class=\"banner\">🎉 Happy New Year 2027 — from LUV V2Ray 🎉</div>\n<main class=\"wrap\"><div class=\"card narrow\">\n<div class=\"brand\">LUV <span>V2Ray</span></div>\n<h1 style=\"margin:14px 0\">Welcome to 2027</h1>\n<p class=\"muted\">Customers: open the private link your provider sent you to see your data usage and expiry date.</p>\n<p style=\"margin-top:22px\"><a class=\"btn\" href=\"/admin\">Admin Login</a></p>\n</div></main>\n<button id=\"fxbtn\" class=\"ghost\"></button>\n<div id=\"toast\" role=\"status\"></div>\n<script src=\"/js/fx.js\"></script>\n</body>\n</html>\n", "/admin": "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<meta name=\"robots\" content=\"noindex,nofollow\">\n<title>LUV V2Ray Admin</title>\n<link rel=\"preconnect\" href=\"https://fonts.googleapis.com\">\n<link href=\"https://fonts.googleapis.com/css2?family=Outfit:wght@400;600;800&display=swap\" rel=\"stylesheet\">\n<link rel=\"stylesheet\" href=\"/css/style.css\">\n</head>\n<body>\n<div class=\"aurora\"><i></i><i></i><i></i></div>\n<canvas id=\"sky\"></canvas>\n<div id=\"loader\"><div><small>HAPPY NEW YEAR</small><br><b>2027</b><br><small>LUV V2RAY</small></div></div>\n<div class=\"banner\">🎉 Happy New Year 2027 — from LUV V2Ray 🎉</div>\n<main class=\"wrap\">\n<form id=\"login\" class=\"card narrow\" hidden>\n<div class=\"brand\">LUV <span>V2Ray</span></div><p class=\"muted\" style=\"margin:8px 0 16px\">Admin login</p>\n<div id=\"gbtn\" style=\"display:flex;justify-content:center\"></div><p id=\"loginError\" class=\"error\"></p>\n</form>\n<div id=\"app\" hidden>\n<header><div class=\"brand\">LUV <span>V2Ray</span> Admin</div></header>\n<nav id=\"menu\"></nav>\n<section id=\"view\"></section>\n</div>\n</main>\n<button id=\"fxbtn\" class=\"ghost\"></button>\n<div id=\"toast\" role=\"status\"></div>\n<script src=\"/js/fx.js\"></script>\n<script src=\"https://accounts.google.com/gsi/client\" async></script>\n<script src=\"/js/admin.js\"></script>\n</body>\n</html>\n", "/customer": "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<meta name=\"robots\" content=\"noindex,nofollow\">\n<title>My Subscription — LUV V2Ray</title>\n<link rel=\"preconnect\" href=\"https://fonts.googleapis.com\">\n<link href=\"https://fonts.googleapis.com/css2?family=Outfit:wght@400;600;800&display=swap\" rel=\"stylesheet\">\n<link rel=\"stylesheet\" href=\"/css/style.css\">\n</head>\n<body>\n<div class=\"aurora\"><i></i><i></i><i></i></div>\n<canvas id=\"sky\"></canvas>\n<div id=\"loader\"><div><small>HAPPY NEW YEAR</small><br><b>2027</b><br><small>LUV V2RAY</small></div></div>\n<div class=\"banner\">🎉 Happy New Year 2027 — from LUV V2Ray 🎉</div>\n<main class=\"wrap\">\n<header><div class=\"brand\">LUV <span>V2Ray</span></div><div class=\"muted\" id=\"updated\"></div></header>\n<nav id=\"menu\"></nav>\n<p id=\"error\" class=\"error\"></p>\n<section id=\"view\"><div class=\"spin\"></div></section>\n<svg width=\"0\" height=\"0\"><defs><linearGradient id=\"grad\"><stop stop-color=\"#19f0a0\"/><stop offset=\"1\" stop-color=\"#1e9bff\"/></linearGradient></defs></svg>\n</main>\n<button id=\"fxbtn\" class=\"ghost\"></button>\n<div id=\"toast\" role=\"status\"></div>\n<script src=\"/js/fx.js\"></script>\n<script src=\"/js/customer.js\"></script>\n</body>\n</html>\n", "/css/style.css": ":root{--bg:#020608;--card:rgba(8,24,34,.62);--line:rgba(70,200,255,.18);--blue:#1e9bff;--green:#19f0a0;--text:#eef8ff;--dim:#87a3b5;--red:#ff5d73}\n*{box-sizing:border-box;margin:0;padding:0}\nbody{font-family:'Outfit',system-ui,sans-serif;background:var(--bg);color:var(--text);min-height:100vh;overflow-x:hidden}\n.aurora{position:fixed;inset:0;z-index:-2;overflow:hidden;background:linear-gradient(160deg,#010304,#03131c 55%,#02140f)}\n.aurora i{position:absolute;width:70vmax;height:70vmax;border-radius:50%;filter:blur(70px);opacity:.34;animation:drift 18s ease-in-out infinite alternate}\n.aurora i:nth-child(1){background:radial-gradient(#0a62ff,transparent 65%);top:-30vmax;left:-20vmax}\n.aurora i:nth-child(2){background:radial-gradient(#00d98b,transparent 65%);bottom:-35vmax;right:-20vmax;animation-delay:-6s}\n.aurora i:nth-child(3){background:radial-gradient(#00a8c6,transparent 65%);top:25%;left:35%;animation-duration:25s;opacity:.2}\n@keyframes drift{to{transform:translate(14vmax,9vmax) scale(1.25)}}\n#sky{position:fixed;inset:0;width:100%;height:100%;z-index:-1;pointer-events:none}\n#loader{position:fixed;inset:0;z-index:50;display:grid;place-content:center;text-align:center;background:#010405;animation:bye .6s 2.4s forwards;cursor:pointer}\n#loader small{letter-spacing:.5em;color:var(--dim)}\n#loader b{font-size:clamp(5rem,24vw,13rem);line-height:1;background:linear-gradient(90deg,var(--green),var(--blue),#fff,var(--green));background-size:300%;-webkit-background-clip:text;background-clip:text;color:transparent;animation:shine 2s linear infinite,pop .9s cubic-bezier(.2,1.6,.4,1)}\n@keyframes shine{to{background-position:300%}}\n@keyframes pop{from{transform:scale(.3);opacity:0}}\n@keyframes bye{to{opacity:0;visibility:hidden}}\n.banner{text-align:center;padding:8px 12px;font-size:.85rem;letter-spacing:.12em;border-bottom:1px solid var(--line);background:linear-gradient(90deg,transparent,rgba(25,240,160,.14),rgba(30,155,255,.14),transparent)}\n.wrap{max-width:1100px;margin:auto;padding:20px 16px 60px}\n.brand{font-weight:800;font-size:1.4rem;letter-spacing:.08em}.brand span{color:var(--green)}\nheader{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:18px}\n.card{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:20px;backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);animation:rise .5s both}\n.card:hover{border-color:rgba(25,240,160,.45)}\n@keyframes rise{from{opacity:0;transform:translateY(14px)}}\n.grid{display:grid;gap:14px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin-bottom:16px}\n.stat small,label{display:block;color:var(--dim);font-size:.8rem}\n.stat b{display:block;font-size:1.35rem;margin-top:6px;overflow-wrap:anywhere}\nbutton,.btn{font:inherit;color:#001018;background:linear-gradient(120deg,var(--green),var(--blue));border:0;border-radius:11px;padding:9px 16px;font-weight:600;cursor:pointer;text-decoration:none;box-shadow:0 0 18px rgba(30,155,255,.35);transition:.2s}\nbutton:hover{transform:translateY(-2px);box-shadow:0 0 28px rgba(25,240,160,.5)}\nbutton.ghost{background:transparent;color:var(--text);border:1px solid var(--line);box-shadow:none}\nbutton.danger{background:transparent;color:var(--red);border:1px solid rgba(255,93,115,.4);box-shadow:none}\ninput,select{width:100%;font:inherit;color:var(--text);background:rgba(0,10,16,.7);border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin:5px 0 12px;color-scheme:dark}\ninput:focus{outline:2px solid var(--blue);border-color:transparent}\nnav{display:flex;gap:8px;overflow-x:auto;padding:4px 0 14px}\nnav button{white-space:nowrap;background:var(--card);color:var(--text);border:1px solid var(--line);box-shadow:none}\nnav button.on{background:linear-gradient(120deg,var(--green),var(--blue));color:#001018}\n.row{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;align-items:center}\n.item{margin-bottom:12px}.actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}\n.actions button{padding:6px 11px;font-size:.85rem}\n.pill{padding:3px 11px;border-radius:99px;font-size:.75rem;font-weight:700;border:1px solid currentColor;text-transform:uppercase}\n.active{color:var(--green)}.expired,.disabled{color:var(--red)}.unknown{color:#ffd166}\n.narrow{max-width:400px;margin:8vh auto;text-align:center}.narrow input{text-align:center}\n.sub{border:1px solid var(--line);border-radius:14px;padding:14px;margin-bottom:12px}\n.error{color:var(--red);font-size:.9rem;margin:8px 0}\n.muted{color:var(--dim);font-size:.9rem}\n.ring{position:relative;width:min(240px,70vw);margin:10px auto}\n.ring svg{display:block;width:100%;transform:rotate(-90deg);filter:drop-shadow(0 0 10px rgba(30,155,255,.6))}\n.ring circle{fill:none;stroke-width:14}.ring .track{stroke:rgba(255,255,255,.07)}\n.ring .bar{stroke:url(#grad);stroke-linecap:round;stroke-dasharray:565.5;transition:stroke-dashoffset 1.4s cubic-bezier(.2,.8,.2,1)}\n.ring div{position:absolute;inset:0;display:grid;place-content:center;text-align:center}.ring b{font-size:2.4rem}\n.spin{width:38px;height:38px;border:3px solid var(--line);border-top-color:var(--green);border-radius:50%;animation:turn .8s linear infinite;margin:40px auto}\n@keyframes turn{to{transform:rotate(360deg)}}\n#toast{position:fixed;bottom:20px;left:50%;translate:-50% 0;background:#062031;border:1px solid var(--green);padding:10px 18px;border-radius:12px;z-index:40;opacity:0;pointer-events:none;transition:.3s}\n#toast.show{opacity:1}\n#fxbtn{position:fixed;right:12px;bottom:12px;z-index:30;padding:7px 12px;font-size:.8rem}\n[hidden]{display:none!important}\n@media(prefers-reduced-motion:reduce){.aurora i,.card{animation:none}#loader{display:none}}\n", "/js/fx.js": "// New Year 2027: intro, twinkling stars and fireworks.\n(() => {\n  const loader = document.getElementById('loader');\n  if (loader) { loader.onclick = () => loader.remove(); setTimeout(() => loader.remove(), 3100); }\n  const c = document.getElementById('sky'), x = c.getContext('2d');\n  const btn = document.getElementById('fxbtn');\n  const colors = ['#19f0a0', '#1e9bff', '#5ff3ff', '#ffffff', '#ffd76a'];\n  const small = matchMedia('(max-width:700px)').matches;\n  let on = !matchMedia('(prefers-reduced-motion: reduce)').matches;\n  try { const s = localStorage.getItem('luv-fx'); if (s) on = s === '1'; } catch {}\n  let w, h, stars = [], rockets = [], sparks = [], next = 0, last = 0;\n\n  function size() {\n    const d = Math.min(devicePixelRatio || 1, 2);\n    w = innerWidth; h = innerHeight;\n    c.width = w * d; c.height = h * d; x.setTransform(d, 0, 0, d, 0, 0);\n    stars = Array.from({ length: small ? 50 : 120 }, () => ({ x: Math.random() * w, y: Math.random() * h, r: Math.random() * 1.3, p: Math.random() * 6 }));\n  }\n  function burst(px, py) {\n    const color = colors[Math.random() * colors.length | 0];\n    const n = small ? 45 : 90;\n    for (let i = 0; i < n; i++) {\n      const a = (i / n) * Math.PI * 2, v = (Math.random() * .6 + .4) * (small ? 3 : 4.5);\n      sparks.push({ x: px, y: py, vx: Math.cos(a) * v, vy: Math.sin(a) * v, life: 1, color });\n    }\n  }\n  function launch() {\n    rockets.push({ x: w * (.1 + Math.random() * .8), y: h, top: h * (.1 + Math.random() * .35) });\n  }\n  function frame(t) {\n    const k = Math.min((t - last) / 16.7 || 1, 3); last = t;\n    x.clearRect(0, 0, w, h);\n    for (const s of stars) {\n      x.globalAlpha = on ? .25 + .5 * Math.abs(Math.sin(t / 900 + s.p)) : .4;\n      x.fillStyle = '#cfefff'; x.fillRect(s.x, s.y, s.r, s.r);\n    }\n    if (on) {\n      if (t > next) { launch(); next = t + 600 + Math.random() * 1100;\n        if (Math.random() < .35) launch(); }\n      x.globalAlpha = 1;\n      rockets = rockets.filter(r => {\n        r.y -= 8 * k;\n        x.fillStyle = '#dff'; x.fillRect(r.x, r.y, 2, 10);\n        if (r.y <= r.top) { burst(r.x, r.y); return false; }\n        return true;\n      });\n      sparks = sparks.filter(p => {\n        const ox = p.x, oy = p.y;\n        p.vx *= .975; p.vy = p.vy * .975 + .045 * k;\n        p.x += p.vx * k; p.y += p.vy * k; p.life -= .013 * k;\n        if (p.life <= 0) return false;\n        x.globalAlpha = p.life; x.strokeStyle = p.color; x.lineWidth = 2;\n        x.beginPath(); x.moveTo(ox - p.vx * 2, oy - p.vy * 2); x.lineTo(p.x, p.y); x.stroke();\n        return true;\n      });\n    }\n    x.globalAlpha = 1;\n    requestAnimationFrame(frame);\n  }\n  const label = () => { if (btn) btn.textContent = on ? '🎆 Fireworks ON' : '🎆 Fireworks OFF'; };\n  if (btn) btn.onclick = () => {\n    on = !on; rockets = []; sparks = []; label();\n    try { localStorage.setItem('luv-fx', on ? '1' : '0'); } catch {}\n  };\n  addEventListener('resize', size);\n  size(); label(); requestAnimationFrame(frame);\n})();\n", "/js/admin.js": "const $ = s => document.querySelector(s);\nconst esc = v => String(v ?? '').replace(/[&<>\"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;', \"'\": '&#39;' }[c]));\nconst size = b => b == null ? '—' : b >= 1073741824 ? (b / 1073741824).toFixed(2) + ' GB' : (b / 1048576).toFixed(1) + ' MB';\nconst day = t => t ? new Date(t).toLocaleDateString('en-CA') : '—';\nconst TABS = ['Dashboard', 'Customers', 'Add Customer', 'Subscriptions', 'Active', 'Expired', 'Settings', 'Logout'];\nlet data = { customers: [], support: '' }, tab = 'Dashboard', query = '', editing = null;\n\nfunction toast(msg) {\n  const t = $('#toast'); t.textContent = msg; t.classList.add('show');\n  clearTimeout(t.timer); t.timer = setTimeout(() => t.classList.remove('show'), 2600);\n}\nasync function call(path, method = 'GET', body) {\n  const res = await fetch('/api/admin/' + path, {\n    method,\n    headers: method === 'GET' ? {} : { 'Content-Type': 'application/json' },\n    body: method === 'GET' ? undefined : JSON.stringify(body || {}),\n  });\n  const out = await res.json().catch(() => ({ error: 'Server error' }));\n  if (res.status === 401 && path !== 'login') showLogin();\n  if (!res.ok) throw new Error(out.error);\n  return out;\n}\nlet googleReady = false;\nasync function showLogin() {\n  $('#app').hidden = true; $('#login').hidden = false;\n  if (googleReady) return;\n  if (!window.google?.accounts) return setTimeout(showLogin, 300);\n  googleReady = true;\n  const { clientId } = await call('config');\n  google.accounts.id.initialize({ client_id: clientId, callback: async r => {\n    $('#loginError').textContent = '';\n    try { await call('login', 'POST', { credential: r.credential }); await load(); }\n    catch (err) { $('#loginError').textContent = err.message; }\n  } });\n  google.accounts.id.renderButton($('#gbtn'), { theme: 'filled_blue', size: 'large', shape: 'pill' });\n}\nasync function load() {\n  data = await call('data');\n  $('#login').hidden = true; $('#app').hidden = false;\n  render();\n}\n\n// Disabled wins; a customer is active if any of their subscriptions is active.\nfunction state(c) {\n  if (!c.enabled) return 'disabled';\n  const s = c.subscriptions.map(x => x.status);\n  return s.includes('active') ? 'active' : s.includes('expired') ? 'expired' : 'unknown';\n}\nconst link = c => `${location.origin}/v/${c.token}`;\n\nfunction customerCard(c) {\n  return `<div class=\"card item\" data-id=\"${esc(c.id)}\">\n    <div class=\"row\"><b>${esc(c.name)}</b><span class=\"pill ${state(c)}\">${state(c)}</span></div>\n    <div class=\"muted\">${esc(c.phone)}</div>\n    ${c.subscriptions.map(s => `<div class=\"muted\">${esc(s.label || 'Subscription')}: ${size(s.used)} / ${size(s.total)} · expires ${day(s.expiresAt)}</div>\n      ${s.error ? `<div class=\"error\">${esc(s.error)}</div>` : ''}`).join('')}\n    <div class=\"actions\">\n      <button data-act=\"copy\">Copy link</button>\n      <button class=\"ghost\" data-act=\"open\">View</button>\n      <button class=\"ghost\" data-act=\"edit\">Edit</button>\n      <button class=\"ghost\" data-act=\"toggle\">${c.enabled ? 'Disable' : 'Enable'}</button>\n      <button class=\"ghost\" data-act=\"regenerate\">New link</button>\n      <button class=\"danger\" data-act=\"delete\">Delete</button>\n    </div></div>`;\n}\nconst listHtml = list => list.map(customerCard).join('') || '<div class=\"card muted\">No customers here yet.</div>';\n\nfunction subForm(s = {}) {\n  return `<div class=\"sub\" data-sid=\"${esc(s.id || '')}\">\n    <label>Label<input name=\"label\" value=\"${esc(s.label)}\" placeholder=\"e.g. Dialog package\"></label>\n    <label>Subscription URL<input name=\"url\" type=\"url\" value=\"${esc(s.url)}\" required></label>\n    <label>Total quota in GB (used only if supplier sends none)<input name=\"quota_gb\" type=\"number\" min=\"0.1\" step=\"any\" value=\"${esc(s.quota_gb)}\"></label>\n    <label>Expiry date (used only if supplier sends none)<input name=\"expiry\" type=\"date\" value=\"${esc(s.expiry)}\"></label>\n    <div class=\"actions\"><button type=\"button\" class=\"ghost\" data-act=\"test\">Test URL</button>\n    <button type=\"button\" class=\"danger\" data-act=\"removeSub\">Remove</button></div>\n    <p class=\"muted result\"></p></div>`;\n}\nfunction form() {\n  const c = data.customers.find(x => x.id === editing) || { enabled: true, activated: new Date().toLocaleDateString('en-CA'), subscriptions: [{}] };\n  return `<form id=\"form\" class=\"card\"><h2>${editing ? 'Edit' : 'Add'} customer</h2><br>\n    <label>Customer name<input name=\"name\" value=\"${esc(c.name)}\" required maxlength=\"80\"></label>\n    <label>Phone (optional)<input name=\"phone\" type=\"tel\" value=\"${esc(c.phone)}\"></label>\n    <label>Activation date<input name=\"activated\" type=\"date\" value=\"${esc(c.activated)}\"></label>\n    <label>Status<select name=\"enabled\"><option value=\"1\">Enabled</option><option value=\"0\" ${c.enabled ? '' : 'selected'}>Disabled</option></select></label>\n    <div id=\"subs\">${c.subscriptions.map(subForm).join('')}</div>\n    <div class=\"actions\"><button type=\"button\" class=\"ghost\" data-act=\"addSub\">+ Another subscription</button><button>Save customer</button></div></form>`;\n}\n\nfunction render() {\n  $('#menu').innerHTML = TABS.map(t => `<button data-tab=\"${t}\" class=\"${t === tab ? 'on' : ''}\">${t}</button>`).join('');\n  const cs = data.customers, subs = cs.flatMap(c => c.subscriptions.map(s => ({ ...s, owner: c.name })));\n  const stat = (label, value) => `<div class=\"card stat\"><small>${label}</small><b>${value}</b></div>`;\n  let html = '';\n  if (tab === 'Dashboard') {\n    html = `<div class=\"grid\">${stat('Total customers', cs.length)}\n      ${stat('Active subscriptions', subs.filter(s => s.status === 'active').length)}\n      ${stat('Expired subscriptions', subs.filter(s => s.status === 'expired').length)}\n      ${stat('Total data used', size(subs.reduce((a, s) => a + (s.used || 0), 0)))}</div>\n      <div class=\"row item\"><h2>Recently added</h2><button data-act=\"refresh\">Refresh supplier data</button></div>${listHtml(cs.slice(0, 5))}`;\n  } else if (tab === 'Customers') {\n    html = `<input id=\"search\" placeholder=\"Search name or phone\" value=\"${esc(query)}\"><div id=\"list\"></div>`;\n  } else if (tab === 'Add Customer') {\n    html = form();\n  } else if (tab === 'Subscriptions') {\n    html = subs.map(s => `<div class=\"card item\"><div class=\"row\"><b>${esc(s.owner)} — ${esc(s.label || 'Subscription')}</b><span class=\"pill ${s.status}\">${s.status}</span></div>\n      <div class=\"muted\">${size(s.used)} / ${size(s.total)} · expires ${day(s.expiresAt)}</div>${s.error ? `<div class=\"error\">${esc(s.error)}</div>` : ''}</div>`).join('') || '<div class=\"card muted\">No subscriptions yet.</div>';\n  } else if (tab === 'Active' || tab === 'Expired') {\n    html = listHtml(cs.filter(c => state(c) === tab.toLowerCase()));\n  } else if (tab === 'Settings') {\n    html = `<form id=\"settings\" class=\"card\"><label>Support contact shown to customers (WhatsApp number, link or message)<input name=\"support\" value=\"${esc(data.support)}\" maxlength=\"300\"></label>\n      <button>Save</button></form>`;\n  }\n  $('#view').innerHTML = html;\n  if (tab === 'Customers') {\n    const draw = () => $('#list').innerHTML = listHtml(cs.filter(c => (c.name + ' ' + c.phone).toLowerCase().includes(query.toLowerCase())));\n    $('#search').oninput = e => { query = e.target.value; draw(); };\n    draw();\n  }\n}\n\n$('#login').onsubmit = e => e.preventDefault();\n$('#menu').onclick = async e => {\n  const t = e.target.dataset.tab;\n  if (!t) return;\n  if (t === 'Logout') { await call('logout', 'POST'); data = { customers: [], support: '' }; $('#view').innerHTML = ''; return showLogin(); }\n  tab = t; editing = null; render();\n};\n$('#view').onclick = async e => {\n  const act = e.target.dataset.act;\n  if (!act) return;\n  const id = e.target.closest('[data-id]')?.dataset.id;\n  const c = data.customers.find(x => x.id === id);\n  try {\n    if (act === 'copy') {\n      try { await navigator.clipboard.writeText(link(c)); toast('Link copied'); } catch { prompt('Copy this link', link(c)); }\n    } else if (act === 'open') window.open(link(c), '_blank', 'noopener');\n    else if (act === 'edit') { editing = id; tab = 'Add Customer'; render(); scrollTo(0, 0); }\n    else if (act === 'toggle') { await call(`customers/${id}/toggle`, 'POST'); await load(); }\n    else if (act === 'regenerate' && confirm('The old link will stop working. Continue?')) { await call(`customers/${id}/regenerate`, 'POST'); await load(); toast('New link created'); }\n    else if (act === 'delete' && confirm(`Delete ${c.name}?`)) { await call(`customers/${id}`, 'DELETE'); await load(); toast('Deleted'); }\n    else if (act === 'addSub') $('#subs').insertAdjacentHTML('beforeend', subForm());\n    else if (act === 'removeSub') e.target.closest('.sub').remove();\n    else if (act === 'test') {\n      const box = e.target.closest('.sub'), out = box.querySelector('.result');\n      out.textContent = 'Checking…';\n      const r = await call('test', 'POST', { url: box.querySelector('[name=url]').value });\n      out.textContent = r.error || `OK — upload ${size(r.info.upload)}, download ${size(r.info.download)}, total ${size(r.info.total)}, expiry ${r.info.expire ? day(r.info.expire * 1000) : '—'}`;\n    } else if (act === 'refresh') { toast('Refreshing…'); await call('refresh', 'POST'); await load(); toast('Updated'); }\n  } catch (err) { toast(err.message); }\n};\n$('#view').onsubmit = async e => {\n  e.preventDefault();\n  const f = e.target;\n  try {\n    if (f.id === 'settings') { await call('settings', 'PUT', { support: f.support.value }); await load(); return toast('Saved'); }\n    const body = {\n      name: f.querySelector('[name=name]').value, phone: f.phone.value, activated: f.activated.value, enabled: f.enabled.value === '1',\n      subscriptions: [...f.querySelectorAll('.sub')].map(b => Object.fromEntries(\n        [['id', b.dataset.sid], ...[...b.querySelectorAll('input')].map(i => [i.name, i.value])])),\n    };\n    await call(editing ? `customers/${editing}` : 'customers', editing ? 'PUT' : 'POST', body);\n    editing = null; tab = 'Customers'; await load(); toast('Customer saved');\n  } catch (err) { toast(err.message); }\n};\n\nload().catch(() => showLogin());\n", "/js/customer.js": "const $ = s => document.querySelector(s);\nconst esc = v => String(v ?? '').replace(/[&<>\"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;', \"'\": '&#39;' }[c]));\nconst size = b => b == null ? '—' : b >= 1073741824 ? (b / 1073741824).toFixed(2) + ' GB' : (b / 1048576).toFixed(1) + ' MB';\nconst day = t => t ? new Date(t).toLocaleDateString('en-CA') : '—';\nconst TABS = ['Overview', 'Subscription', 'Usage Statistics', 'Expiry Information', 'Support'];\nconst token = location.pathname.split('/').pop();\nlet data, tab = 'Overview', index = 0;\n\nconst stat = (label, value) => `<div class=\"card stat\"><small>${label}</small><b>${value}</b></div>`;\n\nfunction ring(s, animate) {\n  const offset = 565.5 * (1 - (s.percent || 0) / 100);\n  return `<div class=\"card item\"><div class=\"ring\"><svg viewBox=\"0 0 200 200\"><circle class=\"track\" cx=\"100\" cy=\"100\" r=\"90\"/>\n    <circle class=\"bar\" cx=\"100\" cy=\"100\" r=\"90\" style=\"stroke-dashoffset:${animate ? 565.5 : offset}\" data-to=\"${offset}\"/></svg>\n    <div><b>${s.percent == null ? '—' : s.percent.toFixed(1) + '%'}</b><span class=\"muted\">data used</span></div></div>\n    <p class=\"muted\" style=\"text-align:center\">${size(s.used)} of ${size(s.total)}</p></div>`;\n}\n\nfunction render(animate) {\n  if (!data) return;\n  if (data.disabled) {\n    $('#menu').innerHTML = '';\n    $('#view').innerHTML = `<div class=\"card narrow\"><h2 class=\"disabled\">Access disabled</h2><p class=\"muted\">${esc(data.support || 'Please contact your provider.')}</p></div>`;\n    return;\n  }\n  $('#menu').innerHTML = TABS.map(t => `<button data-tab=\"${t}\" class=\"${t === tab ? 'on' : ''}\">${t}</button>`).join('');\n  const s = data.subscriptions[index] || data.subscriptions[0];\n  const picker = data.subscriptions.length > 1\n    ? `<select id=\"pick\">${data.subscriptions.map((x, i) => `<option value=\"${i}\" ${i === index ? 'selected' : ''}>${esc(x.label || 'Subscription ' + (i + 1))}</option>`).join('')}</select>` : '';\n  const badge = `<span class=\"pill ${s.status}\">${s.status}</span>`;\n  const usage = [stat('Total quota', size(s.total)), stat('Downloaded', size(s.download)), stat('Uploaded', size(s.upload)),\n    stat('Total used', size(s.used)), stat('Remaining', size(s.remaining)), stat('Usage', s.percent == null ? '—' : s.percent.toFixed(1) + '%')].join('');\n  const dates = [stat('Activation date', esc(data.activated || '—')), stat('Expiry date', day(s.expiresAt)), stat('Days left', s.daysLeft ?? '—')].join('');\n  const views = {\n    'Overview': `<div class=\"row item\"><h2>Hi, ${esc(data.name)}</h2>${badge}</div>${ring(s, animate)}\n      <div class=\"grid\">${stat('VPN status', s.status === 'unknown' ? 'Not verified' : s.status === 'active' ? 'Active' : 'Expired')}${usage}${dates}${stat('Last online', 'Not provided by supplier')}</div>`,\n    'Subscription': `<div class=\"grid\">${stat('Package', esc(s.label || 'Subscription'))}${stat('Subscription status', badge)}${stat('Total quota', size(s.total))}</div>`,\n    'Usage Statistics': `${ring(s, animate)}<div class=\"grid\">${usage}</div>`,\n    'Expiry Information': `<div class=\"grid\">${dates}</div>`,\n    'Support': `<div class=\"card\"><h2>Support</h2><p class=\"muted\" style=\"margin-top:10px;overflow-wrap:anywhere\">${esc(data.support || 'Please contact your provider.')}</p></div>`,\n  };\n  $('#view').innerHTML = picker + views[tab];\n  $('#updated').textContent = s.updatedAt ? 'Last updated ' + new Date(s.updatedAt).toLocaleTimeString() : 'No supplier data received yet';\n  $('#error').textContent = s.error ? `${s.error}.${s.updatedAt ? ' Showing the last received data.' : ''}` : '';\n  if (animate) requestAnimationFrame(() => requestAnimationFrame(() => {\n    const bar = $('.ring .bar'); if (bar) bar.style.strokeDashoffset = bar.dataset.to;\n  }));\n}\n\nasync function load(first) {\n  try {\n    const res = await fetch('/api/customer/' + encodeURIComponent(token), { cache: 'no-store' });\n    const out = await res.json();\n    if (res.status === 404) { data = null; $('#menu').innerHTML = ''; $('#view').innerHTML = '<div class=\"card narrow\">This link is not valid.</div>'; return; }\n    if (!res.ok) throw new Error(out.error);\n    data = out; $('#error').textContent = ''; render(first);\n  } catch (e) {\n    $('#error').textContent = 'Connection error. Retrying in 60 seconds.';\n    if (!data) $('#view').innerHTML = '';\n  }\n}\n$('#menu').onclick = e => { if (e.target.dataset.tab) { tab = e.target.dataset.tab; render(true); } };\n$('#view').onchange = e => { if (e.target.id === 'pick') { index = +e.target.value; render(true); } };\nload(true);\nsetInterval(() => load(false), 60000);\n"};
