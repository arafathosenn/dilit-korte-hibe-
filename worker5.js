// ============================================================
// Cloudflare Worker — License API (Fixed & Rebuilt)
// ============================================================

// ── Utility helpers ──────────────────────────────────────────

const now = () => Math.floor(Date.now() / 1000);

function randomId(prefix) {
  return prefix + '_' + crypto.randomUUID().replaceAll('-', '').slice(0, 24).toUpperCase();
}

function validUrl(v) {
  try {
    const u = new URL(v);
    return ['http:', 'https:'].includes(u.protocol) && !!u.hostname;
  } catch { return false; }
}

function bytesToB64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

function b64ToBytes(value) {
  const s = value.replaceAll('-', '+').replaceAll('_', '/');
  const padded = s + '='.repeat((4 - s.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

// ── FIX: isValidAesKey এখন defined ───────────────────────────
function isValidAesKey(key) {
  if (!key || typeof key !== 'string') return false;
  try {
    const bytes = b64ToBytes(key.trim());
    return bytes.length === 32;
  } catch { return false; }
}

// ── JSON response helper ─────────────────────────────────────
const json = (x, s = 200) => new Response(JSON.stringify(x), {
  status: s,
  headers: {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'access-control-allow-origin': '*',
  }
});

// ── Encrypted response (app responses) ───────────────────────
async function encryptedResponse(payload, env, status = 200) {
  const appKey = String(env.APP_AES_KEY || '').trim();

  // FIX: isDeviceKey → isValidAesKey (was undefined before)
  if (!isValidAesKey(appKey)) {
    console.error('APP_AES_KEY missing or invalid');
    return new Response(null, {
      status: 500,
      headers: { 'cache-control': 'no-store', 'access-control-allow-origin': '*' }
    });
  }

  try {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await crypto.subtle.importKey(
      'raw', b64ToBytes(appKey),
      { name: 'AES-GCM' }, false, ['encrypt']
    );
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv }, key,
      new TextEncoder().encode(JSON.stringify(payload))
    );
    return json({
      encrypted: true,
      algorithm: 'AES-256-GCM',
      iv: bytesToB64(iv),
      ciphertext: bytesToB64(ciphertext)
    }, status);
  } catch (e) {
    console.error('Encryption error:', e.message);
    return new Response(null, {
      status: 500,
      headers: { 'cache-control': 'no-store', 'access-control-allow-origin': '*' }
    });
  }
}

// Encrypt every non-admin response at the router boundary. Route handlers that
// already returned an AES envelope are passed through without double encryption.
async function encryptPlainResponse(response, env) {
  const contentType = response.headers.get('content-type') || '';
  const bodyText = await response.text();
  let payload;

  if (contentType.includes('application/json')) {
    try { payload = JSON.parse(bodyText); }
    catch { payload = { error: bodyText || 'Invalid JSON response' }; }
  } else {
    payload = { data: bodyText };
  }

  if (payload && typeof payload === 'object' && payload.encrypted === true) {
    return json(payload, response.status);
  }
  return encryptedResponse(payload, env, response.status);
}

// ── HMAC helpers ─────────────────────────────────────────────
async function hmacSign(secret, text) {
  const k = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(text));
  return bytesToB64(sig);
}

// ── Timing-safe admin password check ─────────────────────────
async function adminOk(req, env) {
  const configured = String(env.ADMIN_PASSWORD || '');
  const supplied = req.headers.get('x-admin-password') || '';
  if (!configured || !supplied) return false;

  // FIX: timing-safe comparison
  const a = new TextEncoder().encode(configured.padEnd(128));
  const b = new TextEncoder().encode(supplied.padEnd(128));
  const key = await crypto.subtle.importKey(
    'raw', new Uint8Array(32),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']
  );
  const [sigA, sigB] = await Promise.all([
    crypto.subtle.sign('HMAC', key, a),
    crypto.subtle.sign('HMAC', key, b),
  ]);
  const arrA = new Uint8Array(sigA), arrB = new Uint8Array(sigB);
  let diff = 0;
  for (let i = 0; i < arrA.length; i++) diff |= arrA[i] ^ arrB[i];
  return diff === 0 && configured === supplied;
}

// ── Auth helpers ──────────────────────────────────────────────
async function appAuth(req, env) {
  const token = (req.headers.get('authorization') || '')
    .replace(/^Bearer\s+/i, '').trim();
  if (!token) return null;
  return env.DB
    .prepare('SELECT * FROM app_sessions WHERE token=? AND expires_at>?')
    .bind(token, now())
    .first();
}

async function ensureLicense(env, code) {
  return env.DB
    .prepare('SELECT * FROM licenses WHERE code=? AND active=1 AND expires_at>?')
    .bind(code, now())
    .first();
}

async function dayStart() {
  const d = new Date();
  d.setUTCHours(0, 0, 0, 0);
  return Math.floor(d.getTime() / 1000);
}

// ── Admin HTML panel ──────────────────────────────────────────
const ADMIN_HTML = `<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>License Admin</title>
<style>
  body{font-family:system-ui;max-width:800px;margin:auto;padding:20px;background:#f8f9fa}
  h2{color:#1769e0}
  input,button{padding:10px;margin:4px 0;width:100%;box-sizing:border-box;border-radius:6px;border:1px solid #ccc}
  button{background:#1769e0;color:#fff;border:0;cursor:pointer;font-weight:600}
  button:hover{background:#0d47a1}
  pre{white-space:pre-wrap;background:#1e1e2e;color:#cdd6f4;padding:14px;border-radius:8px;font-size:13px}
  .card{background:#fff;border-radius:10px;padding:16px;margin:12px 0;box-shadow:0 1px 4px rgba(0,0,0,.1)}
  .err{color:red;font-weight:600}
  label{font-weight:600;font-size:13px;display:block;margin-top:8px}
</style></head>
<body>
<h2>🔑 License Admin Panel</h2>
<div class="card" id="login">
  <label>Admin Password</label>
  <input id="p" type="password" placeholder="Enter admin password">
  <button onclick="login()">Login</button>
  <p class="err" id="lerr"></p>
</div>
<div id="panel" hidden>
  <div class="card">
    <h3>Create License</h3>
    <label>License Code (leave blank to auto-generate)</label>
    <input id="code" placeholder="e.g. MYAPP-2024">
    <label>Days valid</label>
    <input id="days" type="number" value="30" min="1" max="3650">
    <label>Max devices</label>
    <input id="devices" type="number" value="1" min="1" max="100">
    <label>Daily request limit</label>
    <input id="daily" type="number" value="5" min="1" max="100">
    <button onclick="createLicense()">➕ Create License</button>
  </div>
  <div class="card">
    <button onclick="listLicenses()">🔄 Refresh License List</button>
    <pre id="out">Click refresh to load licenses...</pre>
  </div>
</div>
<script>
let pw = '';
const out = () => document.getElementById('out');
const h = () => ({ 'content-type': 'application/json', 'x-admin-password': pw });

async function login() {
  pw = document.getElementById('p').value;
  const r = await fetch('/api/admin/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-admin-password': pw },
    body: JSON.stringify({ password: pw })
  });
  const d = await r.json();
  if (r.ok) {
    document.getElementById('login').hidden = true;
    document.getElementById('panel').hidden = false;
    listLicenses();
  } else {
    document.getElementById('lerr').textContent = d.error || 'Login failed';
    pw = '';
  }
}

async function createLicense() {
  const body = {
    code: document.getElementById('code').value.trim() || undefined,
    days: +document.getElementById('days').value,
    maxDevices: +document.getElementById('devices').value,
    dailyLimit: +document.getElementById('daily').value,
  };
  const r = await fetch('/api/admin/licenses', {
    method: 'POST', headers: h(), body: JSON.stringify(body)
  });
  out().textContent = JSON.stringify(await r.json(), null, 2);
}

async function listLicenses() {
  const r = await fetch('/api/admin/licenses', { headers: { 'x-admin-password': pw } });
  const data = await r.json();
  out().textContent = JSON.stringify(data, null, 2);
}
</script></body></html>`;

// ══════════════════════════════════════════════════════════════
// ROUTE HANDLERS
// ══════════════════════════════════════════════════════════════

// POST /api/app/register
async function register(req, env) {
  let b;
  try { b = await req.json(); } catch { return json({ error: 'Invalid JSON' }, 400); }

  const code = String(b.licenseCode || '').trim();
  const deviceId = String(b.deviceId || '').trim();

  if (!code) return json({ error: 'licenseCode is required' }, 400);
  if (!deviceId) return json({ error: 'deviceId is required' }, 400);
  if (deviceId.length < 8 || deviceId.length > 128) {
    return json({ error: 'deviceId must be 8–128 characters' }, 400);
  }

  const lic = await ensureLicense(env, code);
  if (!lic) return json({ error: 'Invalid or expired license code' }, 403);

  // Check if device already registered
  let user = await env.DB
    .prepare('SELECT * FROM app_users WHERE license_id=? AND device_id=?')
    .bind(lic.id, deviceId)
    .first();

  if (!user) {
    // Check device limit
    const count = await env.DB
      .prepare('SELECT COUNT(*) AS n FROM app_users WHERE license_id=?')
      .bind(lic.id)
      .first();

    if (count.n >= lic.max_devices) {
      return json({
        error: 'Device limit reached',
        limit: lic.max_devices,
        registered: count.n
      }, 403);
    }

    const userId = randomId('USR');
    await env.DB
      .prepare('INSERT INTO app_users(user_id,license_id,license_code,device_id,cooldown_until,created_at) VALUES(?,?,?,?,0,?)')
      .bind(userId, lic.id, code, deviceId, now())
      .run();

    user = { user_id: userId };
  }

  // Create session token
  const token = randomId('APP');
  const expiresAt = now() + 60 * 60 * 24 * 30; // 30 days

  await env.DB
    .prepare('INSERT INTO app_sessions(token,user_id,expires_at,created_at) VALUES(?,?,?,?)')
    .bind(token, user.user_id, expiresAt, now())
    .run();

  return encryptedResponse({
    ok: true,
    userId: user.user_id,
    sessionToken: token,
    expiresAt,
  }, env);
}

// POST /api/request
async function createRequest(req, env, ctx) {
  const session = await appAuth(req, env);
  if (!session) return json({ error: 'Unauthorized' }, 401);

  let b;
  try { b = await req.json(); } catch {
    return encryptedResponse({ error: 'Invalid JSON' }, env, 400);
  }

  const link = String(b.shortLink || '').trim();
  if (!validUrl(link)) {
    return encryptedResponse({ error: 'Valid shortLink URL is required' }, env, 400);
  }

  // FIX: load user then use license_code (not license_id) to validate
  const user = await env.DB
    .prepare('SELECT * FROM app_users WHERE user_id=?')
    .bind(session.user_id)
    .first();

  if (!user) return encryptedResponse({ error: 'User not found' }, env, 404);

  // FIX: use license_code instead of license_id
  const lic = await ensureLicense(env, user.license_code);
  if (!lic) return encryptedResponse({ error: 'Your license has expired' }, env, 403);

  // Cooldown check
  if (user.cooldown_until > now()) {
    return encryptedResponse({
      error: 'Cooldown active',
      retryAfter: user.cooldown_until - now(),
      retryAt: user.cooldown_until,
    }, env, 429);
  }

  // Daily limit check
  const start = await dayStart();
  const count = await env.DB
    .prepare("SELECT COUNT(*) AS n FROM requests WHERE user_id=? AND created_at>=? AND status IN ('queued','processing','completed')")
    .bind(session.user_id, start)
    .first();

  if (count.n >= lic.daily_limit) {
    return encryptedResponse({
      error: 'Daily request limit reached',
      limit: lic.daily_limit,
      used: count.n,
    }, env, 429);
  }

  // Duplicate check
  const dup = await env.DB
    .prepare("SELECT request_id,status FROM requests WHERE user_id=? AND short_link=? AND status IN ('queued','processing')")
    .bind(session.user_id, link)
    .first();

  if (dup) {
    return encryptedResponse({
      error: 'This link is already in queue',
      requestId: dup.request_id,
      status: dup.status,
    }, env, 409);
  }

  // Reuse a definitive userbot result for this exact link instead of dispatching it again.
  // A NO_RESPONSE timeout/network failure is excluded, so a later retry remains possible.
  const cached = await env.DB
    .prepare("SELECT status,destination_url,error FROM requests WHERE short_link=? AND ((status='completed' AND destination_url IS NOT NULL) OR (status='failed' AND error NOT LIKE 'NO_RESPONSE:%')) ORDER BY completed_at DESC LIMIT 1")
    .bind(link)
    .first();

  if (cached && ((cached.status === 'completed' && validUrl(cached.destination_url)) || cached.status === 'failed')) {
    const id = randomId('REQ');
    const created = now();
    if (cached.status === 'completed') {
      await env.DB
        .prepare("INSERT INTO requests(request_id,user_id,short_link,status,destination_url,response_text,created_at,completed_at) VALUES(?,?,?,'completed',?,NULL,?,?)")
        .bind(id, session.user_id, link, cached.destination_url, created, created)
        .run();
    } else {
      await env.DB
        .prepare("INSERT INTO requests(request_id,user_id,short_link,status,error,created_at,completed_at) VALUES(?,?,?,'failed',?,?,?)")
        .bind(id, session.user_id, link, cached.error, created, created)
        .run();
    }

    return encryptedResponse({
      ok: true,
      requestId: id,
      status: cached.status,
      reused: true,
    }, env);
  }

  // Create request
  const id = randomId('REQ');
  await env.DB
    .prepare('INSERT INTO requests(request_id,user_id,short_link,status,created_at) VALUES(?,?,?,?,?)')
    .bind(id, session.user_id, link, 'queued', now())
    .run();

  // Fire-and-forget queue drain
  ctx.waitUntil(drainQueue(env));

  const position = await env.DB
    .prepare("SELECT COUNT(*) AS n FROM requests WHERE status='queued'")
    .first();

  return encryptedResponse({
    ok: true,
    requestId: id,
    status: 'queued',
    queuePosition: position.n,
  }, env);
}

// GET /api/status?requestId=...
async function getStatus(req, env) {
  const session = await appAuth(req, env);
  if (!session) return json({ error: 'Unauthorized' }, 401);

  const id = new URL(req.url).searchParams.get('requestId');
  if (!id) return encryptedResponse({ error: 'requestId query param required' }, env, 400);

  const r = await env.DB
    .prepare('SELECT request_id,status,short_link,destination_url,response_text,error,created_at,completed_at FROM requests WHERE request_id=? AND user_id=?')
    .bind(id, session.user_id)
    .first();

  if (!r) return encryptedResponse({ error: 'Request not found' }, env, 404);
  return encryptedResponse(r, env);
}

// GET /api/me — user info
async function getMe(req, env) {
  const session = await appAuth(req, env);
  if (!session) return json({ error: 'Unauthorized' }, 401);

  const user = await env.DB
    .prepare('SELECT user_id, license_code, device_id, cooldown_until, created_at FROM app_users WHERE user_id=?')
    .bind(session.user_id)
    .first();

  if (!user) return encryptedResponse({ error: 'User not found' }, env, 404);

  const lic = await ensureLicense(env, user.license_code);
  const start = await dayStart();
  const usage = await env.DB
    .prepare("SELECT COUNT(*) AS n FROM requests WHERE user_id=? AND created_at>=?")
    .bind(session.user_id, start)
    .first();

  return encryptedResponse({
    userId: user.user_id,
    licenseCode: user.license_code,
    deviceId: user.device_id,
    cooldownUntil: user.cooldown_until,
    licenseExpiresAt: lic ? lic.expires_at : null,
    licenseActive: !!lic,
    dailyLimit: lic ? lic.daily_limit : 0,
    usedToday: usage.n,
  }, env);
}

// POST /api/admin/login
async function adminLogin(req, env) {
  let b;
  try { b = await req.json(); } catch { return json({ error: 'Invalid JSON' }, 400); }

  const configured = String(env.ADMIN_PASSWORD || '');
  const supplied = req.headers.get('x-admin-password') || String(b.password || '');

  if (!configured || supplied !== configured) {
    return json({ error: 'Invalid password' }, 401);
  }
  return json({ ok: true });
}

// GET|POST /api/admin/licenses
async function licenses(req, env) {
  if (!(await adminOk(req, env))) return json({ error: 'Unauthorized' }, 401);

  if (req.method === 'GET') {
    const r = await env.DB
      .prepare('SELECT id,code,active,expires_at,max_devices,daily_limit,created_at FROM licenses ORDER BY id DESC')
      .all();
    return json({ ok: true, count: r.results.length, licenses: r.results });
  }

  // POST — create license
  let b;
  try { b = await req.json(); } catch { return json({ error: 'Invalid JSON' }, 400); }

  const code = String(b.code || '').trim() || randomId('LIC');
  const days = Math.max(1, Math.min(3650, Number(b.days || 30)));
  const maxDevices = Math.max(1, Math.min(100, Number(b.maxDevices || 1)));
  const dailyLimit = Math.max(1, Math.min(100, Number(b.dailyLimit || 5)));
  const exp = now() + days * 86400;

  // FIX: catch duplicate code error
  try {
    await env.DB
      .prepare('INSERT INTO licenses(code,active,expires_at,max_devices,daily_limit,created_at) VALUES(?,1,?,?,?,?)')
      .bind(code, exp, maxDevices, dailyLimit, now())
      .run();
  } catch (e) {
    if (String(e.message).includes('UNIQUE')) {
      return json({ error: 'License code already exists', code }, 409);
    }
    throw e;
  }

  return json({
    ok: true,
    code,
    expiresAt: exp,
    expiresDate: new Date(exp * 1000).toISOString(),
    maxDevices,
    dailyLimit,
  });
}

// PATCH /api/admin/licenses/:code — disable/enable/extend
async function updateLicense(req, env) {
  if (!(await adminOk(req, env))) return json({ error: 'Unauthorized' }, 401);

  const code = new URL(req.url).pathname.split('/').pop();
  let b;
  try { b = await req.json(); } catch { return json({ error: 'Invalid JSON' }, 400); }

  const lic = await env.DB
    .prepare('SELECT * FROM licenses WHERE code=?').bind(code).first();
  if (!lic) return json({ error: 'License not found' }, 404);

  const updates = [];
  const vals = [];

  if (typeof b.active === 'number') { updates.push('active=?'); vals.push(b.active ? 1 : 0); }
  if (b.days) {
    const newExp = now() + Math.max(1, Math.min(3650, Number(b.days))) * 86400;
    updates.push('expires_at=?'); vals.push(newExp);
  }
  if (b.maxDevices) { updates.push('max_devices=?'); vals.push(Math.max(1, Number(b.maxDevices))); }
  if (b.dailyLimit) { updates.push('daily_limit=?'); vals.push(Math.max(1, Number(b.dailyLimit))); }

  if (!updates.length) return json({ error: 'Nothing to update' }, 400);
  vals.push(code);

  await env.DB
    .prepare(`UPDATE licenses SET ${updates.join(',')} WHERE code=?`)
    .bind(...vals)
    .run();

  const updated = await env.DB
    .prepare('SELECT * FROM licenses WHERE code=?').bind(code).first();
  return json({ ok: true, license: updated });
}

// GET /api/admin/stats
async function adminStats(req, env) {
  if (!(await adminOk(req, env))) return json({ error: 'Unauthorized' }, 401);

  const [licCount, userCount, reqCount, queueCount] = await Promise.all([
    env.DB.prepare('SELECT COUNT(*) AS n FROM licenses WHERE active=1').first(),
    env.DB.prepare('SELECT COUNT(*) AS n FROM app_users').first(),
    env.DB.prepare('SELECT COUNT(*) AS n FROM requests').first(),
    env.DB.prepare("SELECT COUNT(*) AS n FROM requests WHERE status='queued'").first(),
  ]);

  return json({
    activeLicenses: licCount.n,
    totalUsers: userCount.n,
    totalRequests: reqCount.n,
    queuedNow: queueCount.n,
  });
}

// ── Queue drain ───────────────────────────────────────────────
async function userbotUrl(env) {
  return String(env.USERBOT_URL || '').replace(/\/$/, '');
}

async function railwayDispatch(env, job) {
  const base = await userbotUrl(env);
  if (!base) throw new Error('USERBOT_URL not configured');

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 60_000);
  let res, out;

  try {
    res = await fetch(`${base}/job`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-service-key': env.RAILWAY_SERVICE_KEY || '',
        'x-request-id': job.request_id,
      },
      body: JSON.stringify({
        requestId: job.request_id,
        shortLink: job.short_link,
      }),
      signal: controller.signal,
    });
    try { out = await res.json(); } catch { out = null; }
  } catch (e) {
    if (controller.signal.aborted) {
      throw new Error('NO_RESPONSE: Userbot did not respond within 60 seconds');
    }
    throw new Error(`NO_RESPONSE: Userbot request failed: ${String(e.message || e)}`);
  } finally {
    clearTimeout(timeout);
  }

  if (!res.ok || !out || typeof out !== 'object' || out.status === 'timeout' || out.status === 'failed') {
    const reason = !res.ok
      ? `Userbot HTTP error (${res.status})`
      : out
        ? 'Userbot reported an error'
        : 'Userbot returned an invalid response';
    throw new Error(`BOT_RESPONSE: ${reason}`);
  }

  // Reject a response explicitly tagged for a different request.
  const responseRequestId = out.requestId || out.request_id;
  if (responseRequestId && responseRequestId !== job.request_id) {
    throw new Error('BOT_RESPONSE: Userbot response requestId does not match the queued request');
  }

  // A successful HTTP response is not a successful job unless it contains a
  // valid destination URL. Do not pass through/store other userbot metadata.
  const destinationUrl = String(out.destinationUrl || out.destination_url || '').trim();
  if (!validUrl(destinationUrl)) {
    throw new Error('BOT_RESPONSE: Userbot did not return a valid destination URL');
  }

  return { destinationUrl };
}

async function drainQueue(env) {
  const owner = randomId('LOCK');
  const lease = now() + 120;

  const lock = await env.DB
    .prepare("UPDATE queue_lock SET owner=?,lease_until=? WHERE lock_name='global' AND lease_until<?")
    .bind(owner, lease, now())
    .run();

  if (!lock.meta?.changes) return; // Another queue runner holds the lock

  // Keep the global lease alive while waiting for a potentially slow userbot response.
  // Without this heartbeat, a job taking longer than 120 seconds could let another
  // Worker acquire the lock and dispatch a second job before the first one resolves.
  let lockLost = false;
  const heartbeat = setInterval(async () => {
    try {
      const renewed = await env.DB
        .prepare("UPDATE queue_lock SET lease_until=? WHERE lock_name='global' AND owner=?")
        .bind(now() + 120, owner)
        .run();
      if (!renewed.meta?.changes) lockLost = true;
    } catch (e) {
      lockLost = true;
      console.error('Queue lock heartbeat failed:', e.message);
    }
  }, 30_000);

  try {
    while (!lockLost) {
      // Renew and verify ownership before selecting/dispatching each job.
      const renewed = await env.DB
        .prepare("UPDATE queue_lock SET lease_until=? WHERE lock_name='global' AND owner=?")
        .bind(now() + 120, owner)
        .run();
      if (!renewed.meta?.changes) {
        lockLost = true;
        break;
      }

      // A crashed runner may leave a processing row behind. Apply the same
      // 60-second limit, then fail it before advancing to the next queued job.
      let inFlight = await env.DB
        .prepare("SELECT request_id,started_at FROM requests WHERE status='processing' LIMIT 1")
        .first();
      while (inFlight && !lockLost) {
        if (now() - Number(inFlight.started_at || now()) < 60) {
          await new Promise(resolve => setTimeout(resolve, 2_000));
          inFlight = await env.DB
            .prepare("SELECT request_id,started_at FROM requests WHERE status='processing' LIMIT 1")
            .first();
          continue;
        }
        await env.DB
          .prepare("UPDATE requests SET status='failed',error=?,completed_at=? WHERE request_id=? AND status='processing'")
          .bind('NO_RESPONSE: Userbot did not respond within 60 seconds', now(), inFlight.request_id)
          .run();
        console.error('Timed out stale processing request:', inFlight.request_id);
        inFlight = null;
      }
      if (lockLost) break;

      const job = await env.DB
        .prepare("SELECT * FROM requests WHERE status='queued' ORDER BY created_at,request_id LIMIT 1")
        .first();

      if (!job) break;

      // Do not send a link again if another queued request already received a
      // definitive bot response while this request was waiting in the queue.
      const cached = await env.DB
        .prepare("SELECT status,destination_url,error FROM requests WHERE short_link=? AND ((status='completed' AND destination_url IS NOT NULL) OR (status='failed' AND error NOT LIKE 'NO_RESPONSE:%')) ORDER BY completed_at DESC LIMIT 1")
        .bind(job.short_link)
        .first();
      if (cached && ((cached.status === 'completed' && validUrl(cached.destination_url)) || cached.status === 'failed')) {
        if (cached.status === 'completed') {
          await env.DB
            .prepare("UPDATE requests SET status='completed',destination_url=?,response_text=NULL,completed_at=? WHERE request_id=? AND status='queued'")
            .bind(cached.destination_url, now(), job.request_id)
            .run();
        } else {
          await env.DB
            .prepare("UPDATE requests SET status='failed',error=?,completed_at=? WHERE request_id=? AND status='queued'")
            .bind(cached.error, now(), job.request_id)
            .run();
        }
        continue;
      }

      // A queued link is sent only while its owner has a live app session.
      const activeSession = await env.DB
        .prepare('SELECT token FROM app_sessions WHERE user_id=? AND expires_at>? LIMIT 1')
        .bind(job.user_id, now())
        .first();
      if (!activeSession) {
        await env.DB
          .prepare("UPDATE requests SET status='failed',error=?,completed_at=? WHERE request_id=? AND status='queued'")
          .bind('NO_RESPONSE: User session expired before this request was processed; please sign in again', now(), job.request_id)
          .run();
        continue;
      }

      const claimed = await env.DB
        .prepare("UPDATE requests SET status='processing',started_at=? WHERE request_id=? AND status='queued'")
        .bind(now(), job.request_id)
        .run();

      if (!claimed.meta?.changes) continue;

      try {
        // Await the userbot's final HTTP response before allowing the next job.
        const out = await railwayDispatch(env, job);

        await env.DB.batch([
          env.DB
            .prepare("UPDATE requests SET status='completed',destination_url=?,response_text=?,completed_at=? WHERE request_id=?")
            .bind(out.destinationUrl, null, now(), job.request_id),
          env.DB
            .prepare('UPDATE app_users SET cooldown_until=? WHERE user_id=?')
            .bind(now() + 300, job.user_id),
        ]);
      } catch (e) {
        const errMsg = String(e.message || 'Unknown error').slice(0, 500);
        await env.DB
          .prepare("UPDATE requests SET status='failed',error=?,completed_at=? WHERE request_id=?")
          .bind(errMsg, now(), job.request_id)
          .run();
        console.error('Job failed:', job.request_id, errMsg);
      }
    }
  } finally {
    clearInterval(heartbeat);
    await env.DB
      .prepare("UPDATE queue_lock SET owner=NULL,lease_until=0 WHERE lock_name='global' AND owner=?")
      .bind(owner)
      .run();
  }
}

// ── Scheduled health check ────────────────────────────────────
async function scheduledHealthCheck(env) {
  const base = await userbotUrl(env);
  let code = 0, body = '', ok = false, error = null;

  try {
    if (!base) throw new Error('USERBOT_URL is not configured');
    const res = await fetch(`${base}/health`, { method: 'GET' });
    code = res.status;
    body = (await res.text()).slice(0, 2000);
    ok = res.ok;
  } catch (e) {
    error = String(e.message || e);
  }

  console.log(JSON.stringify({
    type: 'userbot_health_check', ok,
    statusCode: code, endpoint: `${base}/health`,
    body, error, checkedAt: new Date().toISOString(),
  }));
}

// ══════════════════════════════════════════════════════════════
// MAIN ROUTER
// ══════════════════════════════════════════════════════════════
export default {
  async fetch(req, env, ctx) {
    const u = new URL(req.url);
    const m = req.method;
    const isAdminPath = u.pathname === '/admin' || u.pathname.startsWith('/admin/') ||
      u.pathname === '/api/admin' || u.pathname.startsWith('/api/admin/');

    // CORS preflight
    if (m === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'access-control-allow-origin': '*',
          'access-control-allow-methods': 'GET,POST,PATCH,OPTIONS',
          'access-control-allow-headers': 'authorization,content-type,x-admin-password',
          'access-control-max-age': '86400',
        }
      });
    }

    try {
      let response;

      // Public
      if (m === 'GET'  && u.pathname === '/')
        response = json({ status: 'API online', version: '2.0' });
      else if (m === 'GET'  && u.pathname === '/admin')
        response = new Response(ADMIN_HTML, { headers: { 'content-type': 'text/html;charset=utf-8' } });

      // App endpoints
      else if (m === 'POST' && u.pathname === '/api/app/register') response = await register(req, env);
      else if (m === 'POST' && u.pathname === '/api/request')     response = await createRequest(req, env, ctx);
      else if (m === 'GET'  && u.pathname === '/api/status')      response = await getStatus(req, env);
      else if (m === 'GET'  && u.pathname === '/api/me')          response = await getMe(req, env);

      // Admin endpoints
      else if (m === 'POST' && u.pathname === '/api/admin/login')    response = await adminLogin(req, env);
      else if (m === 'GET'  && u.pathname === '/api/admin/licenses') response = await licenses(req, env);
      else if (m === 'POST' && u.pathname === '/api/admin/licenses') response = await licenses(req, env);
      else if (m === 'GET'  && u.pathname === '/api/admin/stats')    response = await adminStats(req, env);

      // PATCH /api/admin/licenses/:code
      else if (m === 'PATCH' && u.pathname.startsWith('/api/admin/licenses/')) response = await updateLicense(req, env);
      else response = json({ error: 'Not found' }, 404);

      return isAdminPath ? response : await encryptPlainResponse(response, env);

    } catch (e) {
      console.error('Unhandled error:', e.message, e.stack);
      const payload = { error: e.message || 'Internal server error' };
      return isAdminPath ? json(payload, 500) : encryptedResponse(payload, env, 500);
    }
  },

  async scheduled(controller, env, ctx) {
    ctx.waitUntil(scheduledHealthCheck(env));
  }
};
