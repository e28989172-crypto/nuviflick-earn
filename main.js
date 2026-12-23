/**
 * NUVIFLICK EARN API & WEB PLATFORM — Cloudflare Workers + D1 (v5.0.3 ULTRA PRO)
 *
 * Schema compatibility:
 * - Preserves all existing 15 legacy application tables untouched (no DROP/ALTER/RECREATE).
 * - Creates only missing v4.6.8 & v5.0 additive support tables with CREATE TABLE IF NOT EXISTS.
 *
 * Served Routes:
 * - /               : Responsive Mobile-First User Dashboard (HTML)
 * - /admin          : Role-Based Admin Panel (HTML; APIs strictly gated server-side)
 * - /unlock.html    : Server-timed 3-step Short Link Unlock UI (HTML)
 * - /expired        : Expired/Disabled Link Page (HTML)
 * - /api/*          : Full REST API (Auth, Wallet, Ads, Telegram, Missions, Spin, Referrals, Withdrawals, Links, Admin)
 *
 * Exports:
 * - default { fetch }
 * - RateLimitDO (Cloudflare Durable Object for distributed rate limiting)
 */

const VERSION = "5.0.3";
const DEFAULT_ADMIN_EMAIL = "yashkaranjashan0@gmail.com";
const IST = "Asia/Kolkata";
const DAY = 86400;
const MAX_BODY = 50000;
const MAX_CALLBACK_BODY = 10000;
const HARD_DAILY_CAP = 10000;
const THEME_VALUES = [
  "gold",
  "royal-purple",
  "rain",
  "snow",
  "fire",
  "pure-black",
  "cyber-neon",
];

const CAPPED_REWARD_TYPES = [
  "login_reward",
  "spin_reward",
  "mission_reward",
  "referral",
  "ad_reward",
  "telegram_reward",
];
const CAPPED_TYPES_SQL = CAPPED_REWARD_TYPES.map((t) => `'${t}'`).join(",");
const TELEGRAM_LINK_CODE_TTL_DEFAULT = 600; // 10 minutes
// Daily Coin Cap Policy:
// - Repeatable earning sources in CAPPED_REWARD_TYPES share a strict 10,000 coins / IST day atomic cap.
// - One-time signup_bonus (default 100 coins, unique reference_id signup:{user_id}) is EXCLUDED from the daily cap.
// - Manual super-admin admin_adjustment entries are EXCLUDED for corrections/support adjustments.

function telegramLinkCodeTtl(env) {
  const n = Number(env?.TELEGRAM_LINK_CODE_TTL_SECONDS);
  if (!Number.isFinite(n)) return TELEGRAM_LINK_CODE_TTL_DEFAULT;
  return Math.min(1800, Math.max(60, Math.floor(n)));
}

const DEFAULTS = {
  theme: "gold",
  theme_effect: "auto",
theme_intensity: "subtle",
  signup_bonus: 100,
  referral_enabled: true,
  referral_reward: 20,
  referral_daily_limit: 20,
  daily_earning_cap: 10000,
  daily_redemption_cap: 10000,
  daily_spin_limit: 2,
  spin_wheel_enabled: true,
  guest_daily_limit: 20,
  logged_daily_limit: 100,
  coins_per_rupee: 50, // 1,000 coins = ₹20
  minimum_withdrawal: 1000,
  maximum_withdrawal: 10000,
  payment_methods: ["UPI", "PayPal", "Google Play Code"],
  login_reward_enabled: false,
  login_reward_amount: 0,
  unlock_step_seconds: 12,
  unlock_step_2_seconds: 6,
unlock_step_3_seconds: 9,
  ad_reward_enabled: false,
};

const ROLE_PERMISSIONS = {
  super_admin: ["*"],
  moderator: ["dashboard", "users", "missions", "telegram", "referrals", "logs"],
  finance_admin: ["dashboard", "users", "withdrawals", "settings:read", "logs"],
  viewer: ["dashboard", "logs"],
};

// ---------------------------------------------------------------------------
// Core Utilities & Security Helpers
// ---------------------------------------------------------------------------
const now = () => Math.floor(Date.now() / 1000);
const enc = (s) => new TextEncoder().encode(String(s));
const clean = (v, n = 500) => (typeof v === "string" ? v.trim().slice(0, n) : "");

const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "x-frame-options": "DENY",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
};

const HTML_HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "x-frame-options": "DENY",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "content-security-policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' https: data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'",
};

function randomHex(n = 32) {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return [...a].map((x) => x.toString(16).padStart(2, "0")).join("");
}

function secureRandomFloat() {
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return a[0] / 4294967296;
}

function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function sha256(s) {
  const b = await crypto.subtle.digest("SHA-256", enc(s));
  return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc(message));
  return [...new Uint8Array(sig)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

async function verifySignedHeader(req, headerName, secret, raw) {
  if (!secret || String(secret).trim().length < 8) return false;
  const supplied = (req.headers.get(headerName) || "").replace(/^sha256=/i, "").toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(supplied)) return false;
  return constantTimeEqual(await hmacHex(secret, raw), supplied);
}

async function passwordHash(password) {
  const salt = randomHex(16);
  const iterations = 210000;
  const key = await crypto.subtle.importKey("raw", enc(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: Uint8Array.from(salt.match(/../g), (x) => parseInt(x, 16)),
      iterations,
      hash: "SHA-256",
    },
    key,
    256
  );
  const digest = [...new Uint8Array(bits)].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `pbkdf2$${iterations}$${salt}$${digest}`;
}

async function verifyPassword(password, stored) {
  try {
    const [scheme, it, salt, want] = String(stored || "").split("$");
    const iterations = Number(it);
    if (
      scheme !== "pbkdf2" ||
      !Number.isSafeInteger(iterations) ||
      iterations < 100000 ||
      iterations > 500000 ||
      !/^[a-f0-9]{32}$/.test(salt) ||
      !/^[a-f0-9]{64}$/.test(want)
    ) {
      return false;
    }
    const key = await crypto.subtle.importKey("raw", enc(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: Uint8Array.from(salt.match(/../g), (x) => parseInt(x, 16)),
        iterations,
        hash: "SHA-256",
      },
      key,
      256
    );
    const got = [...new Uint8Array(bits)].map((x) => x.toString(16).padStart(2, "0")).join("");
    return constantTimeEqual(got, want);
  } catch {
    return false;
  }
}

// AES-GCM payment encryption with key rotation (enc:v2 + backward-compat enc:v1)
async function encryptPaymentDetails(plaintext, secret, keyId = "primary") {
  if (!secret || String(secret).trim().length < 16) {
    throw new Error("PAYMENT_ENCRYPTION_KEY_MISSING");
  }
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const keyMaterial = await crypto.subtle.digest("SHA-256", enc(secret));
  const key = await crypto.subtle.importKey("raw", keyMaterial, { name: "AES-GCM" }, false, ["encrypt"]);
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc(plaintext));
  const b64Iv = btoa(String.fromCharCode(...iv));
  const b64Data = btoa(String.fromCharCode(...new Uint8Array(cipher)));
  return `enc:v2:${keyId}:${b64Iv}:${b64Data}`;
}

async function decryptPaymentDetails(stored, secret, previousSecret = null) {
  if (!stored) return stored;
  const s = String(stored);
  const isV2 = s.startsWith("enc:v2:");
  const isV1 = s.startsWith("enc:v1:");
  if (!isV2 && !isV1) return stored;

  const candidates = [secret, previousSecret].filter((k) => k && String(k).trim().length >= 16);
  if (!candidates.length) return "[ENCRYPTED]";

  const parts = s.split(":");
  const b64Iv = isV2 ? parts[3] : parts[2];
  const b64Data = isV2 ? parts[4] : parts[3];
  if (!b64Iv || !b64Data) return "[DECRYPTION_FAILED]";

  const iv = Uint8Array.from(atob(b64Iv), (c) => c.charCodeAt(0));
  const data = Uint8Array.from(atob(b64Data), (c) => c.charCodeAt(0));

  for (const candidate of candidates) {
    try {
      const keyMaterial = await crypto.subtle.digest("SHA-256", enc(candidate));
      const key = await crypto.subtle.importKey("raw", keyMaterial, { name: "AES-GCM" }, false, ["decrypt"]);
      const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, data);
      return new TextDecoder().decode(plain);
    } catch {
      // Try previous key
    }
  }
  return "[DECRYPTION_FAILED]";
}

function maskPaymentDetails(stored) {
  if (!stored) return "••••";
  const s = String(stored);
  if (s.startsWith("enc:v2:") || s.startsWith("enc:v1:")) return "•••• (encrypted)";
  return s.length <= 4 ? "••••" : `••••${s.slice(-4)}`;
}

function isEncryptedPayment(stored) {
  if (!stored) return false;
  const s = String(stored);
  return s.startsWith("enc:v2:") || s.startsWith("enc:v1:");
}

function parseDateInput(value) {
  if (value === null || value === undefined || value === "") return null;
  if (typeof value === "number" || /^\d+$/.test(String(value).trim())) {
    const n = Number(value);
    if (!Number.isSafeInteger(n) || n <= 0) return NaN;
    return n > 1e12 ? Math.floor(n / 1000) : n;
  }
  const parsed = Date.parse(String(value).trim());
  if (Number.isNaN(parsed)) return NaN;
  return Math.floor(parsed / 1000);
}

function isLikelyBot(req) {
  const ua = (req.headers.get("User-Agent") || "").toLowerCase();
  if (!ua || ua.length < 10) return true;
  return /bot|crawl|spider|slurp|curl|wget|python-requests|httpclient|headless|phantom|selenium|puppeteer/.test(ua);
}

function normalizeCap(raw, fallback = HARD_DAILY_CAP) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(HARD_DAILY_CAP, Math.max(0, Math.floor(n)));
}

function tzName(env) {
  return env?.APP_TIMEZONE || IST;
}

function istDay(t = now(), timeZone = IST) {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).formatToParts(new Date(t * 1000));
  const y = parts.find((p) => p.type === "year")?.value;
  const m = parts.find((p) => p.type === "month")?.value;
  const d = parts.find((p) => p.type === "day")?.value;
  return `${y}-${m}-${d}`;
}

function istStart(day = istDay()) {
  return Math.floor(new Date(`${day}T00:00:00+05:30`).getTime() / 1000);
}

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: { ...JSON_HEADERS, ...headers } });
}
const ok = (data = {}, status = 200, headers = {}) => json({ ok: true, ...data }, status, headers);
const fail = (code, message, status = 400, headers = {}) =>
  json({ ok: false, error: { code, message } }, status, headers);

function htmlRes(html, status = 200) {
  return new Response(html, { status, headers: HTML_HEADERS });
}

function cookie(req, name) {
  const raw = req.headers.get("Cookie") || "";
  const m = raw.match(new RegExp(`(?:^|;\\s*)${name}=([^;]*)`));
  try {
    return m ? decodeURIComponent(m[1]) : "";
  } catch {
    return "";
  }
}

function cookieAttrs(env, httpOnly = true) {
  const sameSite = clean(env?.COOKIE_SAMESITE || "None", 10);
  const validSS = ["Strict", "Lax", "None"].includes(sameSite) ? sameSite : "None";
  return `${httpOnly ? "HttpOnly; " : ""}SameSite=${validSS}; Secure`;
}

function setCookie(name, value, maxAge, httpOnly = true, env = null) {
  return `${name}=${encodeURIComponent(value)}; Path=/; ${cookieAttrs(env, httpOnly)}; Max-Age=${maxAge}`;
}

function clearCookie(name, httpOnly = true, env = null) {
  return `${name}=; Path=/; ${cookieAttrs(env, httpOnly)}; Max-Age=0`;
}

function origins(env) {
  return (env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
}

function adminEmails(env) {
  const raw = env.ADMIN_EMAILS || DEFAULT_ADMIN_EMAIL;
  return raw
    .split(",")
    .map((x) => x.trim().toLowerCase())
    .filter(Boolean);
}

function isAdminEmail(email, env) {
  return adminEmails(env).includes((email || "").toLowerCase());
}

function cors(req, env) {
  const o = req.headers.get("Origin");
  const h = { Vary: "Origin" };
  if (o && origins(env).includes(o)) {
    h["Access-Control-Allow-Origin"] = o;
    h["Access-Control-Allow-Credentials"] = "true";
    h["Access-Control-Allow-Methods"] = "GET,POST,PUT,PATCH,DELETE,OPTIONS";
    h["Access-Control-Allow-Headers"] = "Content-Type,X-CSRF-Token,Idempotency-Key";
  }
  return h;
}

function wrap(res, req, env, requestId = "") {
  const h = new Headers(res.headers);
  for (const [k, v] of Object.entries(cors(req, env))) h.set(k, v);
  if (requestId) h.set("x-request-id", requestId);
  return new Response(res.body, { status: res.status, headers: h });
}

class InputError extends Error {}

async function body(req) {
  const ct = (req.headers.get("content-type") || "").toLowerCase();
  if (!ct.includes("application/json")) {
    throw new InputError("Content-Type must be application/json.");
  }
  const raw = await req.text();
  if (raw.length > MAX_BODY) {
    throw new InputError("Request body exceeds 50 KB.");
  }
  try {
    const x = JSON.parse(raw || "{}");
    if (!x || typeof x !== "object" || Array.isArray(x)) throw 0;
    return x;
  } catch {
    throw new InputError("Invalid JSON body.");
  }
}

function safeUrl(value) {
  try {
    const u = new URL(value);
    if (!["http:", "https:"].includes(u.protocol) || u.username || u.password) return null;
    const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (
      h.includes(":") ||
      h === "localhost" ||
      h.endsWith(".localhost") ||
      h.endsWith(".local") ||
      h.endsWith(".internal") ||
      h.endsWith(".test") ||
      h.endsWith(".example") ||
      h.endsWith(".invalid")
    ) {
      return null;
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
      const a = h.split(".").map(Number);
      if (
        a.some((x) => x > 255) ||
        a[0] === 10 ||
        a[0] === 127 ||
        a[0] === 0 ||
        (a[0] === 169 && a[1] === 254) ||
        (a[0] === 192 && a[1] === 168) ||
        (a[0] === 172 && a[1] >= 16 && a[1] <= 31) ||
        (a[0] === 100 && a[1] >= 64 && a[1] <= 127) ||
        (a[0] === 198 && (a[1] === 18 || a[1] === 19)) ||
        a[0] >= 224
      ) {
        return null;
      }
    }
    return u.toString();
  } catch {
    return null;
  }
}

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// ---------------------------------------------------------------------------
// Distributed Rate Limiting (Durable Object -> D1 -> Fail-Closed/Isolate)
// ---------------------------------------------------------------------------
async function ensureRateLimitTable(db) {
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS rate_limits (
        rl_key TEXT PRIMARY KEY,
        hits INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      )`
    )
    .run();
}

const RATE_BUCKETS = new Map();
function localRateLimit(key, limit = 120, seconds = 60) {
  const bucket = Math.floor(now() / seconds);
  const k = `${key}:${bucket}`;
  const n = (RATE_BUCKETS.get(k) || 0) + 1;
  RATE_BUCKETS.set(k, n);
  if (RATE_BUCKETS.size > 4000) {
    for (const old of RATE_BUCKETS.keys()) {
      if (!old.endsWith(`:${bucket}`)) RATE_BUCKETS.delete(old);
    }
  }
  return {
    allowed: n <= limit,
    remaining: Math.max(0, limit - n),
    resetIn: seconds - (now() % seconds),
  };
}

async function globalRateLimit(env, key, limit = 120, seconds = 60) {
  const bucket = Math.floor(now() / seconds);
  const k = `${key}:${bucket}`;
  const resetIn = seconds - (now() % seconds);

  if (env.RATE_LIMITER && typeof env.RATE_LIMITER.idFromName === "function") {
    try {
      const id = env.RATE_LIMITER.idFromName(key);
      const stub = env.RATE_LIMITER.get(id);
      const resp = await stub.fetch("https://rl.internal/check", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ key, limit, seconds }),
      });
      if (resp.ok || resp.status === 429) {
        try {
          const data = await resp.json();
          return {
            ...data,
            allowed: resp.status === 429 ? false : Boolean(data?.allowed),
            status: resp.status,
          };
        } catch {
          return { allowed: false, remaining: 0, resetIn, scope: "global-do", status: 429 };
        }
      }
    } catch {
      // Fallback to D1
    }
  }

  if (env.DB) {
    try {
      await ensureRateLimitTable(env.DB);
      const exp = (bucket + 1) * seconds + 5;
      const row = await env.DB
        .prepare(
          `INSERT INTO rate_limits(rl_key, hits, expires_at) VALUES(?, 1, ?)
           ON CONFLICT(rl_key) DO UPDATE SET hits = hits + 1
           RETURNING hits`
        )
        .bind(k, exp)
        .first();
      const n = Number(row?.hits || 1);
      if (Math.random() < 0.02) {
        env.DB.prepare("DELETE FROM rate_limits WHERE expires_at <= ?").bind(now()).run().catch(() => {});
      }
      return {
        allowed: n <= limit,
        remaining: Math.max(0, limit - n),
        resetIn,
        scope: "global-d1",
      };
    } catch {
      // Fall through to fail-closed check
    }
  }

  const failClosed = String(env.RATE_LIMIT_FAIL_CLOSED ?? "true").toLowerCase() !== "false";
  if (failClosed) {
    return {
      allowed: false,
      remaining: 0,
      resetIn,
      scope: "fail-closed",
      error: "RATE_LIMITER_UNAVAILABLE",
      status: 503,
    };
  }
  return { ...localRateLimit(key, limit, seconds), scope: "isolate" };
}

// ---------------------------------------------------------------------------
// Lazy Additive Table Creation (never modifies existing 15 legacy tables)
// ---------------------------------------------------------------------------
async function ensureOAuthTable(db) {
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS oauth_states (
        state TEXT PRIMARY KEY,
        nonce TEXT NOT NULL,
        referral_code TEXT,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      )`
    )
    .run();
}

async function ensureAdTables(db) {
  await db.batch([
    db.prepare(
      `CREATE TABLE IF NOT EXISTS ad_slots (
        slot_key TEXT PRIMARY KEY,
        network TEXT NOT NULL DEFAULT '',
        ad_code TEXT NOT NULL DEFAULT '',
        placement TEXT NOT NULL DEFAULT '',
        device TEXT NOT NULL DEFAULT 'all',
        status TEXT NOT NULL DEFAULT 'active',
        frequency INTEGER NOT NULL DEFAULT 0,
        reward_coins INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL DEFAULT 0
      )`
    ),
    db.prepare(
      `CREATE TABLE IF NOT EXISTS ad_slot_meta (
        slot_key TEXT PRIMARY KEY,
        ad_type TEXT NOT NULL DEFAULT 'normal' CHECK (ad_type IN ('normal', 'rewarded')),
        daily_limit INTEGER NOT NULL DEFAULT 0,
        title TEXT NOT NULL DEFAULT '',
        updated_at INTEGER NOT NULL DEFAULT 0
      )`
    ),
    db.prepare(
      `CREATE TABLE IF NOT EXISTS ad_reward_events (
        event_id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        slot_key TEXT NOT NULL,
        reward_coins INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        created_at INTEGER NOT NULL
      )`
    ),
    db.prepare(
      `CREATE TABLE IF NOT EXISTS ad_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        slot_key TEXT NOT NULL,
        event_type TEXT NOT NULL,
        user_id INTEGER,
        created_at INTEGER NOT NULL
      )`
    ),
  ]);
}

async function ensureMissionEventTable(db) {
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS mission_verification_events (
        event_id TEXT PRIMARY KEY,
        claim_id INTEGER NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )`
    )
    .run();
}

async function ensureTelegramTables(db) {
  await db.batch([
    db.prepare(
      `CREATE TABLE IF NOT EXISTS telegram_channels (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        channel_id TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL,
        username TEXT NOT NULL DEFAULT '',
        invite_url TEXT NOT NULL DEFAULT '',
        reward_coins INTEGER NOT NULL DEFAULT 0 CHECK (reward_coins >= 0),
        is_required INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
        sort_order INTEGER NOT NULL DEFAULT 0,
        bot_can_check INTEGER NOT NULL DEFAULT 0,
        last_bot_check_at INTEGER,
        last_error TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      )`
    ),
    db.prepare(
      `CREATE TABLE IF NOT EXISTS telegram_user_links (
        user_id INTEGER PRIMARY KEY,
        telegram_user_id TEXT NOT NULL UNIQUE,
        telegram_username TEXT NOT NULL DEFAULT '',
        verified_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      )`
    ),
    db.prepare(
      `CREATE TABLE IF NOT EXISTS telegram_memberships (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        channel_id TEXT NOT NULL,
        telegram_user_id TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'unknown',
        last_checked_at INTEGER NOT NULL,
        rewarded_at INTEGER,
        reward_coins INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        UNIQUE(user_id, channel_id)
      )`
    ),
    db.prepare(
      `CREATE TABLE IF NOT EXISTS telegram_verification_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        channel_id TEXT NOT NULL DEFAULT '',
        telegram_user_id TEXT NOT NULL DEFAULT '',
        action TEXT NOT NULL,
        result_status TEXT NOT NULL DEFAULT '',
        verified INTEGER NOT NULL DEFAULT 0,
        error_message TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
      )`
    ),
    db.prepare(
      `CREATE TABLE IF NOT EXISTS telegram_link_codes (
        code_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at INTEGER,
        used_by_telegram_id TEXT,
        revoked_at INTEGER,
        created_at INTEGER NOT NULL
      )`
    ),
    db.prepare("CREATE INDEX IF NOT EXISTS idx_tg_link_codes_user ON telegram_link_codes(user_id, created_at)"),
    db.prepare("CREATE INDEX IF NOT EXISTS idx_tg_link_codes_expires ON telegram_link_codes(expires_at)"),
  ]);
}

async function ensureWithdrawalAuditTable(db) {
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS withdrawal_audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        withdrawal_id INTEGER NOT NULL,
        actor_id TEXT NOT NULL,
        from_status TEXT NOT NULL DEFAULT '',
        to_status TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
      )`
    )
    .run();
}

async function ensureIdempotencyTable(db) {
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS idempotency_keys (
        idem_key TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        endpoint TEXT NOT NULL,
        response_status INTEGER NOT NULL,
        response_body TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      )`
    )
    .run();
}

async function ensureAdminRolesTable(db) {
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS admin_roles (
        email TEXT PRIMARY KEY,
        role TEXT NOT NULL DEFAULT 'super_admin' CHECK (role IN ('super_admin', 'moderator', 'finance_admin', 'viewer')),
        permissions_json TEXT NOT NULL DEFAULT '["*"]',
        updated_by TEXT NOT NULL DEFAULT 'system',
        updated_at INTEGER NOT NULL
      )`
    )
    .run();
}

async function ensureReferralSignalsTable(db) {
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS referral_signals (
        referral_id INTEGER PRIMARY KEY,
        referrer_id INTEGER NOT NULL,
        referred_user_id INTEGER NOT NULL,
        signup_ip_hash TEXT NOT NULL DEFAULT '',
        ua_hash TEXT NOT NULL DEFAULT '',
        email_domain TEXT NOT NULL DEFAULT '',
        risk_score INTEGER NOT NULL DEFAULT 0,
        risk_flags TEXT NOT NULL DEFAULT '[]',
        created_at INTEGER NOT NULL
      )`
    )
    .run();
}

// ---------------------------------------------------------------------------
// Settings, Logs, Auth & RBAC
// ---------------------------------------------------------------------------
async function readSetting(db, key) {
  const r = await db.prepare("SELECT value FROM settings WHERE key=?").bind(key).first();
  if (!r) return DEFAULTS[key];
  try {
    return JSON.parse(r.value);
  } catch {
    return r.value;
  }
}

async function writeSetting(db, key, value) {
  await db
    .prepare(
      `INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)
       ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`
    )
    .bind(key, JSON.stringify(value), now())
    .run();
}

async function adminLog(db, admin, action, details = {}) {
  await db
    .prepare("INSERT INTO admin_logs(action,details,admin_id,created_at) VALUES(?,?,?,?)")
    .bind(action, JSON.stringify(details), String(admin || DEFAULT_ADMIN_EMAIL), now())
    .run();
}

async function logWithdrawalAudit(db, withdrawalId, actorId, fromStatus, toStatus, note = "") {
  await ensureWithdrawalAuditTable(db);
  await db
    .prepare(
      "INSERT INTO withdrawal_audit_logs(withdrawal_id,actor_id,from_status,to_status,note,created_at) VALUES(?,?,?,?,?,?)"
    )
    .bind(withdrawalId, String(actorId), String(fromStatus || ""), String(toStatus), clean(note, 500), now())
    .run();
}

async function sessionUser(req, env) {
  const token = cookie(req, "nf_session");
  if (!token) return null;
  return await env.DB.prepare(
    `SELECT u.id AS uid, u.google_id, u.name, u.email, u.picture, u.coins,
            u.referral_code, u.referred_by, u.status, u.created_at, u.last_login,
            s.expires_at
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ?`
  )
    .bind(await sha256(token), now())
    .first();
}

async function auth(req, env, write = false) {
  const u = await sessionUser(req, env);
  if (!u) return { error: fail("AUTH_REQUIRED", "Please sign in.", 401) };
  if (u.status && u.status !== "active") {
    return { error: fail("ACCOUNT_BLOCKED", "This account is disabled.", 403) };
  }
  if (write) {
    const supplied = req.headers.get("X-CSRF-Token") || "";
    const stored = cookie(req, "nf_csrf");
    if (!supplied || !stored || !constantTimeEqual(supplied, stored)) {
      return { error: fail("CSRF_FAILED", "Missing or invalid CSRF token.", 403) };
    }
  }
  return { user: u };
}

async function getAdminRole(db, email, env) {
  const lower = String(email || "").toLowerCase();
  if (!isAdminEmail(lower, env)) return null;
  await ensureAdminRolesTable(db);
  const row = await db.prepare("SELECT role, permissions_json FROM admin_roles WHERE email=?").bind(lower).first();
  if (!row) {
    // Emails listed in ADMIN_EMAILS default to super_admin unless restricted in admin_roles
    return { role: "super_admin", permissions: ["*"] };
  }
  let perms = ROLE_PERMISSIONS[row.role] || ["dashboard"];
  try {
    const parsed = JSON.parse(row.permissions_json);
    if (Array.isArray(parsed)) perms = parsed;
  } catch {
    // Keep role defaults
  }
  return { role: row.role, permissions: perms };
}

function hasPermission(roleInfo, perm) {
  if (!roleInfo || !Array.isArray(roleInfo.permissions)) return false;
  if (roleInfo.permissions.includes("*")) return true;
  if (!perm) return true;
  return roleInfo.permissions.includes(perm);
}

async function adminAuth(req, env, write = false, requiredPerm = null) {
  const a = await auth(req, env, write);
  if (a.error) return a;
  const roleInfo = await getAdminRole(env.DB, a.user.email, env);
  if (!roleInfo) {
    return { error: fail("FORBIDDEN", "Admin access required.", 403) };
  }
  if (requiredPerm && !hasPermission(roleInfo, requiredPerm)) {
    return { error: fail("INSUFFICIENT_PERMISSION", `Role '${roleInfo.role}' lacks '${requiredPerm}' permission.`, 403) };
  }
  return { ...a, adminRole: roleInfo.role, adminPermissions: roleInfo.permissions };
}

// ---------------------------------------------------------------------------
// Atomic Coin Ledger & Wallet Accounting
// ---------------------------------------------------------------------------
async function getWalletSummary(db, userId, timeZone = IST) {
  const ts = now();
  const day = istDay(ts, timeZone);
  const dayStart = istStart(day);

  const [
    userRow,
    txAgg,
    todayEarnedRow,
    pendingWdRow,
    todayRedeemedRow,
    pendingMissionRow,
    earnCap,
    redeemCap,
    coinsPerRupee,
  ] = await Promise.all([
    db.prepare("SELECT coins FROM users WHERE id=?").bind(userId).first(),
    db
      .prepare(
        `SELECT
           COALESCE(SUM(CASE WHEN amount > 0 THEN amount ELSE 0 END), 0) AS total_earned,
           COALESCE(SUM(CASE WHEN amount < 0 THEN -amount ELSE 0 END), 0) AS total_spent
         FROM coin_transactions WHERE user_id=?`
      )
      .bind(userId)
      .first(),
    db
      .prepare(
        `SELECT COALESCE(SUM(amount), 0) AS n FROM coin_transactions
         WHERE user_id=? AND amount > 0
           AND type IN (${CAPPED_TYPES_SQL})
           AND created_at >= ?`
      )
      .bind(userId, dayStart)
      .first(),
    db
      .prepare(
        "SELECT COALESCE(SUM(coins), 0) AS n FROM withdrawals WHERE user_id=? AND status IN ('pending','approved')"
      )
      .bind(userId)
      .first(),
    db
      .prepare(
        "SELECT COALESCE(SUM(coins), 0) AS n FROM withdrawals WHERE user_id=? AND status IN ('pending','approved','paid') AND created_at >= ?"
      )
      .bind(userId, dayStart)
      .first(),
    db
      .prepare(
        "SELECT COALESCE(SUM(reward_coins), 0) AS n FROM mission_claims WHERE user_id=? AND status='pending'"
      )
      .bind(userId)
      .first(),
    readSetting(db, "daily_earning_cap"),
    readSetting(db, "daily_redemption_cap"),
    readSetting(db, "coins_per_rupee"),
  ]);

  const availableCoins = Math.max(0, Number(userRow?.coins || 0));
  const pendingWithdrawalCoins = Math.max(0, Number(pendingWdRow?.n || 0));
  const pendingMissionCoins = Math.max(0, Number(pendingMissionRow?.n || 0));
  const pendingCoins = pendingWithdrawalCoins + pendingMissionCoins;
  const totalBalance = availableCoins + pendingWithdrawalCoins;
  const rate = Math.max(1, Number(coinsPerRupee || 50));
  const dailyEarningCap = normalizeCap(earnCap, HARD_DAILY_CAP);
  const dailyRedemptionCap = normalizeCap(redeemCap, HARD_DAILY_CAP);

  return {
    day,
    timezone: timeZone,
    totalBalance,
    availableCoins,
    pendingCoins,
    pendingWithdrawalCoins,
    pendingMissionCoins,
    earnedTotal: Number(txAgg?.total_earned || 0),
    spentTotal: Number(txAgg?.total_spent || 0),
    todayEarned: Number(todayEarnedRow?.n || 0),
    todayRedeemed: Number(todayRedeemedRow?.n || 0),
    dailyEarningCap,
    dailyRedemptionCap,
    remainingEarnToday: Math.max(0, dailyEarningCap - Number(todayEarnedRow?.n || 0)),
    remainingRedeemToday: Math.max(0, dailyRedemptionCap - Number(todayRedeemedRow?.n || 0)),
    coinsPerRupee: rate,
    availableValueInr: Number((availableCoins / rate).toFixed(2)),
    totalValueInr: Number((totalBalance / rate).toFixed(2)),
    dailyCapPolicy: {
      hardMaxPerIstDay: HARD_DAILY_CAP,
      timezone: timeZone,
      cappedRewardTypes: CAPPED_REWARD_TYPES,
      signupBonusCountedInDailyCap: false,
      adminAdjustmentCountedInDailyCap: false,
    },
  };
}

async function credit(db, userId, amount, type, reason, ref, cap = true, timeZone = IST) {
  if (!Number.isSafeInteger(amount) || amount <= 0 || !ref) {
    throw new Error("Invalid coin credit.");
  }
  const isCappedType = CAPPED_REWARD_TYPES.includes(type);
const isAllowedUncappedType =
  type === "signup_bonus" || type === "admin_adjustment";

if (
  (cap && !isCappedType) ||
  (!cap && !isAllowedUncappedType)
) {
  throw new Error("Invalid coin reward type or cap policy.");
}
  const ts = now();
  const dayStart = istStart(istDay(ts, timeZone));
  const dailyCap = normalizeCap(await readSetting(db, "daily_earning_cap"), HARD_DAILY_CAP);

  const sql = cap
    ? `INSERT OR IGNORE INTO coin_transactions(user_id,amount,type,reason,reference_id,created_at)
       SELECT ?,?,?,?,?,?
       WHERE NOT EXISTS(SELECT 1 FROM coin_transactions WHERE reference_id=?)
         AND EXISTS(SELECT 1 FROM users WHERE id=? AND COALESCE(status,'active')='active')
         AND (SELECT COALESCE(SUM(amount),0) FROM coin_transactions
              WHERE user_id=? AND amount>0
                AND type IN (${CAPPED_TYPES_SQL})
                AND created_at>=?) + ? <= ?`
    : `INSERT OR IGNORE INTO coin_transactions(user_id,amount,type,reason,reference_id,created_at)
       SELECT ?,?,?,?,?,?
       WHERE NOT EXISTS(SELECT 1 FROM coin_transactions WHERE reference_id=?)
         AND EXISTS(SELECT 1 FROM users WHERE id=? AND COALESCE(status,'active')='active')`;

  const args = cap
    ? [userId, amount, type, reason, ref, ts, ref, userId, userId, dayStart, amount, dailyCap]
    : [userId, amount, type, reason, ref, ts, ref, userId];

  const r = await db.batch([
    db.prepare(sql).bind(...args),
    db.prepare("UPDATE users SET coins=coins+? WHERE id=? AND changes()>0").bind(amount, userId),
  ]);

  if (r[0]?.meta?.changes === 1) return { credited: true };
  const dupe = await db.prepare("SELECT 1 AS yes FROM coin_transactions WHERE reference_id=?").bind(ref).first();
  if (dupe) return { credited: false, duplicate: true };
  throw new Error("Daily earning limit reached or account unavailable.");
}

async function debit(db, userId, amount, type, reason, ref) {
  if (!Number.isSafeInteger(amount) || amount <= 0 || !ref) {
    throw new Error("Invalid coin debit.");
  }
  const ts = now();
  const r = await db.batch([
    db
      .prepare(
        `UPDATE users SET coins=coins-?
         WHERE id=? AND coins>=? AND COALESCE(status,'active')='active'
           AND NOT EXISTS(SELECT 1 FROM coin_transactions WHERE reference_id=?)`
      )
      .bind(amount, userId, amount, ref),
    db
      .prepare(
        `INSERT INTO coin_transactions(user_id,amount,type,reason,reference_id,created_at)
         SELECT ?,?,?,?,?,? WHERE changes()>0`
      )
      .bind(userId, -amount, type, reason, ref, ts),
  ]);
  if (r[0]?.meta?.changes !== 1 || r[1]?.meta?.changes !== 1) {
    throw new Error("Insufficient balance or duplicate transaction.");
  }
}

// ---------------------------------------------------------------------------
// Telegram Bot API Helpers (token NEVER sent to frontend)
// ---------------------------------------------------------------------------
async function telegramApi(env, method, params = {}) {
  if (!env.TELEGRAM_BOT_TOKEN) {
    return { ok: false, error: "missing_bot_token", description: "TELEGRAM_BOT_TOKEN secret is not configured." };
  }
  const url = `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/${method}`;
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(params),
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data?.ok) {
      return {
        ok: false,
        error: data?.error_code ? `tg_${data.error_code}` : `http_${res.status}`,
        description: data?.description || `Telegram API returned HTTP ${res.status}`,
        result: data?.result || null,
      };
    }
    return { ok: true, result: data.result };
  } catch (e) {
    return { ok: false, error: "network_error", description: e?.message || "Telegram API request failed." };
  }
}

async function checkBotChannelPermissions(env, chatId) {
  const me = await telegramApi(env, "getMe");
  if (!me.ok || !me.result?.id) {
    return { canCheck: false, error: me.description || me.error || "bot_getMe_failed", botStatus: "unknown" };
  }
  const member = await telegramApi(env, "getChatMember", { chat_id: chatId, user_id: me.result.id });
  if (!member.ok) {
    return { canCheck: false, error: member.description || member.error || "bot_getChatMember_failed", botStatus: "error" };
  }
  const status = member.result?.status || "unknown";
  const canCheck = ["creator", "administrator"].includes(status);
  return {
    canCheck,
    botStatus: status,
    botUsername: me.result.username || "",
    error: canCheck ? "" : `Bot status is '${status}'. Make the bot an administrator in this channel.`,
  };
}

async function verifyTelegramMembership(env, chatId, telegramUserId) {
  if (!env.TELEGRAM_BOT_TOKEN) {
    return { verified: false, mode: "telegram_api", status: "unknown", reason: "missing_telegram_bot_token" };
  }
  if (!chatId || !telegramUserId || !/^\d{5,20}$/.test(String(telegramUserId))) {
    return { verified: false, mode: "telegram_api", status: "invalid_id", reason: "invalid_telegram_user_or_chat_id" };
  }
  const res = await telegramApi(env, "getChatMember", {
    chat_id: String(chatId),
    user_id: Number(telegramUserId),
  });
  if (!res.ok) {
    return {
      verified: false,
      mode: "telegram_api_error",
      status: "error",
      reason: res.description || res.error || "telegram_api_error",
    };
  }
  const status = res.result?.status || "unknown";
  const isMember = ["creator", "administrator", "member"].includes(status);
  return {
    verified: isMember,
    mode: "telegram_getChatMember",
    status,
    reason: isMember ? "" : `member_status_${status}`,
  };
}

async function logTelegramEvent(db, { userId = null, channelId = "", telegramUserId = "", action, resultStatus = "", verified = false, errorMessage = "" }) {
  await ensureTelegramTables(db);
  await db
    .prepare(
      `INSERT INTO telegram_verification_logs(user_id,channel_id,telegram_user_id,action,result_status,verified,error_message,created_at)
       VALUES(?,?,?,?,?,?,?,?)`
    )
    .bind(
      userId,
      clean(channelId, 128),
      clean(String(telegramUserId || ""), 64),
      clean(action, 60),
      clean(resultStatus, 60),
      verified ? 1 : 0,
      clean(errorMessage, 500),
      now()
    )
    .run();
}

async function recheckRequiredChannelsForUser(db, env, userId) {
  await ensureTelegramTables(db);
  const required = (
    await db.prepare("SELECT * FROM telegram_channels WHERE status='active' AND is_required=1 ORDER BY sort_order,id").all()
  ).results || [];
  if (!required.length) return { eligible: true, missing: [], linked: true };

  const link = await db.prepare("SELECT telegram_user_id FROM telegram_user_links WHERE user_id=?").bind(userId).first();
  if (!link) {
    await logTelegramEvent(db, {
      userId,
      channelId: required[0]?.channel_id || "",
      action: "recheck_required",
      resultStatus: "not_linked",
      verified: false,
      errorMessage: "telegram_account_not_linked",
    });
    return { eligible: false, missing: required.map((c) => c.title || c.channel_id), linked: false };
  }

  const missing = [];
  for (const ch of required) {
    const check = await verifyTelegramMembership(env, ch.channel_id, link.telegram_user_id);
    await db
      .prepare(
        `INSERT INTO telegram_memberships(user_id,channel_id,telegram_user_id,status,last_checked_at,rewarded_at,reward_coins,last_error)
         VALUES(?,?,?,?,?,NULL,0,?)
         ON CONFLICT(user_id,channel_id) DO UPDATE SET
           telegram_user_id=excluded.telegram_user_id,
           status=excluded.status,
           last_checked_at=excluded.last_checked_at,
           last_error=excluded.last_error`
      )
      .bind(userId, ch.channel_id, link.telegram_user_id, check.status || "unknown", now(), check.reason || null)
      .run();
    await logTelegramEvent(db, {
      userId,
      channelId: ch.channel_id,
      telegramUserId: link.telegram_user_id,
      action: "recheck_required",
      resultStatus: check.status,
      verified: check.verified,
      errorMessage: check.reason,
    });
    if (!check.verified) missing.push(ch.title || ch.channel_id);
  }
  return { eligible: missing.length === 0, missing, linked: true };
}

// ---------------------------------------------------------------------------
// Idempotency Helper
// ---------------------------------------------------------------------------

async function checkIdempotency(db, userId, endpoint, rawKey) {
  const key = clean(rawKey, 128);
  if (!key) return null;
  if (!/^[A-Za-z0-9._:-]{8,128}$/.test(key)) {
    return { invalid: true };
  }

  await ensureIdempotencyTable(db);

  const fullKey = `${userId}:${endpoint}:${key}`;
  const ts = now();

  // Atomically remove expired keys and reserve this key.
  const reservation = await db.batch([
    db
      .prepare("DELETE FROM idempotency_keys WHERE idem_key=? AND expires_at<=?")
      .bind(fullKey, ts),
    db
      .prepare(
        `INSERT OR IGNORE INTO idempotency_keys
         (idem_key,user_id,endpoint,response_status,response_body,created_at,expires_at)
         VALUES(?,?,?,?,?,?,?)`
      )
      .bind(
        fullKey,
        userId,
        endpoint,
        102,
        JSON.stringify({
          ok: false,
          error: "REQUEST_IN_PROGRESS",
          message: "This request is already being processed. Please retry shortly."
        }),
        ts,
        ts + 300
      )
  ]);

  // Exactly one concurrent request can reserve this key.
  if (reservation[1]?.meta?.changes === 1) {
    return { key: fullKey, hit: false, reserved: true };
  }

  const row = await db
    .prepare(
      "SELECT response_status,response_body FROM idempotency_keys WHERE idem_key=? AND expires_at>?"
    )
    .bind(fullKey, now())
    .first();

  if (!row) {
    return { key: fullKey, hit: false, reserved: false };
  }

  if (row.response_status === 102) {
    return {
      key: fullKey,
      hit: true,
      processing: true,
      status: 409,
      body: JSON.stringify({
        ok: false,
        error: "REQUEST_IN_PROGRESS",
        message: "This request is already being processed. Please retry shortly."
      })
    };
  }

  return {
    key: fullKey,
    hit: true,
    status: row.response_status,
    body: row.response_body
  };
}

async function saveIdempotency(db, fullKey, userId, endpoint, status, payload) {
  if (!fullKey) return;

  await ensureIdempotencyTable(db);

  await db
    .prepare(
      `UPDATE idempotency_keys
       SET response_status=?, response_body=?, created_at=?, expires_at=?
       WHERE idem_key=? AND user_id=? AND endpoint=? AND response_status=102`
    )
    .bind(
      status,
      JSON.stringify(payload),
      now(),
      now() + DAY,
      fullKey,
      userId,
      endpoint
    )
    .run();
}

// ---------------------------------------------------------------------------
// Main Router
// ---------------------------------------------------------------------------
async function route(req, env) {
  const u = new URL(req.url);
  const p = u.pathname.replace(/\/+$/, "") || "/";
  const m = req.method.toUpperCase();
  const db = env.DB;

  if (m === "OPTIONS") return new Response(null, { status: 204 });

  // HTML Frontend Routes (served directly from Worker — no separate build required)
  
// User Dashboard Route
if (p === "/dashboard.html" && m === "GET") {
  return htmlRes(renderUserDashboardHTML());
}
  
  if (p === "/admin" && m === "GET") {
    return htmlRes(renderAdminPanelHTML());
  }
  if (p === "/unlock.html" && m === "GET") {
    return htmlRes(renderUnlockPageHTML());
  }
  if (p === "/expired" && m === "GET") {
    const reason = clean(u.searchParams.get("reason"), 40) || "expired";
    return htmlRes(
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Link Expired — NUVIFLICK EARN</title><style>body{font-family:system-ui,sans-serif;background:#090e1a;color:#f1f5f9;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px}.card{background:#111827;border:1px solid #1f2937;border-radius:16px;max-width:420px;width:100%;padding:32px;text-align:center}h1{margin:0 0 8px;font-size:22px}p{color:#94a3b8;font-size:14px;line-height:1.6}a{display:inline-block;margin-top:16px;background:#3b82f6;color:#fff;text-decoration:none;padding:10px 20px;border-radius:10px;font-weight:600}</style></head><body><div class="card"><h1>Link Unavailable</h1><p>This short link is no longer active (reason: ${escapeHtml(reason)}).</p><a href="${escapeHtml(env.APP_URL || "/")}">Go Back Home</a></div></body></html>`,
      410
    );
  }

  // API Rate Limit Check
  if (p.startsWith("/api/") || p.startsWith("/s/")) {
    const ip = clean(req.headers.get("CF-Connecting-IP") || "unknown", 80);
    const routeLimit = p.includes("password")
      ? 15
      : p.includes("unlock")
        ? 30
        : p.startsWith("/api/auth/")
          ? 30
          : p.startsWith("/api/admin/")
            ? 90
            : p === "/api/withdrawals" && m === "POST"
              ? 15
              : 120;
    const rl = await globalRateLimit(env, `${ip}:${p}`, routeLimit, 60);
    if (!rl.allowed) {
      if (rl.status === 503 || rl.scope === "fail-closed") {
        return fail(rl.error || "RATE_LIMITER_UNAVAILABLE", "Rate limiter unavailable. Please try again shortly.", 503, {
          "Retry-After": String(rl.resetIn),
        });
      }
      return fail("RATE_LIMITED", "Too many requests. Try again shortly.", 429, { "Retry-After": String(rl.resetIn) });
    }
  }

  if ((p === "/" || p === "/api/health") && m === "GET") {
    return ok({
      project: "NUVIFLICK EARN",
      version: VERSION,
      database: db ? "bound" : "missing",
      timezone: tzName(env),
      telegramConfigured: Boolean(env.TELEGRAM_BOT_TOKEN),
      oauthConfigured: Boolean(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET),
    });
  }
  if (!db) return fail("D1_NOT_BOUND", "Bind the existing D1 database as DB.", 503);
  // Public Settings — published theme, effect and intensity
if (p === "/api/public-settings" && m === "GET") {
  const savedTheme = await readSetting(db, "theme");
  const savedEffect = await readSetting(db, "theme_effect");
  const savedIntensity = await readSetting(db, "theme_intensity");

  const theme = THEME_VALUES.includes(savedTheme)
    ? savedTheme
    : "gold";

  const effectValues = [
    "auto", "none", "rain", "snow", "fire", "cyber", "gold"
  ];

  const intensityValues = [
    "subtle", "medium", "high"
  ];

  const effect = effectValues.includes(savedEffect)
    ? savedEffect
    : "auto";

  const intensity = intensityValues.includes(savedIntensity)
    ? savedIntensity
    : "subtle";

  return ok({
    success: true,
    theme,
    effect,
    intensity,
    settings: {
      theme,
      theme_effect: effect,
      theme_intensity: intensity
    }
  });
}

  // Opportunistic expired cleanup (1% of requests)
  if (Math.random() < 0.01) {
    db.prepare("DELETE FROM sessions WHERE expires_at<=?").bind(now()).run().catch(() => {});
  }

  if (p === "/api/db-check" && m === "GET") {
    const r = await db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
      .all();
    return ok({ connected: true, tables: (r.results || []).map((x) => x.name) });
  }

  // -------------------------------------------------------------------------
  // Google OAuth & Sessions
  // -------------------------------------------------------------------------
  if (p === "/api/auth/google" && m === "GET") {
    if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
      return fail("OAUTH_NOT_CONFIGURED", "Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET secrets.", 503);
    }
    await ensureOAuthTable(db);
    const state = randomHex(32);
    const nonce = randomHex(32);
    const redirect = env.GOOGLE_REDIRECT_URI || `${u.origin}/api/auth/callback`;
    const rawRef = clean(u.searchParams.get("ref"), 32).toUpperCase();
    const ref = /^[A-Z0-9_-]{4,32}$/.test(rawRef) ? rawRef : null;

    await db.prepare("DELETE FROM oauth_states WHERE expires_at<=?").bind(now()).run();
    await db
      .prepare("INSERT INTO oauth_states(state,nonce,referral_code,expires_at,created_at) VALUES(?,?,?,?,?)")
      .bind(state, nonce, ref, now() + 600, now())
      .run();

    const go = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    go.search = new URLSearchParams({
      client_id: env.GOOGLE_CLIENT_ID,
      redirect_uri: redirect,
      response_type: "code",
      scope: "openid email profile",
      state,
      nonce,
      prompt: "select_account",
    }).toString();
    return new Response(null, { status: 302, headers: { Location: go.toString(), "Cache-Control": "no-store" } });
  }

  if (p === "/api/auth/callback" && m === "GET") {
    const state = u.searchParams.get("state") || "";
    const code = u.searchParams.get("code") || "";
    if (!code || !state || state.length > 200) {
      return fail("OAUTH_STATE_INVALID", "OAuth state is missing or invalid.", 400);
    }
    await ensureOAuthTable(db);
    const oauth = await db
      .prepare("DELETE FROM oauth_states WHERE state=? AND expires_at>? RETURNING nonce,referral_code")
      .bind(state, now())
      .first();
    if (!oauth) {
      return fail("OAUTH_STATE_INVALID", "OAuth state expired, already used, or not found. Start login again.", 400);
    }

    const redirect = env.GOOGLE_REDIRECT_URI || `${u.origin}/api/auth/callback`;
    const tr = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: env.GOOGLE_CLIENT_ID,
        client_secret: env.GOOGLE_CLIENT_SECRET,
        redirect_uri: redirect,
        grant_type: "authorization_code",
      }),
    });
    const tok = await tr.json().catch(() => ({}));
    if (!tr.ok || !tok.id_token) {
      return fail("OAUTH_FAILED", "Google token exchange failed.", 401);
    }

    const vr = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(tok.id_token)}`);
    const c = await vr.json().catch(() => ({}));
    if (
      !vr.ok ||
      c.aud !== env.GOOGLE_CLIENT_ID ||
      !["https://accounts.google.com", "accounts.google.com"].includes(c.iss) ||
      Number(c.exp) <= now() ||
      !constantTimeEqual(String(c.nonce || ""), String(oauth.nonce || "")) ||
      (c.email_verified !== "true" && c.email_verified !== true) ||
      !c.sub ||
      !c.email
    ) {
      return fail("OAUTH_INVALID", "Google identity verification failed.", 401);
    }

    const email = clean(c.email, 254).toLowerCase();
    const name = clean(c.name || c.given_name || "User", 120);
    const picture = clean(c.picture || "", 2048);
    const ref = oauth.referral_code || "";
    const ts = now();

    let user = await db
      .prepare("SELECT * FROM users WHERE google_id=? OR lower(email)=?")
      .bind(c.sub, email)
      .first();

    if (user) {
      if (user.google_id !== c.sub) {
        return fail("ACCOUNT_CONFLICT", "This email is already linked to another Google account.", 409);
      }
      if (user.status && user.status !== "active") {
        return fail("ACCOUNT_BLOCKED", "This account is disabled.", 403);
      }
      await db
        .prepare("UPDATE users SET name=?,email=?,picture=?,last_login=? WHERE id=?")
        .bind(name, email, picture, ts, user.id)
        .run();
    } else {
      const refEnabled = Boolean(await readSetting(db, "referral_enabled"));
      let referral = null;
      if (ref && refEnabled) {
        referral = await db
          .prepare("SELECT id,email,referral_code FROM users WHERE referral_code=? AND COALESCE(status,'active')='active'")
          .bind(ref)
          .first();
      }
      const codeRef = randomHex(5).toUpperCase();
      const ins = await db
        .prepare(
          `INSERT INTO users(google_id,name,email,picture,coins,referral_code,referred_by,status,created_at,last_login)
           VALUES(?,?,?,?,0,?,?,'active',?,?)`
        )
        .bind(c.sub, name, email, picture, codeRef, referral?.id || null, ts, ts)
        .run();
      user = await db.prepare("SELECT * FROM users WHERE id=?").bind(ins.meta.last_row_id).first();

      // Create referral record + anti-fraud signals (no self-referral, no duplicate)
      if (referral && referral.id !== user.id && referral.email.toLowerCase() !== email) {
        const reward = Number(await readSetting(db, "referral_reward"));
        const dailyRefLimit = Number(await readSetting(db, "referral_daily_limit")) || 20;
        const todayRefs = await db
          .prepare("SELECT COUNT(*) n FROM referrals WHERE referrer_id=? AND created_at>=?")
          .bind(referral.id, istStart(istDay(ts)))
          .first();

        if (Number.isSafeInteger(reward) && reward >= 0 && reward <= 1000000 && Number(todayRefs?.n || 0) < dailyRefLimit) {
          const rIns = await db
            .prepare(
              "INSERT OR IGNORE INTO referrals(referrer_id,referred_user_id,reward_coins,status,created_at) VALUES(?,?,?,'pending',?)"
            )
            .bind(referral.id, user.id, reward, ts)
            .run();

          if (rIns.meta?.changes === 1 && rIns.meta?.last_row_id) {
            await ensureReferralSignalsTable(db);
            const ipHash = await sha256(clean(req.headers.get("CF-Connecting-IP") || "unknown", 80));
            const uaHash = await sha256(clean(req.headers.get("User-Agent") || "", 200));
            const emailDomain = email.split("@")[1] || "";
            const flags = [];
            let riskScore = 0;

            const sameIpCount = await db
              .prepare("SELECT COUNT(*) n FROM referral_signals WHERE signup_ip_hash=? AND created_at>=?")
              .bind(ipHash, ts - DAY)
              .first();
            if (Number(sameIpCount?.n || 0) >= 2) {
              flags.push("same_ip_24h");
              riskScore += 45;
            }
            if (email.includes("+")) {
              flags.push("email_plus_alias");
              riskScore += 25;
            }
            if (Number(todayRefs?.n || 0) >= Math.max(5, Math.floor(dailyRefLimit * 0.5))) {
              flags.push("high_velocity_24h");
              riskScore += 30;
            }
            if (riskScore > 100) riskScore = 100;

            await db
              .prepare(
                `INSERT OR IGNORE INTO referral_signals(referral_id,referrer_id,referred_user_id,signup_ip_hash,ua_hash,email_domain,risk_score,risk_flags,created_at)
                 VALUES(?,?,?,?,?,?,?,?,?)`
              )
              .bind(rIns.meta.last_row_id, referral.id, user.id, ipHash, uaHash, emailDomain, riskScore, JSON.stringify(flags), ts)
              .run();
          }
        }
      }
    }

    // One-time signup bonus (reference_id = signup:{user.id})
    const signupBonus = Number(await readSetting(db, "signup_bonus"));
    if (Number.isSafeInteger(signupBonus) && signupBonus > 0) {
      await credit(db, user.id, signupBonus, "signup_bonus", "Welcome signup bonus", `signup:${user.id}`, false);
    } else {
      await db
        .prepare(
          "INSERT OR IGNORE INTO coin_transactions(user_id,amount,type,reason,reference_id,created_at) VALUES(?,0,'signup_bonus','Welcome signup bonus',?,?)"
        )
        .bind(user.id, `signup:${user.id}`, ts)
        .run();
    }

    // Optional daily login reward
    if (await readSetting(db, "login_reward_enabled")) {
      const loginAmount = Number(await readSetting(db, "login_reward_amount"));
      if (Number.isSafeInteger(loginAmount) && loginAmount > 0) {
        const loginDay = istDay(ts, tzName(env));
        try {
          await credit(db, user.id, loginAmount, "login_reward", `Daily login reward ${loginDay}`, `login:${user.id}:${loginDay}`, true, tzName(env));
        } catch {
          // Cap reached or already claimed
        }
      }
    }

    const raw = randomHex(32);
    const hash = await sha256(raw);
    const expires = ts + 30 * DAY;
    await db
      .prepare("INSERT INTO sessions(user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?)")
      .bind(user.id, hash, expires, ts)
      .run();

    
const csrf = randomHex(24);

const adminRoleInfo = await getAdminRole(db, user.email, env);

const dashboardUrl = adminRoleInfo
  ? "https://nuviflick-earn.e28989172.workers.dev/admin.html"
  : `${(env.APP_URL || u.origin).replace(/\/$/, "")}/dashboard.html`;

const h = new Headers({ Location: dashboardUrl });

h.append("Set-Cookie", setCookie("nf_session", raw, 30 * DAY, true, env));
h.append("Set-Cookie", setCookie("nf_csrf", csrf, 30 * DAY, false, env));

return new Response(null, { status: 302, headers: h });
  }

  if (p === "/api/auth/csrf" && m === "GET") {
    const a = await auth(req, env);
    if (a.error) return a.error;
    const token = cookie(req, "nf_csrf");
    if (!token) return fail("CSRF_TOKEN_MISSING", "Session CSRF cookie is missing; sign in again.", 401);
    return ok({ csrfToken: token });
  }

  if (p === "/api/auth/me" && m === "GET") {
    const a = await auth(req, env);
    if (a.error) {
      if (a.error.status === 403) return a.error;
      return ok({ user: null });
    }
    const user = a.user;
    const roleInfo = await getAdminRole(db, user.email, env);
    return ok({
      user: {
        id: user.uid,
        name: user.name,
        email: user.email,
        picture: user.picture,
        coins: user.coins,
        referralCode: user.referral_code,
        isAdmin: Boolean(roleInfo),
        adminRole: roleInfo?.role || null,
      },
    });
  }

  if (p === "/api/auth/logout" && m === "POST") {
    const a = await auth(req, env, true);
    if (a.error) return a.error;
    const token = cookie(req, "nf_session");
    await db.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(token)).run();
    const h = new Headers(JSON_HEADERS);
    h.append("Set-Cookie", clearCookie("nf_session", true, env));
    h.append("Set-Cookie", clearCookie("nf_csrf", false, env));
    return new Response(JSON.stringify({ ok: true, loggedOut: true }), { status: 200, headers: h });
  }

  if (p === "/api/auth/logout-all" && m === "POST") {
    const a = await auth(req, env, true);
    if (a.error) return a.error;
    await db.prepare("DELETE FROM sessions WHERE user_id=?").bind(a.user.uid).run();
    const h = new Headers(JSON_HEADERS);
    h.append("Set-Cookie", clearCookie("nf_session", true, env));
    h.append("Set-Cookie", clearCookie("nf_csrf", false, env));
    return new Response(JSON.stringify({ ok: true, loggedOutAll: true }), { status: 200, headers: h });
  }

  // -------------------------------------------------------------------------
  // Wallet, Profile, Transactions, Referrals & Login Reward
  // -------------------------------------------------------------------------
  if (p === "/api/user/wallet" && m === "GET") {
    const a = await auth(req, env);
    if (a.error) return a.error;
    const wallet = await getWalletSummary(db, a.user.uid, tzName(env));
    return ok({ wallet });
  }

  if (p === "/api/user/profile" && m === "GET") {
    const a = await auth(req, env);
    if (a.error) return a.error;
    const wallet = await getWalletSummary(db, a.user.uid, tzName(env));
    const roleInfo = await getAdminRole(db, a.user.email, env);
    return ok({
      user: {
        id: a.user.uid,
        name: a.user.name,
        email: a.user.email,
        picture: a.user.picture,
        coins: a.user.coins,
        referralCode: a.user.referral_code,
        status: a.user.status || "active",
        isAdmin: Boolean(roleInfo),
        adminRole: roleInfo?.role || null,
        createdAt: a.user.created_at,
        lastLogin: a.user.last_login,
      },
      wallet,
    });
  }

  if (p === "/api/user/profile" && m === "PATCH") {
    const a = await auth(req, env, true);
    if (a.error) return a.error;
    const b = await body(req);
    const name = clean(b.name, 120);
    if (!name || name.length < 2) {
      return fail("INVALID_NAME", "Display name must be between 2 and 120 characters.");
    }
    await db.prepare("UPDATE users SET name=? WHERE id=?").bind(name, a.user.uid).run();
    return ok({ updated: true, name });
  }

  if (p === "/api/user/transactions" && m === "GET") {
    const a = await auth(req, env);
    if (a.error) return a.error;
    const typeFilter = clean(u.searchParams.get("type"), 40);
    const limit = Math.min(200, Math.max(1, Number(u.searchParams.get("limit")) || 100));
    const offset = Math.max(0, Number(u.searchParams.get("offset")) || 0);
    const r = await db
      .prepare(
        `SELECT amount,type,reason,reference_id,created_at
         FROM coin_transactions
         WHERE user_id=? AND (?='' OR type=?)
         ORDER BY created_at DESC LIMIT ? OFFSET ?`
      )
      .bind(a.user.uid, typeFilter, typeFilter, limit, offset)
      .all();
    const wallet = await getWalletSummary(db, a.user.uid, tzName(env));
    return ok({ balance: a.user.coins, wallet, transactions: r.results || [] });
  }

  if (p === "/api/user/referrals" && m === "GET") {
    const a = await auth(req, env);
    if (a.error) return a.error;
    const r = await db
      .prepare(
        "SELECT id,referred_user_id,reward_coins,status,created_at,rewarded_at FROM referrals WHERE referrer_id=? ORDER BY created_at DESC LIMIT 100"
      )
      .bind(a.user.uid)
      .all();
    const rows = r.results || [];
    return ok({
      enabled: Boolean(await readSetting(db, "referral_enabled")),
      rewardPerReferral: Number(await readSetting(db, "referral_reward")),
      referralCode: a.user.referral_code,
      referralUrl: `${env.APP_URL || u.origin}/?ref=${encodeURIComponent(a.user.referral_code)}`,
      stats: {
        total: rows.length,
        pending: rows.filter((x) => x.status === "pending").length,
        paid: rows.filter((x) => x.status === "paid").length,
        rejected: rows.filter((x) => x.status === "rejected").length,
        coinsEarned: rows.filter((x) => x.status === "paid").reduce((s, x) => s + Number(x.reward_coins || 0), 0),
      },
      referrals: rows,
    });
  }

  if (p === "/api/user/login-reward" && m === "POST") {
    const a = await auth(req, env, true);
    if (a.error) return a.error;
    const enabled = await readSetting(db, "login_reward_enabled");
    const amount = Number(await readSetting(db, "login_reward_amount"));
    if (!enabled || amount <= 0) {
      return fail("REWARD_DISABLED", "Daily login reward is disabled.", 403);
    }
    const day = istDay(now(), tzName(env));
    try {
      const r = await credit(db, a.user.uid, amount, "login_reward", `Daily login reward ${day}`, `login:${a.user.uid}:${day}`, true, tzName(env));
      if (r.duplicate) return fail("ALREADY_CLAIMED", "Already claimed today.", 409);
      return ok({ credited: amount, day });
    } catch (e) {
      return fail("REWARD_FAILED", e.message, 409);
    }
  }

  // -------------------------------------------------------------------------
  // Telegram Strict Verification (User Routes + Signed Bot Webhook)
  // -------------------------------------------------------------------------
  if (p.startsWith("/api/telegram/")) {
    await ensureTelegramTables(db);
  }

  if (p === "/api/telegram/webhook" && m === "POST") {
    // Verified Bot webhook: binds Telegram account ownership strictly via expiring single-use `/start link_<code>`
    if (!env.TELEGRAM_WEBHOOK_SECRET) {
      return fail("WEBHOOK_NOT_CONFIGURED", "TELEGRAM_WEBHOOK_SECRET is not configured.", 503);
    }
    const supplied = req.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
    if (!supplied || !constantTimeEqual(supplied, env.TELEGRAM_WEBHOOK_SECRET)) {
      return fail("WEBHOOK_UNAUTHORIZED", "Invalid Telegram webhook secret.", 401);
    }
    const update = await body(req);
    const msg = update?.message;
    const text = clean(msg?.text || "", 200);
    const tgUserId = msg?.from?.id ? String(msg.from.id) : "";
    const tgUsername = clean(msg?.from?.username || "", 64).replace(/^@/, "");
    const isBot = Boolean(msg?.from?.is_bot);

    const startMatch = text.match(/^\/start(?:@[A-Za-z0-9_]+)?\s+link_([A-Za-z0-9_-]{16,128})$/);
    if (startMatch) {
      const ts = now();
      if (!tgUserId || !/^\d{5,20}$/.test(tgUserId)) {
        await logTelegramEvent(db, {
          telegramUserId: tgUserId,
          action: "webhook_link_invalid_id",
          resultStatus: "invalid_telegram_id",
          verified: false,
          errorMessage: "Webhook message missing valid numeric from.id",
        });
        return ok({ received: true, linked: false, reason: "invalid_telegram_id" });
      }
      if (isBot) {
        await logTelegramEvent(db, {
          telegramUserId: tgUserId,
          action: "webhook_link_bot_rejected",
          resultStatus: "bot_rejected",
          verified: false,
          errorMessage: "Bot accounts cannot link to user profiles.",
        });
        return ok({ received: true, linked: false, reason: "bot_rejected" });
      }

      const codeHash = await sha256(startMatch[1]);
      const codeRow = await db
        .prepare("SELECT code_hash,user_id,expires_at,used_at,revoked_at FROM telegram_link_codes WHERE code_hash=?")
        .bind(codeHash)
        .first();

      if (!codeRow) {
        await logTelegramEvent(db, {
          telegramUserId: tgUserId,
          action: "webhook_link_code_invalid",
          resultStatus: "invalid_code",
          verified: false,
          errorMessage: "Unknown Telegram linking code.",
        });
        return ok({ received: true, linked: false, reason: "invalid_code" });
      }
      if (codeRow.used_at) {
        await logTelegramEvent(db, {
          userId: codeRow.user_id,
          telegramUserId: tgUserId,
          action: "webhook_link_code_reused",
          resultStatus: "code_reused",
          verified: false,
          errorMessage: "Single-use linking code was already consumed.",
        });
        return ok({ received: true, linked: false, reason: "code_reused" });
      }
      if (codeRow.revoked_at) {
        await logTelegramEvent(db, {
          userId: codeRow.user_id,
          telegramUserId: tgUserId,
          action: "webhook_link_code_revoked",
          resultStatus: "code_revoked",
          verified: false,
          errorMessage: "Linking code was superseded or revoked.",
        });
        return ok({ received: true, linked: false, reason: "code_revoked" });
      }
      if (Number(codeRow.expires_at) <= ts) {
        await logTelegramEvent(db, {
          userId: codeRow.user_id,
          telegramUserId: tgUserId,
          action: "webhook_link_code_expired",
          resultStatus: "code_expired",
          verified: false,
          errorMessage: "Linking code has expired.",
        });
        return ok({ received: true, linked: false, reason: "code_expired" });
      }

      // Hijack prevention: Telegram ID already owned by another user
      const otherOwner = await db
        .prepare("SELECT user_id FROM telegram_user_links WHERE telegram_user_id=? AND user_id!=?")
        .bind(tgUserId, codeRow.user_id)
        .first();
      if (otherOwner) {
        await logTelegramEvent(db, {
          userId: codeRow.user_id,
          telegramUserId: tgUserId,
          action: "webhook_link_hijack_blocked",
          resultStatus: "already_linked_other_user",
          verified: false,
          errorMessage: "Telegram account is already linked to a different user account.",
        });
        return ok({ received: true, linked: false, reason: "telegram_already_linked" });
      }

      // Account switching abuse prevention: User already bound to a different Telegram ID
      const existingUserLink = await db
        .prepare("SELECT telegram_user_id FROM telegram_user_links WHERE user_id=?")
        .bind(codeRow.user_id)
        .first();
      if (existingUserLink && existingUserLink.telegram_user_id !== tgUserId) {
        await logTelegramEvent(db, {
          userId: codeRow.user_id,
          telegramUserId: tgUserId,
          action: "webhook_link_switch_blocked",
          resultStatus: "account_switch_blocked",
          verified: false,
          errorMessage: "User account is already linked to a different Telegram account.",
        });
        return ok({ received: true, linked: false, reason: "account_switch_blocked" });
      }

      // Atomically consume the single-use code and persist verified ownership
      const batchRes = await db.batch([
        db
          .prepare(
            `UPDATE telegram_link_codes
             SET used_at=?, used_by_telegram_id=?
             WHERE code_hash=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>?`
          )
          .bind(ts, tgUserId, codeHash, ts),
        db
          .prepare(
            `INSERT INTO telegram_user_links(user_id,telegram_user_id,telegram_username,verified_at,updated_at)
             SELECT ?,?,?,?,?
             WHERE changes()>0
               AND NOT EXISTS(SELECT 1 FROM telegram_user_links WHERE telegram_user_id=? AND user_id!=?)
               AND NOT EXISTS(SELECT 1 FROM telegram_user_links WHERE user_id=? AND telegram_user_id!=?)
             ON CONFLICT(user_id) DO UPDATE SET
               telegram_username=excluded.telegram_username,
               updated_at=excluded.updated_at`
          )
          .bind(codeRow.user_id, tgUserId, tgUsername, ts, ts, tgUserId, codeRow.user_id, codeRow.user_id, tgUserId),
      ]);

      if (batchRes[0]?.meta?.changes === 1 && batchRes[1]?.meta?.changes === 1) {
        await logTelegramEvent(db, {
          userId: codeRow.user_id,
          telegramUserId: tgUserId,
          action: "webhook_link_verified",
          resultStatus: "linked",
          verified: true,
        });
        return ok({ received: true, linked: true });
      }

      await logTelegramEvent(db, {
        userId: codeRow.user_id,
        telegramUserId: tgUserId,
        action: "webhook_link_conflict",
        resultStatus: "conflict",
        verified: false,
        errorMessage: "Code already consumed or Telegram link conflict occurred concurrently.",
      });
      return ok({ received: true, linked: false, reason: "link_conflict" });
    }
    return ok({ received: true });
  }

  if (p === "/api/telegram/status" && m === "GET") {
    const a = await auth(req, env);
    if (a.error) return a.error;
    const link = await db
      .prepare("SELECT telegram_user_id,telegram_username,verified_at,updated_at FROM telegram_user_links WHERE user_id=?")
      .bind(a.user.uid)
      .first();
    const channels = (
      await db.prepare("SELECT * FROM telegram_channels WHERE status='active' ORDER BY sort_order,id").all()
    ).results || [];
    const memberships = (
      await db.prepare("SELECT * FROM telegram_memberships WHERE user_id=?").bind(a.user.uid).all()
    ).results || [];
    const memMap = new Map(memberships.map((x) => [x.channel_id, x]));
    const activeCode = await db
      .prepare(
        "SELECT expires_at,created_at FROM telegram_link_codes WHERE user_id=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>? ORDER BY created_at DESC LIMIT 1"
      )
      .bind(a.user.uid, now())
      .first();
    return ok({
      botConfigured: Boolean(env.TELEGRAM_BOT_TOKEN),
      webhookConfigured: Boolean(env.TELEGRAM_WEBHOOK_SECRET),
      botUsername: clean(env.TELEGRAM_BOT_USERNAME || "", 64).replace(/^@/, "") || null,
      linkMethod: "bot_deep_link",
      linked: Boolean(link),
      link: link || null,
      pendingLinkCode: activeCode ? { expiresAt: activeCode.expires_at, createdAt: activeCode.created_at } : null,
      channels: channels.map((ch) => {
        const mem = memMap.get(ch.channel_id);
        return {
          id: ch.id,
          channelId: ch.channel_id,
          title: ch.title,
          username: ch.username,
          inviteUrl: ch.invite_url,
          rewardCoins: Number(ch.reward_coins || 0),
          isRequired: Boolean(ch.is_required),
          botCanCheck: Boolean(ch.bot_can_check),
          membershipStatus: mem?.status || "not_checked",
          rewarded: Boolean(mem?.rewarded_at),
          lastCheckedAt: mem?.last_checked_at || null,
        };
      }),
    });
  }

  if (p === "/api/telegram/link-code" && m === "POST") {
    const a = await auth(req, env, true);
    if (a.error) return a.error;
    const existing = await db
      .prepare("SELECT telegram_user_id FROM telegram_user_links WHERE user_id=?")
      .bind(a.user.uid)
      .first();
    if (existing) {
      await logTelegramEvent(db, {
        userId: a.user.uid,
        telegramUserId: existing.telegram_user_id,
        action: "link_code_switch_blocked",
        resultStatus: "already_linked",
        verified: false,
        errorMessage: "Account already has a verified Telegram link; account switching is disabled.",
      });
      return fail(
        "TELEGRAM_ALREADY_LINKED_TO_USER",
        "Your account is already verified and linked to a Telegram account. Contact support to unlink.",
        409
      );
    }

    const ts = now();
    const ttl = telegramLinkCodeTtl(env);
    const expiresAt = ts + ttl;
    const rawCode = randomHex(16); // 128-bit cryptographic entropy
    const codeHash = await sha256(rawCode);

    // Revoke any previous unused codes for this user so only the latest code is active
    await db.batch([
      db
        .prepare("UPDATE telegram_link_codes SET revoked_at=? WHERE user_id=? AND used_at IS NULL AND revoked_at IS NULL")
        .bind(ts, a.user.uid),
      db
        .prepare(
          "INSERT INTO telegram_link_codes(code_hash,user_id,expires_at,used_at,used_by_telegram_id,revoked_at,created_at) VALUES(?,?,?,NULL,NULL,NULL,?)"
        )
        .bind(codeHash, a.user.uid, expiresAt, ts),
    ]);

    await logTelegramEvent(db, {
      userId: a.user.uid,
      action: "link_code_issued",
      resultStatus: "issued",
      verified: false,
    });

    let botUsername = clean(env.TELEGRAM_BOT_USERNAME || "", 64).replace(/^@/, "");
    if (!botUsername && env.TELEGRAM_BOT_TOKEN) {
      const me = await telegramApi(env, "getMe");
      if (me.ok && me.result?.username) botUsername = me.result.username;
    }

    return ok({
      code: rawCode,
      startCommand: `/start link_${rawCode}`,
      expiresAt,
      expiresInSeconds: ttl,
      botUsername: botUsername || null,
      deepLinkUrl: botUsername ? `https://t.me/${botUsername}?start=link_${rawCode}` : null,
      webhookConfigured: Boolean(env.TELEGRAM_WEBHOOK_SECRET),
    });
  }

  if (p === "/api/telegram/link" && m === "POST") {
    const a = await auth(req, env, true);
    if (a.error) return a.error;
    await logTelegramEvent(db, {
      userId: a.user.uid,
      action: "arbitrary_link_blocked",
      resultStatus: "disabled",
      verified: false,
      errorMessage: "Direct Telegram User ID linking is permanently disabled.",
    });
    return fail(
      "ARBITRARY_LINK_DISABLED",
      "Direct Telegram User ID linking is disabled. Use POST /api/telegram/link-code and complete Bot deep-link ownership verification.",
      403
    );
  }

  if (p === "/api/telegram/verify" && m === "POST") {
    const a = await auth(req, env, true);
    if (a.error) return a.error;
    const b = await body(req);
    const channelId = clean(b.channelId || b.channel_id, 128);
    if (!channelId) return fail("CHANNEL_REQUIRED", "channelId is required.");

    const suppliedTgId = clean(String(b.telegramUserId || b.telegram_user_id || ""), 32);

    const ch = await db
      .prepare("SELECT * FROM telegram_channels WHERE channel_id=? AND status='active'")
      .bind(channelId)
      .first();
    if (!ch) {
      await logTelegramEvent(db, {
        userId: a.user.uid,
        channelId,
        telegramUserId: suppliedTgId,
        action: "verify_channel_not_found",
        resultStatus: "not_found",
        verified: false,
        errorMessage: "Active Telegram channel not found.",
      });
      return fail("CHANNEL_NOT_FOUND", "Active Telegram channel not found.", 404);
    }

    const link = await db
      .prepare("SELECT telegram_user_id FROM telegram_user_links WHERE user_id=?")
      .bind(a.user.uid)
      .first();
    if (!link?.telegram_user_id) {
      await logTelegramEvent(db, {
        userId: a.user.uid,
        channelId: ch.channel_id,
        telegramUserId: suppliedTgId,
        action: "verify_unlinked_blocked",
        resultStatus: "not_linked",
        verified: false,
        errorMessage: "User attempted verification without a bot-verified Telegram link.",
      });
      return fail(
        "TELEGRAM_NOT_LINKED",
        "Verify ownership of your Telegram account using the Bot deep-link first.",
        403
      );
    }

    // Block spoofing attempts where a linked user supplies a different Telegram ID in the body
    if (suppliedTgId && suppliedTgId !== link.telegram_user_id) {
      await logTelegramEvent(db, {
        userId: a.user.uid,
        channelId: ch.channel_id,
        telegramUserId: suppliedTgId,
        action: "verify_spoofing_blocked",
        resultStatus: "spoof_attempt",
        verified: false,
        errorMessage: "Supplied telegramUserId does not match verified account link.",
      });
      return fail(
        "TELEGRAM_SPOOFING_BLOCKED",
        "Telegram User ID mismatch detected. Only your verified linked account can be checked.",
        403
      );
    }

    const tgUserId = link.telegram_user_id;

    // Live membership check via Telegram Bot API getChatMember
    const check = await verifyTelegramMembership(env, ch.channel_id, tgUserId);
    const ts = now();

    await logTelegramEvent(db, {
      userId: a.user.uid,
      channelId: ch.channel_id,
      telegramUserId: tgUserId,
      action: "verify_membership",
      resultStatus: check.status,
      verified: check.verified,
      errorMessage: check.reason || "",
    });

    const prev = await db
      .prepare("SELECT * FROM telegram_memberships WHERE user_id=? AND channel_id=?")
      .bind(a.user.uid, ch.channel_id)
      .first();

    // Update live membership status immediately while preserving rewarded_at lock
    await db
      .prepare(
        `INSERT INTO telegram_memberships(user_id,channel_id,telegram_user_id,status,last_checked_at,rewarded_at,reward_coins,last_error)
         VALUES(?,?,?,?,?,NULL,0,?)
         ON CONFLICT(user_id,channel_id) DO UPDATE SET
           telegram_user_id=excluded.telegram_user_id,
           status=excluded.status,
           last_checked_at=excluded.last_checked_at,
           last_error=excluded.last_error`
      )
      .bind(a.user.uid, ch.channel_id, tgUserId, check.status, ts, check.reason || null)
      .run();

    if (!check.verified) {
      return fail(
        "TELEGRAM_NOT_VERIFIED",
        `Membership not verified (status: ${check.status}). ${check.reason || "Join the channel and try again."}`,
        403
      );
    }

    
// Strict check: user must belong to EVERY active required Telegram channel
const reqCheck = await recheckRequiredChannelsForUser(db, env, a.user.uid);

if (!reqCheck.linked || !reqCheck.eligible) {
  return fail(
    "TELEGRAM_NOT_VERIFIED",
    reqCheck.linked
      ? `Join all required Telegram channels first: ${reqCheck.missing.join(", ")}`
      : "Link your Telegram account first.",
    403
  );
}

    // Never issue duplicate join rewards (check both user_id and telegram_user_id lock)
    const priorTgReward = await db
      .prepare(
        "SELECT 1 AS yes FROM telegram_memberships WHERE telegram_user_id=? AND channel_id=? AND rewarded_at IS NOT NULL LIMIT 1"
      )
      .bind(tgUserId, ch.channel_id)
      .first();
    const alreadyRewarded = Boolean(prev?.rewarded_at || priorTgReward);

    let rewarded = false;
    let rewardAmount = 0;
    const rewardCoins = Number(ch.reward_coins || 0);
    if (rewardCoins > 0 && !alreadyRewarded) {
      const ref = `tgjoin:${a.user.uid}:${ch.channel_id}`;
      try {
        const cr = await credit(db, a.user.uid, rewardCoins, "telegram_reward", `Telegram join: ${ch.title}`, ref, true, tzName(env));
        if (cr.credited) {
          rewarded = true;
          rewardAmount = rewardCoins;
          await db
            .prepare("UPDATE telegram_memberships SET rewarded_at=?, reward_coins=? WHERE user_id=? AND channel_id=?")
            .bind(ts, rewardCoins, a.user.uid, ch.channel_id)
            .run();
        }
      } catch (e) {
        return ok({ verified: true, status: check.status, rewarded: false, alreadyRewarded, warning: e.message });
      }
    }

    return ok({
      verified: true,
      status: check.status,
      channelId: ch.channel_id,
      rewarded,
      rewardCoins: rewardAmount,
      alreadyRewarded,
    });
  }

  // -------------------------------------------------------------------------
  // URL Shortener (Guests & Logged-In, Password Protection, Expiry)
  // -------------------------------------------------------------------------
  if ((p === "/api/links" || p === "/api/links/create") && m === "POST") {
    const b = await body(req);
    const dest = safeUrl(clean(b.destination || b.url, 2048));
    if (!dest) return fail("INVALID_URL", "Only public HTTP/HTTPS destinations are allowed.");

    const custom = clean(b.customSlug || b.customCode, 32);
    if (custom && !/^[A-Za-z0-9_-]{4,32}$/.test(custom)) {
      return fail("INVALID_SLUG", "Custom slug must be 4–32 letters, numbers, _ or -.");
    }
    const title = clean(b.title, 120);
    const user = await sessionUser(req, env);
    if (user && user.status && user.status !== "active") {
      return fail("ACCOUNT_BLOCKED", "Account disabled.", 403);
    }

    const password = clean(b.password, 128);
    if (password && password.length < 4) {
      return fail("INVALID_PASSWORD", "Link password must be at least 4 characters.");
    }
    const passwordDigest = password ? await passwordHash(password) : null;

    const expiryRaw = b.expiresAt ?? b.expires_at ?? null;
    const expiry = expiryRaw === null || expiryRaw === "" ? null : Number(expiryRaw);
    if (expiry !== null && (!Number.isSafeInteger(expiry) || expiry <= now())) {
      return fail("INVALID_EXPIRY", "Expiry must be a future Unix timestamp in seconds.");
    }

    const day = istDay(now(), tzName(env));
    let guestVisitor = "";
    if (user) {
      const limit = Number(await readSetting(db, "logged_daily_limit"));
      const count = await db
        .prepare("SELECT COUNT(*) n FROM links WHERE user_id=? AND created_at>=?")
        .bind(user.uid, istStart(day))
        .first();
      if (Number(count?.n || 0) >= limit) return fail("DAILY_LIMIT", `Daily limit ${limit} reached.`, 429);
    } else {
      const limit = Number(await readSetting(db, "guest_daily_limit"));
      guestVisitor = cookie(req, "nf_visitor") || randomHex(24);
      const hash = await sha256(`${guestVisitor}|${req.headers.get("User-Agent") || ""}`);
      const r = await db
        .prepare(
          `INSERT INTO guest_link_usage(visitor_hash,usage_date,link_count) VALUES(?,?,1)
           ON CONFLICT(visitor_hash,usage_date) DO UPDATE SET link_count=link_count+1 WHERE link_count<?`
        )
        .bind(hash, day, limit)
        .run();
      if (!r.meta.changes) return fail("GUEST_LIMIT", `Guest limit of ${limit} links per day reached.`, 429);
    }

    let slug = custom || randomHex(5);
    let inserted = false;
    const loggedLimit = Number(await readSetting(db, "logged_daily_limit"));
    for (let i = 0; i < 4; i++) {
      try {
        const ts = now();
        const uid = user?.uid ?? null;
        const ins = await db
          .prepare(
            `INSERT INTO links(user_id,slug,destination_url,password_hash,expires_at,click_count,title,status,last_clicked_at,created_at,updated_at)
             SELECT ?,?,?,?,?,0,?,'active',NULL,?,?
             WHERE ?=0 OR (SELECT COUNT(*) FROM links WHERE user_id=? AND created_at>=?)<?`
          )
          .bind(uid, slug, dest, passwordDigest, expiry, title, ts, ts, user ? 1 : 0, uid, istStart(day), loggedLimit)
          .run();
        if (ins.meta.changes === 1) {
          inserted = true;
          break;
        }
        return fail("DAILY_LIMIT", `Daily link limit (${loggedLimit}) reached.`, 429);
      } catch {
        if (custom || i === 3) return fail("SLUG_TAKEN", "That short code is already taken.", 409);
        slug = randomHex(6);
      }
    }
    if (!inserted) return fail("LINK_CREATE_FAILED", "Could not create the short link.", 500);

    const base = env.PUBLIC_SHORT_URL || env.APP_URL || u.origin;
    const h = {};
    if (!user) h["Set-Cookie"] = setCookie("nf_visitor", guestVisitor, 365 * DAY, false, env);
    return ok({ slug, shortUrl: `${base.replace(/\/$/, "")}/s/${slug}`, destination: dest, passwordProtected: !!passwordDigest }, 201, h);
  }

  if (p === "/api/user/links" && m === "GET") {
    const a = await auth(req, env);
    if (a.error) return a.error;
    const r = await db
      .prepare(
        `SELECT id,slug,destination_url,title,status,click_count,expires_at,last_clicked_at,
                CASE WHEN password_hash IS NULL THEN 0 ELSE 1 END AS password_protected
         FROM links WHERE user_id=? ORDER BY id DESC LIMIT 200`
      )
      .bind(a.user.uid)
      .all();
    return ok({ links: r.results || [] });
  }

  const linkMatch = p.match(/^\/api\/links\/([A-Za-z0-9_-]+)$/);
  if (linkMatch && ["PATCH", "DELETE"].includes(m)) {
    const a = await auth(req, env, true);
    if (a.error) return a.error;
    const link = await db.prepare("SELECT * FROM links WHERE slug=? AND user_id=?").bind(linkMatch[1], a.user.uid).first();
    if (!link) return fail("NOT_FOUND", "Link not found.", 404);
    if (m === "DELETE") {
      await db.prepare("DELETE FROM links WHERE id=?").bind(link.id).run();
      return ok({ deleted: true });
    }
    const b = await body(req);
    const dest = b.destination !== undefined ? safeUrl(clean(b.destination, 2048)) : link.destination_url;
    if (!dest) return fail("INVALID_URL", "Invalid public URL.");
    const title = b.title !== undefined ? clean(b.title, 120) : link.title;
    const status = b.status !== undefined ? (b.status === "disabled" ? "disabled" : "active") : link.status;
    let expiry = link.expires_at;
    if (b.expiresAt !== undefined || b.expires_at !== undefined) {
      const er = b.expiresAt ?? b.expires_at;
      if (er === null || er === "") expiry = null;
      else {
        expiry = Number(er);
        if (!Number.isSafeInteger(expiry) || expiry <= now()) return fail("INVALID_EXPIRY", "Expiry must be in the future.");
      }
    }
    let passwordDigest = link.password_hash;
    if (b.password !== undefined) {
      const pw = clean(b.password, 128);
      if (pw && pw.length < 4) return fail("INVALID_PASSWORD", "Password must be at least 4 characters.");
      passwordDigest = pw ? await passwordHash(pw) : null;
    }
    await db
      .prepare("UPDATE links SET destination_url=?,title=?,status=?,password_hash=?,expires_at=?,updated_at=? WHERE id=?")
      .bind(dest, title, status, passwordDigest, expiry, now(), link.id)
      .run();
    return ok({ updated: true, passwordProtected: !!passwordDigest, expiresAt: expiry });
  }

  // -------------------------------------------------------------------------
  // 3-Step Unlock Flow
  // -------------------------------------------------------------------------
  if (p.startsWith("/s/") && m === "GET") {
    const slug = p.slice(3);
    const link = await db
      .prepare("SELECT id,slug,status,expires_at,password_hash FROM links WHERE slug=?")
      .bind(slug)
      .first();
    if (!link) return fail("LINK_NOT_FOUND", "Short link not found.", 404);
    if (link.status !== "active") return fail("LINK_DISABLED", "This short link has been disabled.", 403);
    if (link.expires_at && link.expires_at <= now()) return fail("LINK_EXPIRED", "This short link has expired.", 410);
    if (link.password_hash) {
      return fail("PASSWORD_REQUIRED", "Submit the password to /api/links/{slug}/password.", 401);
    }
    const visitor = cookie(req, "nf_visitor") || randomHex(24);
    const vh = await sha256(visitor);
    const raw = randomHex(32);
    const ts = now();
    const batch = [
      db
        .prepare(
          "INSERT INTO unlock_tokens(link_id,user_id,token_hash,status,expires_at,completed_at,created_at,visitor_hash,step,step_started_at) VALUES(?,?,?,'active',?,NULL,?,?,1,NULL)"
        )
        .bind(link.id, null, await sha256(raw), ts + 3600, ts, vh),
    ];
    if (!isLikelyBot(req)) {
      batch.unshift(db.prepare("UPDATE links SET click_count=click_count+1,last_clicked_at=? WHERE id=?").bind(ts, link.id));
    }
    await db.batch(batch);
    const base = env.APP_URL || origins(env)[0] || u.origin;
    const h = new Headers({ Location: `${base.replace(/\/$/, "")}/unlock.html?token=${encodeURIComponent(raw)}` });
    h.append("Set-Cookie", setCookie("nf_visitor", visitor, 365 * DAY, false, env));
    return new Response(null, { status: 302, headers: h });
  }

  const pwLinkMatch = p.match(/^\/api\/links\/([A-Za-z0-9_-]+)\/password$/);
  if (pwLinkMatch && m === "POST") {
    const b = await body(req);
    const password = clean(b.password, 128);
    const link = await db
      .prepare("SELECT id,status,expires_at,password_hash FROM links WHERE slug=?")
      .bind(pwLinkMatch[1])
      .first();
    if (!link) return fail("LINK_NOT_FOUND", "Short link not found.", 404);
    if (link.status !== "active") return fail("LINK_DISABLED", "Link disabled.", 403);
    if (link.expires_at && link.expires_at <= now()) return fail("LINK_EXPIRED", "Link expired.", 410);
    if (!link.password_hash) return fail("PASSWORD_NOT_SET", "Link has no password.", 409);
    if (!password || !(await verifyPassword(password, link.password_hash))) {
      return fail("PASSWORD_INCORRECT", "Incorrect link password.", 401);
    }
    const visitor = cookie(req, "nf_visitor") || randomHex(24);
    const vh = await sha256(visitor);
    const raw = randomHex(32);
    const ts = now();
    const batch = [
      db
        .prepare(
          "INSERT INTO unlock_tokens(link_id,user_id,token_hash,status,expires_at,completed_at,created_at,visitor_hash,step,step_started_at) VALUES(?,?,?,'active',?,NULL,?,?,1,NULL)"
        )
        .bind(link.id, null, await sha256(raw), ts + 3600, ts, vh),
    ];
    if (!isLikelyBot(req)) {
      batch.unshift(db.prepare("UPDATE links SET click_count=click_count+1,last_clicked_at=? WHERE id=?").bind(ts, link.id));
    }
    await db.batch(batch);
    const base = env.APP_URL || origins(env)[0] || u.origin;
    return ok(
      { passwordAccepted: true, unlockUrl: `${base.replace(/\/$/, "")}/unlock.html?token=${encodeURIComponent(raw)}` },
      200,
      { "Set-Cookie": setCookie("nf_visitor", visitor, 365 * DAY, false, env) }
    );
  }

  const unlockRow = async (raw) =>
    db
      .prepare("SELECT * FROM unlock_tokens WHERE token_hash=? AND visitor_hash=? AND status='active' AND expires_at>?")
      .bind(await sha256(raw), await sha256(cookie(req, "nf_visitor")), now())
      .first();

  if ((p === "/api/unlock/status" || p === "/api/links/unlock/status") && m === "GET") {
    const raw = u.searchParams.get("token") || "";
    if (!raw || !cookie(req, "nf_visitor")) return fail("UNLOCK_INVALID", "Missing unlock token.", 401);
    const r = await unlockRow(raw);
    if (!r) return fail("UNLOCK_EXPIRED", "Unlock token invalid or expired.", 401);
    return ok({
      step: r.step,
      requiredSeconds: r.step === 1 ? 0 : Number(await readSetting(db, r.step === 2 ? "unlock_step_2_seconds" : "unlock_step_3_seconds")),
      stepStartedAt: r.step_started_at,
      totalSteps: 3,
    });
  }

  if ((p === "/api/unlock/start" || p === "/api/links/unlock/start") && m === "POST") {
    const b = await body(req);
    const r = await unlockRow(clean(b.token, 128));
    if (!r) return fail("UNLOCK_EXPIRED", "Unlock token invalid or expired.", 401);
    if (r.step === 1) return ok({ step: 1, startedAt: now(), requiredSeconds: 0 });
    const reqSec = Number(await readSetting(db, r.step === 2 ? "unlock_step_2_seconds" : "unlock_step_3_seconds"));
    if (r.step_started_at) return ok({ step: r.step, startedAt: r.step_started_at, requiredSeconds: reqSec });
    const ts = now();
    await db
      .prepare("UPDATE unlock_tokens SET step_started_at=? WHERE id=? AND step_started_at IS NULL AND step=?")
      .bind(ts, r.id, r.step)
      .run();
    return ok({ step: r.step, startedAt: ts, requiredSeconds: reqSec });
  }

  if ((p === "/api/unlock/complete" || p === "/api/links/unlock/step") && m === "POST") {
    const b = await body(req);
    const r = await unlockRow(clean(b.token, 128));
    if (!r) return fail("UNLOCK_EXPIRED", "Unlock token invalid or expired.", 401);
    const reqSec = Number(await readSetting(db, r.step === 2 ? "unlock_step_2_seconds" : "unlock_step_3_seconds"));
    if (r.step > 1 && (!r.step_started_at || now() - r.step_started_at < reqSec)) {
      return fail("WAIT_REQUIRED", "Please wait for the server timer.", 409);
    }
    if (r.step < 3) {
      const next = r.step + 1;
      const adv = await db
        .prepare("UPDATE unlock_tokens SET step=?,step_started_at=NULL WHERE id=? AND step=? AND status='active'")
        .bind(next, r.id, r.step)
        .run();
      if (adv.meta.changes !== 1) return fail("UNLOCK_STEP_CONFLICT", "Unlock step already advanced.", 409);
      return ok({ completedStep: r.step, nextStep: next });
    }
    const link = await db.prepare("SELECT destination_url FROM links WHERE id=? AND status='active'").bind(r.link_id).first();
    if (!link) return fail("LINK_UNAVAILABLE", "Destination unavailable.", 404);
    const done = await db
      .prepare("UPDATE unlock_tokens SET status='completed',completed_at=? WHERE id=? AND status='active'")
      .bind(now(), r.id)
      .run();
    if (done.meta.changes !== 1) return fail("UNLOCK_USED", "Unlock token already used.", 409);
    return ok({ completed: true, destination: link.destination_url });
  }

  // -------------------------------------------------------------------------
  // Spin Wheel (Server RNG, Admin Enable/Disable, Daily Limit, Cap Guard)
  // -------------------------------------------------------------------------
  if (p === "/api/spin" && m === "GET") {
    const a = await auth(req, env);
    if (a.error) return a.error;
    const day = istDay(now(), tzName(env));
    const [enabled, limit, r, pr] = await Promise.all([
      readSetting(db, "spin_wheel_enabled"),
      readSetting(db, "daily_spin_limit"),
      db.prepare("SELECT COUNT(*) n FROM spin_history WHERE user_id=? AND created_at>=?").bind(a.user.uid, istStart(day)).first(),
      db.prepare("SELECT id,title,reward_coins,probability FROM spin_prizes WHERE status='active' ORDER BY sort_order,id").all(),
    ]);
    return ok({
      enabled: Boolean(enabled),
      used: Number(r?.n || 0),
      limit: Number(limit || 0),
      prizes: pr.results || [],
    });
  }

  if (p === "/api/spin" && m === "POST") {
    const a = await auth(req, env, true);
    if (a.error) return a.error;
    if (!(await readSetting(db, "spin_wheel_enabled"))) {
      return fail("SPIN_DISABLED", "Spin wheel is currently disabled by the administrator.", 403);
    }
    const day = istDay(now(), tzName(env));
    const start = istStart(day);
    const limit = Number(await readSetting(db, "daily_spin_limit"));
    const cnt = await db
      .prepare("SELECT COUNT(*) n FROM spin_history WHERE user_id=? AND created_at>=?")
      .bind(a.user.uid, start)
      .first();
    if (Number(cnt?.n || 0) >= limit) return fail("SPIN_LIMIT", "Daily spin limit reached.", 429);

    // Strictly server-side RNG — ignores any prizeId or rewardCoins in request body
    const rows = (
      await db.prepare("SELECT id,title,reward_coins,probability FROM spin_prizes WHERE status='active' AND probability>0 ORDER BY sort_order,id").all()
    ).results || [];
    const total = rows.reduce((s, x) => s + Math.max(0, Number(x.probability)), 0);
    if (!total) return fail("NO_PRIZES", "No active spin prizes.", 503);

    let pick = secureRandomFloat() * total;
    let prize = rows[rows.length - 1];
    for (const x of rows) {
      pick -= Number(x.probability);
      if (pick < 0) {
        prize = x;
        break;
      }
    }

    const amount = Math.max(0, Math.floor(Number(prize.reward_coins) || 0));
    const ref = `spin:${a.user.uid}:${randomHex(12)}`;
    const ts = now();
    const cap = normalizeCap(await readSetting(db, "daily_earning_cap"), HARD_DAILY_CAP);

    try {
      
let result;

if (amount > 0) {
  result = await db.batch([
    db.prepare(
      `UPDATE users SET coins=coins+?
       WHERE id=? AND COALESCE(status,'active')='active'
         AND (SELECT COUNT(*) FROM spin_history
              WHERE user_id=? AND created_at>=?)<?
         AND (SELECT COALESCE(SUM(amount),0) FROM coin_transactions
              WHERE user_id=? AND amount>0
                AND type IN (${CAPPED_TYPES_SQL})
                AND created_at>=?)+?<=?
         AND NOT EXISTS(
           SELECT 1 FROM coin_transactions WHERE reference_id=?
         )`
    ).bind(
      amount, a.user.uid,
      a.user.uid, start, limit,
      a.user.uid, start, amount, cap,
      ref
    ),
    db.prepare(
      `INSERT INTO coin_transactions
       (user_id,amount,type,reason,reference_id,created_at)
       SELECT ?,?,'spin_reward',?,?,? WHERE changes()>0`
    ).bind(
      a.user.uid, amount, `Spin: ${prize.title}`, ref, ts
    ),
    db.prepare(
      `INSERT INTO spin_history(user_id,prize_id,reward_coins,created_at)
       SELECT ?,?,?,? WHERE changes()>0`
    ).bind(a.user.uid, prize.id, amount, ts),
  ]);
} else {
  result = await db.batch([
    db.prepare(
      `INSERT INTO spin_history(user_id,prize_id,reward_coins,created_at)
       SELECT ?,?,?,?
       WHERE (SELECT COUNT(*) FROM spin_history
              WHERE user_id=? AND created_at>=?)<?
         AND (SELECT COALESCE(SUM(amount),0) FROM coin_transactions
              WHERE user_id=? AND amount>0
                AND type IN (${CAPPED_TYPES_SQL})
                AND created_at>=?)<=?`
    ).bind(
      a.user.uid, prize.id, amount, ts,
      a.user.uid, start, limit,
      a.user.uid, start, cap
    ),
  ]);
}

if (amount > 0) {
  if (result[0]?.meta?.changes !== 1) {
    const totalEarned = await db
      .prepare(
        `SELECT COALESCE(SUM(amount),0) n
         FROM coin_transactions
         WHERE user_id=? AND amount>0
           AND type IN (${CAPPED_TYPES_SQL})
           AND created_at>=?`
      )
      .bind(a.user.uid, start)
      .first();

    if (Number(totalEarned?.n || 0) + amount > cap) {
      return fail("DAILY_EARNING_CAP", "Daily earning cap reached.", 429);
    }
    return fail("SPIN_LIMIT", "Daily spin limit reached.", 429);
  }

  if (
    result[1]?.meta?.changes !== 1 ||
    result[2]?.meta?.changes !== 1
  ) {
    return fail("SPIN_FAILED", "Spin reward could not be recorded.", 500);
  }
} else if (result[0]?.meta?.changes !== 1) {
  return fail("SPIN_LIMIT", "Daily spin limit reached.", 429);
}
      if (amount > 0 && result[1]?.meta?.changes !== 1) return fail("SPIN_FAILED", "Spin reward could not be recorded.", 500);
      if (amount > 0 && result[2]?.meta?.changes !== 1) return fail("SPIN_FAILED", "User balance could not be updated.", 500);
      return ok({
        prize: { id: prize.id, title: prize.title, rewardCoins: amount },
        balance: Number(a.user.coins) + amount,
        used: Number(cnt?.n || 0) + 1,
        limit,
      });
    } catch {
      return fail("SPIN_FAILED", "Spin could not be completed.", 500);
    }
  }

  if (p === "/api/spin/history" && m === "GET") {
    const a = await auth(req, env);
    if (a.error) return a.error;
    const r = await db
      .prepare(
        `SELECT sh.id, sh.prize_id, sp.title AS prize_title, sh.reward_coins, sh.created_at
         FROM spin_history sh
         LEFT JOIN spin_prizes sp ON sp.id=sh.prize_id
         WHERE sh.user_id=? ORDER BY sh.created_at DESC LIMIT 50`
      )
      .bind(a.user.uid)
      .all();
    return ok({ history: r.results || [] });
  }

  // -------------------------------------------------------------------------
  // Missions (Fixed Duplicate-Row JOIN Bug, Progress Tracking, Claim History)
  // -------------------------------------------------------------------------
  if (p === "/api/missions" && m === "GET") {
    const a = await auth(req, env);
    if (a.error) return a.error;
    const ts = now();
    const today = istDay(ts, tzName(env));
    const r = await db
      .prepare(
        `SELECT m.id,m.title,m.description,m.reward_coins,m.mission_type,m.verification_method,
                m.start_at,m.end_at,m.daily_limit,m.total_limit,
                (SELECT COUNT(*) FROM mission_claims mc WHERE mc.mission_id=m.id AND mc.user_id=? AND mc.claim_date=?) AS today_claims,
                (SELECT COUNT(*) FROM mission_claims mc WHERE mc.mission_id=m.id AND mc.user_id=?) AS total_claims,
                (SELECT COUNT(*) FROM mission_claims mc WHERE mc.mission_id=m.id AND mc.user_id=? AND mc.status='pending') AS pending_claims,
                (SELECT COUNT(*) FROM mission_claims mc WHERE mc.mission_id=m.id AND mc.user_id=? AND mc.status='approved') AS approved_claims,
                (SELECT mc.status FROM mission_claims mc WHERE mc.mission_id=m.id AND mc.user_id=? ORDER BY mc.id DESC LIMIT 1) AS claim_status
         FROM missions m
         WHERE m.status='active'
           AND (m.start_at IS NULL OR CAST(m.start_at AS INTEGER)<=?)
           AND (m.end_at IS NULL OR CAST(m.end_at AS INTEGER)>=?)
         ORDER BY m.id DESC`
      )
      .bind(a.user.uid, today, a.user.uid, a.user.uid, a.user.uid, a.user.uid, ts, ts)
      .all();
    return ok({ missions: r.results || [] });
  }

  if (p === "/api/user/missions/history" && m === "GET") {
    const a = await auth(req, env);
    if (a.error) return a.error;
    const r = await db
      .prepare(
        `SELECT mc.id,mc.mission_id,m.title AS mission_title,mc.claim_date,mc.status,mc.reward_coins,mc.proof,mc.reviewed_at
         FROM mission_claims mc
         JOIN missions m ON m.id=mc.mission_id
         WHERE mc.user_id=?
         ORDER BY mc.id DESC LIMIT 100`
      )
      .bind(a.user.uid)
      .all();
    return ok({ claims: r.results || [] });
  }

  const mc = p.match(/^\/api\/missions\/(\d+)\/(claim|proof)$/);
  if (mc && m === "POST") {
    const a = await auth(req, env, true);
    if (a.error) return a.error;
    const b = await body(req);
    const id = Number(mc[1]);
    const mission = await db.prepare("SELECT * FROM missions WHERE id=? AND status='active'").bind(id).first();
    if (!mission) return fail("MISSION_NOT_FOUND", "Mission unavailable.", 404);
    const current = now();
    if (
      (mission.start_at !== null && mission.start_at !== undefined && Number(mission.start_at) > current) ||
      (mission.end_at !== null && mission.end_at !== undefined && Number(mission.end_at) < current)
    ) {
      return fail("MISSION_NOT_ACTIVE", "Mission is outside its active dates.", 409);
    }

    const proof = clean(b.proof || "", 2000);
    const date = istDay(current, tzName(env));
    if (mission.verification_method !== "automatic" && String(mission.mission_type || "").toLowerCase() !== "telegram" && !proof) {
      return fail("PROOF_REQUIRED", "Please provide mission proof.");
    }
    if (mission.verification_method === "automatic" && !env.MISSION_CALLBACK_SECRET) {
      return fail("AUTO_VERIFICATION_UNAVAILABLE", "Automatic mission verification is not configured.", 503);
    }

    // Strict Telegram recheck for Telegram or protected missions
    if (String(mission.mission_type || "").toLowerCase() === "telegram") {
      const recheck = await recheckRequiredChannelsForUser(db, env, a.user.uid);
      if (!recheck.linked) {
        return fail("TELEGRAM_NOT_LINKED", "Link your Telegram account first to claim Telegram missions.", 403);
      }
      if (!recheck.eligible) {
        return fail(
          "TELEGRAM_NOT_VERIFIED",
          `Join all required Telegram channels first: ${recheck.missing.join(", ")}`,
          403
        );
      }
    }

    const ins = await db
      .prepare(
        `INSERT INTO mission_claims(mission_id,user_id,claim_date,status,reward_coins,proof,reviewed_by,reviewed_at)
         SELECT ?,?,?,'pending',?,?,NULL,NULL
         WHERE (? IS NULL OR (SELECT COUNT(*) FROM mission_claims WHERE mission_id=? AND user_id=? AND claim_date=?)<?)
           AND (? IS NULL OR (SELECT COUNT(*) FROM mission_claims WHERE mission_id=? AND user_id=?)<?)`
      )
      .bind(
        id,
        a.user.uid,
        date,
        Number(mission.reward_coins),
        proof || (String(mission.mission_type || "").toLowerCase() === "telegram" ? "telegram_verified" : ""),
        mission.daily_limit,
        id,
        a.user.uid,
        date,
        mission.daily_limit === null ? Number.MAX_SAFE_INTEGER : Number(mission.daily_limit),
        mission.total_limit,
        id,
        a.user.uid,
        mission.total_limit === null ? Number.MAX_SAFE_INTEGER : Number(mission.total_limit)
      )
      .run();
    if (ins.meta.changes !== 1) return fail("MISSION_LIMIT", "Mission claim limit reached.", 429);
    return ok({ submitted: true, claimId: ins.meta.last_row_id, status: "pending" }, 201);
  }

  // -------------------------------------------------------------------------
  // Withdrawals (Configurable Methods, Daily Redemption Cap, Idempotency, Audit)
  // -------------------------------------------------------------------------
  if (p === "/api/withdrawals" && m === "GET") {
    const a = await auth(req, env);
    if (a.error) return a.error;
    const [r, min, max, redeemCap, rate, methods, wallet] = await Promise.all([
      db
        .prepare(
          `SELECT id,coins,amount_inr,payment_method,payment_details,
                  status,admin_note,created_at,updated_at,processed_at
           FROM withdrawals WHERE user_id=? ORDER BY created_at DESC LIMIT 100`
        )
        .bind(a.user.uid)
        .all(),
      readSetting(db, "minimum_withdrawal"),
      readSetting(db, "maximum_withdrawal"),
      readSetting(db, "daily_redemption_cap"),
      readSetting(db, "coins_per_rupee"),
      readSetting(db, "payment_methods"),
      getWalletSummary(db, a.user.uid, tzName(env)),
    ]);
    return ok({
      config: {
        minimumWithdrawal: Number(min),
        maximumWithdrawal: normalizeCap(max, HARD_DAILY_CAP),
        dailyRedemptionCap: normalizeCap(redeemCap, HARD_DAILY_CAP),
        coinsPerRupee: Number(rate),
        paymentMethods: Array.isArray(methods) ? methods : DEFAULTS.payment_methods,
      },
      wallet,
      withdrawals: (r.results || []).map((row) => ({ ...row, payment_details: maskPaymentDetails(row.payment_details) })),
    });
  }

  if (p === "/api/withdrawals" && m === "POST") {
    const a = await auth(req, env, true);
    if (a.error) return a.error

    const b = await body(req);
    const coins = Number(b.coins);
    const method = clean(b.paymentMethod, 40);
    const details = clean(b.paymentDetails, 1000);
    const [minRaw, maxRaw, redeemCapRaw, rateRaw, methodsRaw] = await Promise.all([
      readSetting(db, "minimum_withdrawal"),
      readSetting(db, "maximum_withdrawal"),
      readSetting(db, "daily_redemption_cap"),
      readSetting(db, "coins_per_rupee"),
      readSetting(db, "payment_methods"),
    ]);
    const min = Number(minRaw);
    const max = normalizeCap(maxRaw, HARD_DAILY_CAP);
    const redeemCap = normalizeCap(redeemCapRaw, HARD_DAILY_CAP);
    const rate = Math.max(1, Number(rateRaw || 50));
    const allowedMethods = Array.isArray(methodsRaw) && methodsRaw.length ? methodsRaw : DEFAULTS.payment_methods;

    if (!Number.isSafeInteger(coins) || coins < min || coins > max) {
      return fail("INVALID_AMOUNT", `Withdrawal must be between ${min} and ${max} coins.`);
    }
    if (!allowedMethods.includes(method) || !details || details.length < 4) {
      return fail("INVALID_PAYMENT", `Select a supported payment method (${allowedMethods.join(", ")}) and enter valid details.`);
    }
    if (method === "UPI" && !/^[a-zA-Z0-9._-]{2,64}@[a-zA-Z]{2,32}$/.test(details)) {
      return fail("INVALID_UPI", "Enter a valid UPI ID (e.g., name@upi).");
    }

    if (!env.PAYMENT_ENCRYPTION_KEY || String(env.PAYMENT_ENCRYPTION_KEY).trim().length < 16) {
      return fail("SERVER_MISCONFIGURED", "Payment encryption is not configured on the server.", 503);
    }

    const ts = now();
    const dayStart = istStart(istDay(ts, tzName(env)));
    
    // Idempotency check — must run before duplicate withdrawal check
    const idemCheck = await checkIdempotency(
      db,
      a.user.uid,
      "POST:/api/withdrawals",
      req.headers.get("Idempotency-Key")
    );

    if (idemCheck?.invalid) {
      return fail(
        "INVALID_IDEMPOTENCY_KEY",
        "Idempotency-Key must be 8–128 safe characters."
      );
    }

    if (idemCheck?.hit) {
      return new Response(idemCheck.body, {
        status: idemCheck.status,
        headers: JSON_HEADERS
      });
    } 

    // Prevent duplicate identical pending withdrawal within 5 minutes
    const recentDupe = await db
      .prepare("SELECT id FROM withdrawals WHERE user_id=? AND coins=? AND payment_method=? AND status='pending' AND created_at>=?")
      .bind(a.user.uid, coins, method, ts - 300)
      .first();
    if (recentDupe) {
      return fail("DUPLICATE_WITHDRAWAL", "An identical pending withdrawal was submitted recently. Wait 5 minutes.", 409);
    }

    
    // Enforce daily redemption cap
    const redeemedTodayRow = await db
      .prepare(
        "SELECT COALESCE(SUM(coins),0) n FROM withdrawals WHERE user_id=? AND status IN ('pending','approved','paid') AND created_at>=?"
      )
      .bind(a.user.uid, dayStart)
      .first();

    if (Number(redeemedTodayRow?.n || 0) + coins > redeemCap) {
      return fail(
        "DAILY_REDEMPTION_CAP",
        `Daily redemption cap of ${redeemCap} coins exceeded.`,
        429
      );
    }

    // Encrypt payment details
    let encryptedDetails;
    try {
      encryptedDetails = await encryptPaymentDetails(
        details,
        env.PAYMENT_ENCRYPTION_KEY
      );
    } catch {
      return fail(
        "ENCRYPTION_FAILED",
        "Could not securely encrypt payment details.",
        500
      );
    }

    const amount = Number((coins / rate).toFixed(2));
    const ref = `withdrawal:${a.user.uid}:${randomHex(12)}`;

    try {

      // Atomic daily redemption cap + coin reservation + ledger + withdrawal insert in a single D1 batch.
      // Pending, approved, and paid withdrawals count toward the cap; rejected withdrawals release the allowance.
      const tx = await db.batch([
        db
          .prepare(
            `UPDATE users
             SET coins=coins-?
             WHERE id=?
               AND coins>=?
               AND COALESCE(status,'active')='active'
               AND (
                 SELECT COALESCE(SUM(coins),0)
                 FROM withdrawals
                 WHERE user_id=?
                   AND status IN ('pending','approved','paid')
                   AND created_at>=?
               ) + ? <= ?`
          )
          .bind(coins, a.user.uid, coins, a.user.uid, dayStart, coins, redeemCap),
        db
          .prepare(
            "INSERT INTO coin_transactions(user_id,amount,type,reason,reference_id,created_at) SELECT ?,?,'withdrawal_reserve','Withdrawal request',?,? WHERE changes()>0"
          )
          .bind(a.user.uid, -coins, ref, ts),
        db
          .prepare(
            "INSERT INTO withdrawals(user_id,coins,amount_inr,payment_method,payment_details,status,admin_note,created_at,updated_at,processed_at) SELECT ?,?,?,?,?,'pending',NULL,?,?,NULL WHERE changes()>0"
          )
          .bind(a.user.uid, coins, amount, method, encryptedDetails, ts, ts),
      ]);
      if (tx[0]?.meta?.changes !== 1 || tx[1]?.meta?.changes !== 1 || tx[2]?.meta?.changes !== 1) {
        if (tx[0]?.meta?.changes !== 1) {
          const capAfter = await db
            .prepare("SELECT COALESCE(SUM(coins),0) n FROM withdrawals WHERE user_id=? AND status IN ('pending','approved','paid') AND created_at>=?")
            .bind(a.user.uid, dayStart)
            .first();
          if (Number(capAfter?.n || 0) + coins > redeemCap) {
            return fail("DAILY_REDEMPTION_CAP", `Daily redemption cap of ${redeemCap} coins exceeded.`, 429);
          }
        }
        return fail("WITHDRAWAL_FAILED", "Insufficient balance or request could not be recorded.", 409);
      }
      const wdId = tx[2].meta.last_row_id;
      await logWithdrawalAudit(db, wdId, `user:${a.user.uid}`, "", "pending", `Requested ${coins} coins (₹${amount}) via ${method}`);
      const payload = { ok: true, requested: true, id: wdId, coins, amountInr: amount, status: "pending" };
      await saveIdempotency(db, idemCheck?.key, a.user.uid, "POST:/api/withdrawals", 201, payload);
      return json(payload, 201);
    } catch {
      return fail("WITHDRAWAL_FAILED", "Withdrawal request could not be completed.", 409);
    }
  }

  // -------------------------------------------------------------------------
  // Ads System (Strict Normal vs Rewarded Separation + Daily Limits + HMAC)
  // -------------------------------------------------------------------------
  if (
    p === "/api/ads" ||
    p === "/api/ads/verify" ||
    p === "/api/ads/reward-callback" ||
    p === "/api/ads/event" ||
    p === "/api/admin/ads" ||
    p.startsWith("/api/admin/ads/")
  ) {
    await ensureAdTables(db);
  }

  if (p === "/api/ads" && m === "GET") {
    const device = clean(u.searchParams.get("device"), 20) || "all";
    const r = await db
      .prepare(
        `SELECT s.slot_key,s.network,s.ad_code,s.placement,s.device,s.frequency,s.reward_coins,
                COALESCE(m.ad_type, CASE WHEN s.reward_coins > 0 THEN 'rewarded' ELSE 'normal' END) AS ad_type,
                COALESCE(m.daily_limit, 0) AS daily_limit,
                COALESCE(m.title, '') AS title
         FROM ad_slots s
         LEFT JOIN ad_slot_meta m ON m.slot_key=s.slot_key
         WHERE s.status='active' AND (s.device='all' OR s.device=?)
         ORDER BY s.slot_key`
      )
      .bind(device)
      .all();
    const all = r.results || [];
    const rewardedEnabled = Boolean(await readSetting(db, "ad_reward_enabled"));
    return ok({
      rewardedEnabled,
      ads: all,
      normalAds: all.filter((x) => x.ad_type !== "rewarded"),
      rewardedAds: rewardedEnabled ? all.filter((x) => x.ad_type === "rewarded" && Number(x.reward_coins) > 0) : [],
    });
  }

  if ((p === "/api/ads/verify" || p === "/api/ads/reward-callback") && m === "POST") {
    if (!(await readSetting(db, "ad_reward_enabled"))) {
      return fail("AD_REWARD_DISABLED", "Rewarded ads are disabled by the administrator.", 403);
    }
    const raw = await req.text();
    if (raw.length > MAX_CALLBACK_BODY) return fail("BAD_CALLBACK", "Callback body is too large.", 413);
    if (!(await verifySignedHeader(req, "X-AD-SIGNATURE", env.AD_REWARD_CALLBACK_SECRET, raw))) {
      return fail("CALLBACK_SIGNATURE_INVALID", "Trusted ad callback signature is invalid or not configured.", 401);
    }
    let b;
    try {
      b = JSON.parse(raw);
    } catch {
      return fail("BAD_CALLBACK", "Invalid callback JSON.");
    }
    const eventId = clean(b.eventId || b.event_id, 128);
    const slotKey = clean(b.slotKey || b.slot_key, 80);
    const userId = Number(b.userId || b.user_id);
    if (!/^[A-Za-z0-9._:-]{8,128}$/.test(eventId) || !Number.isSafeInteger(userId) || userId <= 0 || !slotKey) {
      return fail("BAD_CALLBACK", "eventId, userId and slotKey are required.");
    }

    const slot = await db
      .prepare(
        `SELECT s.reward_coins, s.status,
                COALESCE(m.ad_type, CASE WHEN s.reward_coins > 0 THEN 'rewarded' ELSE 'normal' END) AS ad_type,
                COALESCE(m.daily_limit, 0) AS daily_limit
         FROM ad_slots s
         LEFT JOIN ad_slot_meta m ON m.slot_key=s.slot_key
         WHERE s.slot_key=?`
      )
      .bind(slotKey)
      .first();
    if (!slot || slot.status !== "active" || slot.ad_type !== "rewarded" || Number(slot.reward_coins) <= 0) {
      return fail("AD_SLOT_NOT_REWARDABLE", "This ad slot is not an active rewarded placement.", 409);
    }

    const existing = await db.prepare("SELECT status FROM ad_reward_events WHERE event_id=?").bind(eventId).first();
    if (existing?.status === "paid") return ok({ credited: false, duplicate: true });
    if (existing?.status === "pending") return fail("EVENT_PROCESSING", "This ad event is already being processed.", 409);

        // Atomically reserve the ad reward against the per-slot daily limit.
    // Pending + paid events both consume a slot's daily allowance.
    const dailyLimit = Math.max(0, Math.floor(Number(slot.daily_limit) || 0));
    const reserveTime = now();
    const dayStart = istStart(istDay(reserveTime, tzName(env)));

    let reserve;

    if (existing?.status === "failed") {
      reserve = await db
        .prepare(
          `UPDATE ad_reward_events
           SET status='pending',
               user_id=?,
               slot_key=?,
               reward_coins=?,
               created_at=?
           WHERE event_id=?
             AND status='failed'
             AND (
               ? <= 0
               OR (
                 SELECT COUNT(*)
                 FROM ad_reward_events
                 WHERE user_id=?
                   AND slot_key=?
                   AND status IN ('pending','paid')
                   AND created_at>=?
                   AND event_id<>?
               ) < ?
             )`
        )
      .bind(
  userId,
  slotKey,
  Number(slot.reward_coins),
  reserveTime,
  eventId,
  dailyLimit,
  userId,
  slotKey,
  dayStart,
  eventId,
  dailyLimit
)
.run();
    } else {
      reserve = await db
        .prepare(
          `INSERT OR IGNORE INTO ad_reward_events
             (event_id,user_id,slot_key,reward_coins,status,created_at)
           SELECT ?,?,?,?,'pending',?
           WHERE
             ? <= 0
             OR (
               SELECT COUNT(*)
               FROM ad_reward_events
               WHERE user_id=?
                 AND slot_key=?
                 AND status IN ('pending','paid')
                 AND created_at>=?
             ) < ?`
        )
        .bind(
          eventId,
          userId,
          slotKey,
          Number(slot.reward_coins),
          reserveTime,
          dailyLimit,
          userId,
          slotKey,
          dayStart,
          dailyLimit
        )
        .run();
    }

    if (reserve.meta.changes !== 1) {
  const latest = await db
    .prepare("SELECT status FROM ad_reward_events WHERE event_id=?")
    .bind(eventId)
    .first();

  if (latest?.status === "paid") {
    return ok({ credited: false, duplicate: true });
  }

  if (latest?.status === "pending") {
    return fail(
      "EVENT_PROCESSING",
      "This ad event is already being processed.",
      409
    );
  }

  if (dailyLimit > 0) {
    const usedToday = await db
      .prepare(
        `SELECT COUNT(*) n
         FROM ad_reward_events
         WHERE user_id=?
           AND slot_key=?
           AND status IN ('pending','paid')
           AND created_at>=?`
      )
      .bind(userId, slotKey, dayStart)
      .first();

    if (Number(usedToday?.n || 0) >= dailyLimit) {
      return fail(
        "AD_DAILY_LIMIT",
        "Daily reward limit for this ad slot reached.",
        429
      );
    }
  }

  return fail(
    "EVENT_DUPLICATE",
    "This ad event could not be reserved.",
    409
  );
}
    try {
      const cr = await credit(db, userId, Number(slot.reward_coins), "ad_reward", `Verified rewarded ad: ${slotKey}`, `ad:${eventId}`, true, tzName(env));
      await db.prepare("UPDATE ad_reward_events SET status='paid' WHERE event_id=? AND status='pending'").bind(eventId).run();
      return ok({ credited: !cr.duplicate, duplicate: !!cr.duplicate, rewardCoins: Number(slot.reward_coins) });
    } catch {
      await db.prepare("UPDATE ad_reward_events SET status='failed' WHERE event_id=? AND status='pending'").bind(eventId).run();
      return fail("AD_REWARD_FAILED", "Reward could not be credited; check daily cap and user account.", 409);
    }
  }
  
  // Normal & rewarded ad analytics — NEVER credits coins
  if (p === "/api/ads/event" && m === "POST") {
    const b = await body(req);
    const slotKey = clean(b.slotKey || b.slot_key, 80);
    const eventType =
      b.eventType === "click"
        ? "click"
        : b.eventType === "impression"
          ? "impression"
          : "";

    if (!slotKey || !eventType) {
      return fail(
        "INVALID_AD_EVENT",
        "slotKey and eventType ('impression' or 'click') are required."
      );
    }

    // Only allow events for active ad slots
    const slot = await db
      .prepare("SELECT slot_key FROM ad_slots WHERE slot_key=? AND status='active'")
      .bind(slotKey)
      .first();

    if (!slot) {
      return fail("AD_SLOT_UNAVAILABLE", "This ad slot is not active.", 404);
    }

    const uSession = await sessionUser(req, env);

    await db
      .prepare(
        "INSERT INTO ad_events(slot_key,event_type,user_id,created_at) VALUES(?,?,?,?)"
      )
      .bind(slotKey, eventType, uSession?.uid ?? null, now())
      .run();

    return ok({ recorded: true, credited: false });
  }

  // -------------------------------------------------------------------------
  // Signed Automatic Mission Callback
  // -------------------------------------------------------------------------
  if (p === "/api/missions/verify-callback" && m === "POST") {
    await ensureMissionEventTable(db);
    const raw = await req.text();
    if (raw.length > MAX_CALLBACK_BODY) return fail("BAD_CALLBACK", "Callback body is too large.", 413);
    if (!(await verifySignedHeader(req, "X-MISSION-SIGNATURE", env.MISSION_CALLBACK_SECRET, raw))) {
      return fail("CALLBACK_SIGNATURE_INVALID", "Trusted mission callback signature is invalid or not configured.", 401);
    }
    let b;
    try {
      b = JSON.parse(raw);
    } catch {
      return fail("BAD_CALLBACK", "Invalid callback JSON.");
    }
    const eventId = clean(b.eventId || b.event_id, 128);
    const claimId = Number(b.claimId || b.claim_id);
    const status = b.status === "approved" ? "approved" : b.status === "rejected" ? "rejected" : "";
    if (!/^[A-Za-z0-9._:-]{8,128}$/.test(eventId) || !Number.isSafeInteger(claimId) || claimId <= 0 || !status) {
      return fail("BAD_CALLBACK", "eventId, claimId and approved/rejected status are required.");
    }

    const event = await db
      .prepare("INSERT OR IGNORE INTO mission_verification_events(event_id,claim_id,status,created_at) VALUES(?,?,?,?)")
      .bind(eventId, claimId, status, now())
      .run();
    if (event.meta.changes !== 1) return fail("EVENT_DUPLICATE", "This verification event was already processed.", 409);

    const row = await db
      .prepare("SELECT mc.*,m.verification_method FROM mission_claims mc JOIN missions m ON m.id=mc.mission_id WHERE mc.id=?")
      .bind(claimId)
      .first();
    if (!row || row.status !== "pending" || row.verification_method !== "automatic") {
      await db.prepare("DELETE FROM mission_verification_events WHERE event_id=?").bind(eventId).run();
      return fail("CLAIM_NOT_ELIGIBLE", "Claim is missing, already reviewed, or not automatic.", 409);
    }

    const ts = now();
    if (status === "rejected") {
      const rr = await db
        .prepare("UPDATE mission_claims SET status='rejected',reviewed_at=? WHERE id=? AND status='pending'")
        .bind(ts, claimId)
        .run();
      if (rr.meta.changes !== 1) {
        await db.prepare("DELETE FROM mission_verification_events WHERE event_id=?").bind(eventId).run();
        return fail("CLAIM_NOT_PENDING", "Claim already reviewed.", 409);
      }
    } else {
      const missionRow = await db.prepare("SELECT mission_type FROM missions WHERE id=?").bind(row.mission_id).first();
      if (String(missionRow?.mission_type || "").toLowerCase() === "telegram") {
        const recheck = await recheckRequiredChannelsForUser(db, env, row.user_id);
        if (!recheck.linked || !recheck.eligible) {
          await db.prepare("DELETE FROM mission_verification_events WHERE event_id=?").bind(eventId).run();
          return fail(
            "TELEGRAM_NOT_VERIFIED",
            recheck.linked
              ? `User left required Telegram channel(s): ${recheck.missing.join(", ")}`
              : "User does not have a verified linked Telegram account.",
            403
          );
        }
      }
      const amount = Number(row.reward_coins);
      const ref = `mission:${claimId}`;
      const start = istStart(istDay(ts, tzName(env)));
      const cap = normalizeCap(await readSetting(db, "daily_earning_cap"), HARD_DAILY_CAP);
      const tx = await db.batch([
        db
          .prepare(
            `INSERT OR IGNORE INTO coin_transactions(user_id,amount,type,reason,reference_id,created_at)
             SELECT ?,?,'mission_reward','Automatically verified mission',?,?
             WHERE EXISTS(SELECT 1 FROM mission_claims WHERE id=? AND status='pending')
               AND NOT EXISTS(SELECT 1 FROM coin_transactions WHERE reference_id=?)
               AND EXISTS(SELECT 1 FROM users WHERE id=? AND COALESCE(status,'active')='active')
               AND (SELECT COALESCE(SUM(amount),0) FROM coin_transactions
                    WHERE user_id=? AND amount>0
                      AND type IN (${CAPPED_TYPES_SQL})
                      AND created_at>=?)+?<=?`
          )
          .bind(row.user_id, amount, ref, ts, claimId, ref, row.user_id, row.user_id, start, amount, cap),
        db.prepare("UPDATE users SET coins=coins+? WHERE id=? AND changes()>0").bind(amount, row.user_id),
        db
          .prepare(
            "UPDATE mission_claims SET status='approved',reviewed_at=? WHERE id=? AND status='pending' AND changes()>0 AND EXISTS(SELECT 1 FROM coin_transactions WHERE reference_id=? AND user_id=? AND amount=?)"
          )
          .bind(ts, claimId, ref, row.user_id, amount),
      ]);
      if (tx.some((x) => x?.meta?.changes !== 1)) {
        await db.prepare("DELETE FROM mission_verification_events WHERE event_id=?").bind(eventId).run();
        return fail("REWARD_FAILED", "Mission reward could not be credited; check daily cap or claim status.", 409);
      }
    }
    return ok({ verified: true, claimId, status });
  }

  // Link Analytics
  if (p === "/api/user/links/analytics" && m === "GET") {
    const a = await auth(req, env);
    if (a.error) return a.error;
    const [totals, topLinks] = await Promise.all([
      db
        .prepare(
          `SELECT COUNT(*) AS total_links,
                  SUM(CASE WHEN status='active' THEN 1 ELSE 0 END) AS active_links,
                  COALESCE(SUM(click_count),0) AS total_clicks
           FROM links WHERE user_id=?`
        )
        .bind(a.user.uid)
        .first(),
      db
        .prepare(
          "SELECT slug,title,destination_url,click_count,last_clicked_at,expires_at,status FROM links WHERE user_id=? ORDER BY click_count DESC LIMIT 20"
        )
        .bind(a.user.uid)
        .all(),
    ]);
    return ok({
      summary: {
        totalLinks: Number(totals?.total_links || 0),
        activeLinks: Number(totals?.active_links || 0),
        totalClicks: Number(totals?.total_clicks || 0),
      },
      topLinks: topLinks.results || [],
    });
  }

  if (p === "/api/rewards/rules" && m === "GET") {
    const methods = await readSetting(db, "payment_methods");
    return ok({
      cappedRewardTypes: CAPPED_REWARD_TYPES,
      dailyEarningCap: normalizeCap(await readSetting(db, "daily_earning_cap"), HARD_DAILY_CAP),
      dailyRedemptionCap: normalizeCap(await readSetting(db, "daily_redemption_cap"), HARD_DAILY_CAP),
      signupBonus: Number(await readSetting(db, "signup_bonus")),
      referralEnabled: Boolean(await readSetting(db, "referral_enabled")),
      referralReward: Number(await readSetting(db, "referral_reward")),
      loginRewardEnabled: Boolean(await readSetting(db, "login_reward_enabled")),
      loginRewardAmount: Number(await readSetting(db, "login_reward_amount")),
      spinWheelEnabled: Boolean(await readSetting(db, "spin_wheel_enabled")),
      dailySpinLimit: Number(await readSetting(db, "daily_spin_limit")),
      adRewardEnabled: Boolean(await readSetting(db, "ad_reward_enabled")),
      coinsPerRupee: Number(await readSetting(db, "coins_per_rupee")),
      minimumWithdrawal: Number(await readSetting(db, "minimum_withdrawal")),
      maximumWithdrawal: normalizeCap(await readSetting(db, "maximum_withdrawal"), HARD_DAILY_CAP),
      paymentMethods: Array.isArray(methods) ? methods : DEFAULTS.payment_methods,
      timezone: tzName(env),
    });
  }

  // -------------------------------------------------------------------------
  // Admin Endpoints (Strictly Authorized + Role-Based Permissions)
  // -------------------------------------------------------------------------
  if (p.startsWith("/api/admin/")) {
    const isWrite = m !== "GET";
    let perm = null;
    if (p.startsWith("/api/admin/users")) perm = "users";
    else if (p.startsWith("/api/admin/withdrawals")) perm = "withdrawals";
    else if (p.startsWith("/api/admin/missions") || p.startsWith("/api/admin/mission-claims")) perm = "missions";
    else if (p.startsWith("/api/admin/telegram")) perm = "telegram";
    else if (p.startsWith("/api/admin/ads")) perm = "ads";
    else if (p.startsWith("/api/admin/spin")) perm = "spin";
    else if (p.startsWith("/api/admin/referrals")) perm = "referrals";
    else if (p.startsWith("/api/admin/settings")) perm = isWrite ? "settings:write" : "settings:read";
    else if (p.startsWith("/api/admin/roles")) perm = "roles";
    else if (p === "/api/admin/dashboard" || p === "/api/admin/overview") perm = "dashboard";
    else if (p === "/api/admin/health") perm = "dashboard";
    else if (p === "/api/admin/logs") perm = "logs";

    const a = await adminAuth(req, env, isWrite, perm);
    if (a.error) return a.error;
    const aid = a.user.uid;
    
    // Admin D1 Health Check — Read Only
if (p === "/api/admin/health" && m === "GET") {
  try {
    const dbCheck = await db.prepare("SELECT 1 AS ok").first();

    const tableCheck = await db.prepare(
      "SELECT COUNT(*) AS total FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    ).first();

    return ok({
      db_ok: Number(dbCheck?.ok) === 1,
      database: "connected",
      table_count: Number(tableCheck?.total || 0),
      last_backup: null,
      checked_at: now()
    });
  } catch (error) {
    return ok({
      db_ok: false,
      database: "error",
      error: "D1 health check failed",
      last_backup: null,
      checked_at: now()
    });
  }
}
        // Verified admin identity for the standalone Admin Panel
    if (p === "/api/admin/me" && m === "GET") {
      return ok({
        admin: {
          id: a.user.uid,
          name: a.user.name,
          email: a.user.email,
          role: a.adminRole,
          permissions: a.adminPermissions
        }
      });
    }

 if ((p === "/api/admin/dashboard" || p === "/api/admin/overview") && m === "GET") {
      await ensureTelegramTables(db);
      await ensureAdTables(db);
      const timeZone = tzName(env);
      const day = istDay(now(), timeZone);
      const start = istStart(day);
      const [users, activeUsers, bannedUsers, links, withdrawals, paidWithdrawals, claims, coins, tgChannels, adSlots, todaySignups, todayEarned, todayCappedEarned, todaySignupBonus, todayAdminAdj, earnCap] = await Promise.all([
        db.prepare("SELECT COUNT(*) n FROM users").first(),
        db.prepare("SELECT COUNT(*) n FROM users WHERE COALESCE(status,'active')='active'").first(),
        db.prepare("SELECT COUNT(*) n FROM users WHERE status='disabled'").first(),
        db.prepare("SELECT COUNT(*) n FROM links").first(),
        db.prepare("SELECT COUNT(*) n FROM withdrawals WHERE status='pending'").first(),
        db.prepare("SELECT COALESCE(SUM(amount_inr),0) total FROM withdrawals WHERE status='paid'").first(),
        db.prepare("SELECT COUNT(*) n FROM mission_claims WHERE status='pending'").first(),
        db.prepare("SELECT COALESCE(SUM(coins),0) total FROM users").first(),
        db.prepare("SELECT COUNT(*) n FROM telegram_channels WHERE status='active'").first(),
        db.prepare("SELECT COUNT(*) n FROM ad_slots WHERE status='active'").first(),
        db.prepare("SELECT COUNT(*) n FROM users WHERE created_at>=?").bind(start).first(),
        db.prepare("SELECT COALESCE(SUM(amount),0) total FROM coin_transactions WHERE amount>0 AND created_at>=?").bind(start).first(),
        db.prepare(`SELECT COALESCE(SUM(amount),0) total FROM coin_transactions WHERE amount>0 AND type IN (${CAPPED_TYPES_SQL}) AND created_at>=?`).bind(start).first(),
        db.prepare("SELECT COALESCE(SUM(amount),0) total FROM coin_transactions WHERE amount>0 AND type='signup_bonus' AND created_at>=?").bind(start).first(),
        db.prepare("SELECT COALESCE(SUM(amount),0) total FROM coin_transactions WHERE amount>0 AND type='admin_adjustment' AND created_at>=?").bind(start).first(),
        readSetting(db, "daily_earning_cap"),
      ]);
      const dailyEarningCap = normalizeCap(earnCap, HARD_DAILY_CAP);
      return ok({
        adminRole: a.adminRole,
        day,
        timezone: timeZone,
        users: Number(users?.n || 0),
        activeUsers: Number(activeUsers?.n || 0),
        bannedUsers: Number(bannedUsers?.n || 0),
        todaySignups: Number(todaySignups?.n || 0),
        todayCoinsIssued: Number(todayEarned?.total || 0),
        todayCappedCoinsIssued: Number(todayCappedEarned?.total || 0),
        todaySignupBonusCoins: Number(todaySignupBonus?.total || 0),
        todayAdminAdjustmentCoins: Number(todayAdminAdj?.total || 0),
        dailyEarningCap,
        dailyCapPolicy: {
          hardMaxPerIstDay: HARD_DAILY_CAP,
          timezone: timeZone,
          cappedRewardTypes: CAPPED_REWARD_TYPES,
          signupBonusCountedInDailyCap: false,
          adminAdjustmentCountedInDailyCap: false,
        },
        links: Number(links?.n || 0),
        pendingWithdrawals: Number(withdrawals?.n || 0),
        totalPaidInr: Number(paidWithdrawals?.total || 0),
        pendingMissionClaims: Number(claims?.n || 0),
        totalCoinsInCirculation: Number(coins?.total || 0),
        activeTelegramChannels: Number(tgChannels?.n || 0),
        activeAdSlots: Number(adSlots?.n || 0),
      });
    }

    if (p === "/api/admin/users" && m === "GET") {
  const q = clean(u.searchParams.get("q"), 100);
  const status = clean(u.searchParams.get("status"), 20);

  const page = Math.max(
    1,
    Math.min(100000, Number(u.searchParams.get("page")) || 1)
  );

  const pageSize = 50;
  const offset = (page - 1) * pageSize;

  const where = `
    FROM users
    WHERE (?='' OR lower(email) LIKE ? OR lower(name) LIKE ? OR CAST(id AS TEXT)=?)
      AND (?='' OR status=?)
  `;

  const search = q.toLowerCase();
  const params = [
    q,
    `%${search}%`,
    `%${search}%`,
    q,
    status,
    status
  ];

  const [countResult, usersResult] = await Promise.all([
    db.prepare(`SELECT COUNT(*) AS total ${where}`)
      .bind(...params)
      .first(),

    db.prepare(`
      SELECT id,name,email,coins,status,referral_code,created_at,last_login
      ${where}
      ORDER BY id DESC
      LIMIT ? OFFSET ?
    `)
      .bind(...params, pageSize, offset)
      .all()
  ]);

  const total = Number(countResult?.total || 0);

  return ok({
    users: usersResult.results || [],
    total,
    page,
    pageSize,
    totalPages: Math.ceil(total / pageSize)
  });
}

    const userEdit = p.match(/^\/api\/admin\/users\/(\d+)$/);
    if (userEdit && ["PATCH", "POST"].includes(m)) {
      const id = Number(userEdit[1]);
      const b = await body(req);
      if (b.status !== undefined && !["active", "disabled"].includes(b.status)) {
        return fail("INVALID_STATUS", "Status must be active or disabled.");
      }
      let adjustment = null;
      if (b.adjustCoins !== undefined && b.adjustCoins !== null && b.adjustCoins !== 0) {
        adjustment = Number(b.adjustCoins);
        if (!Number.isSafeInteger(adjustment) || Math.abs(adjustment) > 1000000) {
          return fail("INVALID_ADJUSTMENT", "Coin adjustment must be a non-zero integer up to ±1,000,000.");
        }
      }
      const target = await db.prepare("SELECT id,coins FROM users WHERE id=?").bind(id).first();
      if (!target) return fail("USER_NOT_FOUND", "User not found.", 404);
      const reason = clean(b.reason, 200) || "Admin coin adjustment";
      if (adjustment !== null) {
        try {
          if (adjustment > 0) {
            await credit(db, id, adjustment, "admin_adjustment", reason, `admin:${aid}:${randomHex(12)}`, false);
          } else {
            await debit(db, id, -adjustment, "admin_adjustment", reason, `admin:${aid}:${randomHex(12)}`);
          }
        } catch (e) {
          return fail("ADJUSTMENT_FAILED", e.message, 409);
        }
      }
      if (b.status !== undefined) await db.prepare("UPDATE users SET status=? WHERE id=?").bind(b.status, id).run();
      await adminLog(db, aid, "user_update", { userId: id, status: b.status, adjustment, reason });
      return ok({ updated: true });
    }

    const userStatusAction = p.match(/^\/api\/admin\/users\/(\d+)\/(suspend|ban|activate|unban)$/);
    if (userStatusAction && m === "POST") {
      const id = Number(userStatusAction[1]);
      const act = userStatusAction[2];
      const newStatus = act === "suspend" || act === "ban" ? "disabled" : "active";
      const target = await db.prepare("SELECT id FROM users WHERE id=?").bind(id).first();
      if (!target) return fail("USER_NOT_FOUND", "User not found.", 404);
      await db.prepare("UPDATE users SET status=? WHERE id=?").bind(newStatus, id).run();
      if (newStatus === "disabled") {
        await db.prepare("DELETE FROM sessions WHERE user_id=?").bind(id).run();
      }
      await adminLog(db, aid, newStatus === "disabled" ? "user_ban" : "user_unban", { userId: id });
      return ok({ updated: true, status: newStatus });
    }

    // Withdrawals + Audit History
    if (p === "/api/admin/withdrawals" && m === "GET") {
      await ensureWithdrawalAuditTable(db);
      const status = clean(u.searchParams.get("status"), 20);
      const reveal = u.searchParams.get("reveal") === "1";
      const r = await db
        .prepare(
          "SELECT w.*,u.name,u.email FROM withdrawals w JOIN users u ON u.id=w.user_id WHERE (?='' OR w.status=?) ORDER BY w.created_at DESC LIMIT 300"
        )
        .bind(status, status)
        .all();
      const rows = r.results || [];
      const withdrawals = await Promise.all(
        rows.map(async (row) => {
          const masked = maskPaymentDetails(row.payment_details);
          const encryptedFlag = isEncryptedPayment(row.payment_details);
          if (!reveal) return { ...row, payment_details: masked, payment_details_masked: masked, is_encrypted: encryptedFlag };
          const decrypted = await decryptPaymentDetails(row.payment_details, env.PAYMENT_ENCRYPTION_KEY, env.PAYMENT_ENCRYPTION_KEY_PREV || null);
          return { ...row, payment_details: decrypted, payment_details_masked: masked, is_encrypted: encryptedFlag };
        })
      );
      if (reveal) await adminLog(db, aid, "withdrawal_details_reveal", { count: withdrawals.length, status });
      return ok({ withdrawals });
    }

    const wdAudit = p.match(/^\/api\/admin\/withdrawals\/(\d+)\/audit$/);
    if (wdAudit && m === "GET") {
      await ensureWithdrawalAuditTable(db);
      const r = await db
        .prepare("SELECT * FROM withdrawal_audit_logs WHERE withdrawal_id=? ORDER BY created_at DESC")
        .bind(Number(wdAudit[1]))
        .all();
      return ok({ audit: r.results || [] });
    }

    const wd = p.match(/^\/api\/admin\/withdrawals\/(\d+)$/);
    if (wd && m === "PATCH") {
      const b = await body(req);
      const id = Number(wd[1]);
      const row = await db.prepare("SELECT * FROM withdrawals WHERE id=?").bind(id).first();
      if (!row) return fail("NOT_FOUND", "Withdrawal not found.", 404);
      const status = clean(b.status, 20);
      const note = clean(b.adminNote, 500);
      if (!["approved", "rejected", "paid"].includes(status)) {
        return fail("INVALID_STATUS", "Status must be approved, rejected or paid.");
      }
      if (row.status === "rejected" || row.status === "paid") {
  return fail("FINAL_STATUS", "This withdrawal is already finalized.", 409);
}

if (status === "approved" && row.status !== "pending") {
  return fail("INVALID_TRANSITION", "Only pending withdrawals can be approved.", 409);
}

if (status === "paid" && row.status !== "approved") {
  return fail("INVALID_TRANSITION", "Only approved withdrawals can be marked as paid.", 409);
}

if (status === "rejected" && !["pending", "approved"].includes(row.status)) {
  return fail("INVALID_TRANSITION", "Only pending or approved withdrawals can be rejected.", 409);
}
      const ts = now();
      
if (status === "rejected") {
  const refundRef = `withdrawal-refund:${id}`;

  const rr = await db.batch([
    db
      .prepare(
        `INSERT OR IGNORE INTO coin_transactions(user_id,amount,type,reason,reference_id,created_at)
         SELECT ?,?,'withdrawal_refund','Rejected withdrawal refund',?,?
         WHERE EXISTS(
           SELECT 1 FROM withdrawals WHERE id=? AND status=?
         )
         AND NOT EXISTS(
           SELECT 1 FROM coin_transactions WHERE reference_id=?
         )`
      )
      .bind(row.user_id, row.coins, refundRef, ts, id, row.status, refundRef),

    db
      .prepare(
        `UPDATE users
         SET coins=coins+?
         WHERE id=?
           AND changes()>0`
      )
      .bind(row.coins, row.user_id),

    db
      .prepare(
        `UPDATE withdrawals
         SET status='rejected',admin_note=?,updated_at=?,processed_at=?
         WHERE id=?
           AND status=?
           AND changes()>0
           AND EXISTS(
             SELECT 1 FROM coin_transactions
             WHERE reference_id=? AND user_id=? AND amount=?
           )`
      )
      .bind(note, ts, ts, id, row.status, refundRef, row.user_id, row.coins),
  ]);

  if (rr.some((x) => x?.meta?.changes !== 1)) {
    return fail("REFUND_FAILED", "Withdrawal was already finalized or refund could not be completed.", 409);
  }

      } else {
        const rr = await db
       .prepare("UPDATE withdrawals SET status=?,admin_note=?,updated_at=?,processed_at=? WHERE id=? AND status=?")
.bind(status, note, ts, status === "paid" ? ts : null, id, row.status)
          .run();
        if (rr.meta.changes !== 1) return fail("FINAL_STATUS", "Withdrawal already finalized.", 409);
      }
      await logWithdrawalAudit(db, id, `admin:${aid}`, row.status, status, note);
      await adminLog(db, aid, "withdrawal_status", { withdrawalId: id, from: row.status, to: status, note });
      return ok({ updated: true, status });
    }

    // Settings
    if (p === "/api/admin/settings" && m === "GET") {
      const r = await db.prepare("SELECT key,value,updated_at FROM settings ORDER BY key").all();
      const settings = {
        ...DEFAULTS,
        ...Object.fromEntries(
          (r.results || []).map((x) => {
            try {
              return [x.key, JSON.parse(x.value)];
            } catch {
              return [x.key, x.value];
            }
          })
        ),
      };
      settings.maximum_withdrawal = normalizeCap(settings.maximum_withdrawal, HARD_DAILY_CAP);
      settings.daily_earning_cap = normalizeCap(settings.daily_earning_cap, HARD_DAILY_CAP);
      settings.daily_redemption_cap = normalizeCap(settings.daily_redemption_cap, HARD_DAILY_CAP);
      return ok({ settings });
    }

    if (p === "/api/admin/settings" && ["PUT", "PATCH"].includes(m)) {
      const b = await body(req);
      const numeric = new Set([
        "signup_bonus",
        "referral_reward",
        "referral_daily_limit",
        "daily_earning_cap",
        "daily_redemption_cap",
        "daily_spin_limit",
        "guest_daily_limit",
        "logged_daily_limit",
        "coins_per_rupee",
        "minimum_withdrawal",
        "maximum_withdrawal",
        "login_reward_amount",
        "unlock_step_seconds",
        "unlock_step_2_seconds",
"unlock_step_3_seconds",
      ]);
      
const booleanSet = new Set([
  "login_reward_enabled",
  "ad_reward_enabled",
  "spin_wheel_enabled",
  "referral_enabled"
]);

const validated = {};

for (const [k, v] of Object.entries(b)) {
  if (!(k in DEFAULTS)) {
    return fail("INVALID_SETTING", `Unknown setting: ${k}`);
  }

  if (k === "theme") {
    if (typeof v !== "string" || !THEME_VALUES.includes(v)) {
      return fail("INVALID_SETTING", "Invalid theme selected.");
    }
    validated[k] = v;

  } else if (k === "theme_effect") {
    const allowedEffects = [
      "auto", "none", "rain", "snow", "fire", "cyber", "gold"
    ];

    if (typeof v !== "string" || !allowedEffects.includes(v)) {
      return fail("INVALID_SETTING", "Invalid theme effect.");
    }
    validated[k] = v;

  } else if (k === "theme_intensity") {
    const allowedIntensities = [
      "subtle", "medium", "high"
    ];

    if (typeof v !== "string" || !allowedIntensities.includes(v)) {
      return fail("INVALID_SETTING", "Invalid theme intensity.");
    }
    validated[k] = v;

  } else if (booleanSet.has(k)) {
    if (typeof v !== "boolean") {
      return fail("INVALID_SETTING", `${k} must be true or false.`);
    }
    validated[k] = v;

  } else if (k === "payment_methods") {
    if (
      !Array.isArray(v) ||
      !v.length ||
      v.some((x) => typeof x !== "string" || !x.trim())
    ) {
      return fail(
        "INVALID_SETTING",
        "payment_methods must be a non-empty array of strings."
      );
    }

    validated[k] = [
      ...new Set(v.map((x) => clean(x, 40)).filter(Boolean))
    ];

  } else if (numeric.has(k)) {
    if (
      typeof v !== "number" ||
      !Number.isSafeInteger(v) ||
      v < 0 ||
      v > 1000000000
    ) {
      return fail("INVALID_SETTING", `Invalid integer setting: ${k}`);
    }

    if (k === "coins_per_rupee" && v === 0) {
      return fail("INVALID_SETTING", "coins_per_rupee must be > 0.");
    }

    if (
      ["maximum_withdrawal", "daily_earning_cap", "daily_redemption_cap"]
        .includes(k) &&
      v > HARD_DAILY_CAP
    ) {
      return fail(
        "INVALID_SETTING",
        `${k} cannot exceed ${HARD_DAILY_CAP} coins.`
      );
    }

    validated[k] = v;
  }
}
      const min = validated.minimum_withdrawal ?? Number(await readSetting(db, "minimum_withdrawal"));
      const max = Math.min(HARD_DAILY_CAP, validated.maximum_withdrawal ?? Number(await readSetting(db, "maximum_withdrawal")));
      if (min > max) return fail("INVALID_SETTING", "minimum_withdrawal cannot exceed maximum_withdrawal.");
      for (const [k, v] of Object.entries(validated)) await writeSetting(db, k, v);
      await adminLog(db, aid, "settings_update", { keys: Object.keys(validated) });
      return ok({ updated: true, updatedKeys: Object.keys(validated) });
    }

    // Telegram Channels Admin CRUD + Permission Check + Logs
    if (p.startsWith("/api/admin/telegram")) {
      await ensureTelegramTables(db);
    }

    if (p === "/api/admin/telegram/channels" && m === "GET") {
      const r = await db.prepare("SELECT * FROM telegram_channels ORDER BY sort_order,id").all();
      return ok({ botConfigured: Boolean(env.TELEGRAM_BOT_TOKEN), channels: r.results || [] });
    }

    if (p === "/api/admin/telegram/channels" && ["POST", "PUT"].includes(m)) {
      const b = await body(req);
      const channelId = clean(b.channelId || b.channel_id, 128);
      const title = clean(b.title, 120);
      const username = clean(b.username, 64).replace(/^@/, "");
      const inviteUrl = clean(b.inviteUrl || b.invite_url, 500);
      const rewardCoins = Math.max(0, Math.floor(Number(b.rewardCoins ?? b.reward_coins ?? 0)));
      const isRequired = b.isRequired || b.is_required ? 1 : 0;
      const status = b.status === "disabled" ? "disabled" : "active";
      const sortOrder = Math.floor(Number(b.sortOrder ?? b.sort_order ?? 0)) || 0;
      if (!channelId || !title) return fail("INVALID_CHANNEL", "channelId and title are required.");
      if (inviteUrl && !safeUrl(inviteUrl)) return fail("INVALID_URL", "inviteUrl must be a valid public HTTP/HTTPS URL.");

      const ts = now();
      if (b.id) {
        await db
          .prepare(
            `UPDATE telegram_channels
             SET channel_id=?,title=?,username=?,invite_url=?,reward_coins=?,is_required=?,status=?,sort_order=?,updated_at=?
             WHERE id=?`
          )
          .bind(channelId, title, username, inviteUrl, rewardCoins, isRequired, status, sortOrder, ts, Number(b.id))
          .run();
      } else {
        await db
          .prepare(
            `INSERT INTO telegram_channels(channel_id,title,username,invite_url,reward_coins,is_required,status,sort_order,created_at,updated_at)
             VALUES(?,?,?,?,?,?,?,?,?,?)
             ON CONFLICT(channel_id) DO UPDATE SET
               title=excluded.title,username=excluded.username,invite_url=excluded.invite_url,
               reward_coins=excluded.reward_coins,is_required=excluded.is_required,
               status=excluded.status,sort_order=excluded.sort_order,updated_at=excluded.updated_at`
          )
          .bind(channelId, title, username, inviteUrl, rewardCoins, isRequired, status, sortOrder, ts, ts)
          .run();
      }
      await adminLog(db, aid, "telegram_channel_save", { channelId, title, rewardCoins, isRequired, status });
      return ok({ saved: true });
    }

    const tgChCheck = p.match(/^\/api\/admin\/telegram\/channels\/(\d+)\/check-bot$/);
    if (tgChCheck && m === "POST") {
      const id = Number(tgChCheck[1]);
      const ch = await db.prepare("SELECT * FROM telegram_channels WHERE id=?").bind(id).first();
      if (!ch) return fail("NOT_FOUND", "Channel not found.", 404);
      const check = await checkBotChannelPermissions(env, ch.channel_id);
      const ts = now();
      await db
        .prepare("UPDATE telegram_channels SET bot_can_check=?,last_bot_check_at=?,last_error=?,updated_at=? WHERE id=?")
        .bind(check.canCheck ? 1 : 0, ts, check.error || null, ts, id)
        .run();
      await logTelegramEvent(db, {
        userId: aid,
        channelId: ch.channel_id,
        action: "admin_bot_check",
        resultStatus: check.botStatus,
        verified: check.canCheck,
        errorMessage: check.error || "",
      });
      return ok({ channelId: ch.channel_id, ...check });
    }

    const tgChDel = p.match(/^\/api\/admin\/telegram\/channels\/(\d+)$/);
    if (tgChDel && m === "DELETE") {
      const id = Number(tgChDel[1]);
      const r = await db.prepare("DELETE FROM telegram_channels WHERE id=?").bind(id).run();
      await adminLog(db, aid, "telegram_channel_delete", { id });
      return r.meta.changes ? ok({ deleted: true }) : fail("NOT_FOUND", "Channel not found.", 404);
    }

    if (p === "/api/admin/telegram/logs" && m === "GET") {
      const r = await db.prepare("SELECT * FROM telegram_verification_logs ORDER BY id DESC LIMIT 200").all();
      return ok({ logs: r.results || [] });
    }

    // Missions Admin CRUD
    if (p === "/api/admin/missions" && m === "GET") {
      const r = await db.prepare("SELECT * FROM missions ORDER BY id DESC").all();
      return ok({ missions: r.results || [] });
    }

    const missionDelete = p.match(/^\/api\/admin\/missions\/(\d+)$/);
    if (missionDelete && m === "DELETE") {
      const id = Number(missionDelete[1]);
      const r = await db
        .prepare("DELETE FROM missions WHERE id=? AND NOT EXISTS(SELECT 1 FROM mission_claims WHERE mission_id=?)")
        .bind(id, id)
        .run();
      await adminLog(db, aid, "mission_delete", { id });
      return r.meta.changes ? ok({ deleted: true }) : fail("NOT_FOUND_OR_CLAIMS", "Mission has claims; disable it instead.", 409);
    }

    if (p === "/api/admin/missions" && ["POST", "PUT"].includes(m)) {
      const b = await body(req);
      const title = clean(b.title, 120);
      const reward = Number(b.rewardCoins ?? b.reward_coins);
      if (!title || !Number.isSafeInteger(reward) || reward < 1) {
        return fail("INVALID_MISSION", "Mission title and valid reward required.");
      }
      const parseOptionalLimit = (v) =>
        v === null || v === undefined || v === "" ? null : Number.isSafeInteger(Number(v)) && Number(v) >= 0 ? Number(v) : NaN;
      const start = parseDateInput(b.startAt ?? b.start_at ?? null);
      const end = parseDateInput(b.endAt ?? b.end_at ?? null);
      const daily = parseOptionalLimit(b.dailyLimit ?? b.daily_limit ?? null);
      const total = parseOptionalLimit(b.totalLimit ?? b.total_limit ?? null);
      if (Number.isNaN(start) || Number.isNaN(end) || (start !== null && end !== null && end < start) || Number.isNaN(daily) || Number.isNaN(total)) {
        return fail("INVALID_MISSION_DATES_LIMITS", "Invalid mission dates or limits.");
      }
      const verify = clean(b.verificationMethod || b.verification_method, 40) || "manual";
      if (verify === "automatic" && !env.MISSION_CALLBACK_SECRET) {
        return fail("AUTO_VERIFICATION_UNAVAILABLE", "Set MISSION_CALLBACK_SECRET before enabling automatic missions.", 400);
      }
      const vals = [
        title,
        clean(b.description, 1000),
        reward,
        clean(b.missionType || b.mission_type, 40) || "daily",
        verify,
        b.status === "disabled" ? "disabled" : "active",
        start,
        end,
        daily,
        total,
      ];
      let missionId = b.id ? Number(b.id) : null;
      if (missionId) {
        await db
          .prepare(
            "UPDATE missions SET title=?,description=?,reward_coins=?,mission_type=?,verification_method=?,status=?,start_at=?,end_at=?,daily_limit=?,total_limit=? WHERE id=?"
          )
          .bind(...vals, missionId)
          .run();
      } else {
        const ins = await db
          .prepare(
            "INSERT INTO missions(title,description,reward_coins,mission_type,verification_method,status,start_at,end_at,daily_limit,total_limit) VALUES(?,?,?,?,?,?,?,?,?,?)"
          )
          .bind(...vals)
          .run();
        missionId = ins.meta.last_row_id;
      }
      await adminLog(db, aid, b.id ? "mission_update" : "mission_create", { missionId, title, reward });
      return ok({ saved: true, id: missionId });
    }

    if (p === "/api/admin/mission-claims" && m === "GET") {
      const status = clean(u.searchParams.get("status"), 20) || "pending";
      const r = await db
        .prepare(
          "SELECT mc.*,m.title AS mission_title,u.name AS user_name,u.email AS user_email FROM mission_claims mc JOIN missions m ON m.id=mc.mission_id JOIN users u ON u.id=mc.user_id WHERE (?='all' OR mc.status=?) ORDER BY mc.claim_date DESC,mc.id DESC LIMIT 300"
        )
        .bind(status, status)
        .all();
      return ok({ claims: r.results || [] });
    }

    const claim = p.match(/^\/api\/admin\/mission-claims\/(\d+)$/);
    if (claim && m === "PATCH") {
      const b = await body(req);
      const id = Number(claim[1]);
      const row = await db.prepare("SELECT * FROM mission_claims WHERE id=?").bind(id).first();
      if (!row || row.status !== "pending") return fail("CLAIM_NOT_PENDING", "Pending claim not found.", 404);
      const status = b.status === "approved" ? "approved" : b.status === "rejected" ? "rejected" : "";
      if (!status) return fail("INVALID_STATUS", "Choose approved or rejected.");
      if (status === "approved") {
        const missionRow = await db.prepare("SELECT mission_type FROM missions WHERE id=?").bind(row.mission_id).first();
        if (String(missionRow?.mission_type || "").toLowerCase() === "telegram") {
          const recheck = await recheckRequiredChannelsForUser(db, env, row.user_id);
          if (!recheck.linked || !recheck.eligible) {
            return fail(
              "TELEGRAM_NOT_VERIFIED",
              recheck.linked
                ? `User left required Telegram channel(s): ${recheck.missing.join(", ")}`
                : "User does not have a verified linked Telegram account.",
              403
            );
          }
        }
        const ref = `mission:${row.id}`;
        const ts = now();
        const amount = Number(row.reward_coins);
        const start = istStart(istDay(ts, tzName(env)));
        const cap = normalizeCap(await readSetting(db, "daily_earning_cap"), HARD_DAILY_CAP);
        const tx = await db.batch([
          db
            .prepare(
              `INSERT OR IGNORE INTO coin_transactions(user_id,amount,type,reason,reference_id,created_at)
               SELECT ?,?,'mission_reward','Mission approved',?,?
               WHERE EXISTS(SELECT 1 FROM mission_claims WHERE id=? AND status='pending')
                 AND NOT EXISTS(SELECT 1 FROM coin_transactions WHERE reference_id=?)
                 AND EXISTS(SELECT 1 FROM users WHERE id=? AND COALESCE(status,'active')='active')
                 AND (SELECT COALESCE(SUM(amount),0) FROM coin_transactions
                      WHERE user_id=? AND amount>0
                        AND type IN (${CAPPED_TYPES_SQL})
                        AND created_at>=?)+?<=?`
            )
            .bind(row.user_id, amount, ref, ts, id, ref, row.user_id, row.user_id, start, amount, cap),
          db.prepare("UPDATE users SET coins=coins+? WHERE id=? AND changes()>0").bind(amount, row.user_id),
          db
            .prepare(
              "UPDATE mission_claims SET status='approved',reviewed_by=?,reviewed_at=? WHERE id=? AND status='pending' AND changes()>0 AND EXISTS(SELECT 1 FROM coin_transactions WHERE reference_id=? AND user_id=? AND amount=?)"
            )
            .bind(aid, ts, id, ref, row.user_id, amount),
        ]);
        if (tx.some((x) => x?.meta?.changes !== 1)) {
          return fail("REWARD_FAILED", "Claim already reviewed or daily cap reached.", 409);
        }
      } else {
        const chg = await db
          .prepare("UPDATE mission_claims SET status='rejected',reviewed_by=?,reviewed_at=? WHERE id=? AND status='pending'")
          .bind(aid, now(), id)
          .run();
        if (chg.meta.changes !== 1) return fail("CLAIM_NOT_PENDING", "Claim already reviewed.", 409);
      }
      await adminLog(db, aid, "mission_claim_review", { claimId: id, status });
      return ok({ reviewed: true, status });
    }

    // Spin Prizes Admin CRUD
    if (p === "/api/admin/spin-prizes" && m === "GET") {
      const r = await db.prepare("SELECT * FROM spin_prizes ORDER BY sort_order,id").all();
      return ok({ enabled: Boolean(await readSetting(db, "spin_wheel_enabled")), prizes: r.results || [] });
    }

    if (p.match(/^\/api\/admin\/spin-prizes\/\d+$/) && m === "DELETE") {
      const id = Number(p.split("/").pop());
      const r = await db
        .prepare("DELETE FROM spin_prizes WHERE id=? AND NOT EXISTS(SELECT 1 FROM spin_history WHERE prize_id=?)")
        .bind(id, id)
        .run();
      await adminLog(db, aid, "spin_prize_delete", { id });
      return r.meta.changes ? ok({ deleted: true }) : fail("PRIZE_IN_USE_OR_MISSING", "Prize has history; disable it instead.", 409);
    }

    if (p === "/api/admin/spin-prizes" && ["POST", "PUT"].includes(m)) {
      const b = await body(req);
      const title = clean(b.title, 100);
      const coins = Number(b.rewardCoins ?? b.reward_coins);
      const prob = Number(b.probability);
      if (!title || !Number.isSafeInteger(coins) || coins < 0 || !Number.isFinite(prob) || prob <= 0) {
        return fail("INVALID_PRIZE", "Prize title, non-negative coins and positive probability required.");
      }
      const status = b.status === "disabled" ? "disabled" : "active";
      const order = Number(b.sortOrder ?? b.sort_order) || 0;
      if (b.id) {
        await db
          .prepare("UPDATE spin_prizes SET title=?,reward_coins=?,probability=?,status=?,sort_order=? WHERE id=?")
          .bind(title, coins, prob, status, order, Number(b.id))
          .run();
      } else {
        await db
          .prepare("INSERT INTO spin_prizes(title,reward_coins,probability,status,sort_order) VALUES(?,?,?,?,?)")
          .bind(title, coins, prob, status, order)
          .run();
      }
      await adminLog(db, aid, "spin_prize_save", { title, coins, prob });
      return ok({ saved: true });
    }

    // Ads Admin CRUD + Reports
    if (p === "/api/admin/ads/reports" && m === "GET") {
      const [rewarded, events] = await Promise.all([
        db
          .prepare(
            `SELECT slot_key,
                    COUNT(*) AS total_events,
                    SUM(CASE WHEN status='paid' THEN 1 ELSE 0 END) AS paid_events,
                    SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) AS pending_events,
                    SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) AS failed_events,
                    SUM(CASE WHEN status='paid' THEN reward_coins ELSE 0 END) AS total_coins_paid
             FROM ad_reward_events GROUP BY slot_key ORDER BY slot_key`
          )
          .all(),
        db
          .prepare(
            `SELECT slot_key,
                    SUM(CASE WHEN event_type='impression' THEN 1 ELSE 0 END) AS impressions,
                    SUM(CASE WHEN event_type='click' THEN 1 ELSE 0 END) AS clicks
             FROM ad_events GROUP BY slot_key ORDER BY slot_key`
          )
          .all(),
      ]);
      return ok({ reports: rewarded.results || [], traffic: events.results || [] });
    }

    if (p === "/api/admin/ads" && m === "GET") {
      const r = await db
        .prepare(
          `SELECT s.*,
                  COALESCE(m.ad_type, CASE WHEN s.reward_coins > 0 THEN 'rewarded' ELSE 'normal' END) AS ad_type,
                  COALESCE(m.daily_limit, 0) AS daily_limit,
                  COALESCE(m.title, '') AS title
           FROM ad_slots s LEFT JOIN ad_slot_meta m ON m.slot_key=s.slot_key ORDER BY s.slot_key`
        )
        .all();
      return ok({ rewardedEnabled: Boolean(await readSetting(db, "ad_reward_enabled")), ads: r.results || [] });
    }

    const adDelete = p.match(/^\/api\/admin\/ads\/([A-Za-z0-9._-]+)$/);
    if (adDelete && m === "DELETE") {
      const key = adDelete[1];
      const [r] = await db.batch([
        db.prepare("DELETE FROM ad_slots WHERE slot_key=?").bind(key),
        db.prepare("DELETE FROM ad_slot_meta WHERE slot_key=?").bind(key),
      ]);
      await adminLog(db, aid, "ad_slot_delete", { slotKey: key });
      return r.meta.changes ? ok({ deleted: true }) : fail("AD_NOT_FOUND", "Ad slot not found.", 404);
    }

    if (p === "/api/admin/ads" && ["POST", "PUT"].includes(m)) {
      const b = await body(req);
      const key = clean(b.slotKey || b.slot_key, 80);
      const code = clean(b.adCode || b.ad_code, 2048);
      const adType = b.adType === "rewarded" || b.ad_type === "rewarded" ? "rewarded" : "normal";
      const reward = adType === "rewarded" ? Math.max(0, Number(b.rewardCoins ?? b.reward_coins ?? 0)) : 0;
      const dailyLimit = Math.max(0, Math.floor(Number(b.dailyLimit ?? b.daily_limit ?? 0)));
      const title = clean(b.title, 120);
      if (!key) return fail("INVALID_AD", "slotKey required.");
      if (code && (!safeUrl(code) || !code.startsWith("https://"))) {
        return fail("INVALID_AD_CODE", "Use an HTTPS creative URL only; inline HTML/JS is rejected.");
      }
      if (!Number.isSafeInteger(reward) || reward > 100000) {
        return fail("INVALID_AD_REWARD", "rewardCoins must be 0–100000.");
      }
      const ts = now();
      await db.batch([
        db
          .prepare(
            `INSERT INTO ad_slots(slot_key,network,ad_code,placement,device,status,frequency,reward_coins,created_at,updated_at)
             VALUES(?,?,?,?,?,?,?,?,?,?)
             ON CONFLICT(slot_key) DO UPDATE SET
               network=excluded.network,ad_code=excluded.ad_code,placement=excluded.placement,
               device=excluded.device,status=excluded.status,frequency=excluded.frequency,
               reward_coins=excluded.reward_coins,updated_at=excluded.updated_at`
          )
          .bind(key, clean(b.network, 40), code, clean(b.placement, 60), clean(b.device, 20) || "all", b.status === "disabled" ? "disabled" : "active", Math.max(0, Number(b.frequency) || 0), reward, ts, ts),
        db
          .prepare(
            `INSERT INTO ad_slot_meta(slot_key,ad_type,daily_limit,title,updated_at)
             VALUES(?,?,?,?,?)
             ON CONFLICT(slot_key) DO UPDATE SET
               ad_type=excluded.ad_type,daily_limit=excluded.daily_limit,title=excluded.title,updated_at=excluded.updated_at`
          )
          .bind(key, adType, dailyLimit, title, ts),
      ]);
      await adminLog(db, aid, "ad_slot_save", { slotKey: key, adType, rewardCoins: reward, dailyLimit });
      return ok({ saved: true, adType, rewardCoins: reward });
    }

    // Referrals Admin (with fraud signals + approve/reject)
    if (p === "/api/admin/referrals" && m === "GET") {
      await ensureReferralSignalsTable(db);
      const r = await db
        .prepare(
          `SELECT r.*, rs.risk_score, rs.risk_flags,
                  u1.email AS referrer_email, u2.email AS referred_email
           FROM referrals r
           LEFT JOIN referral_signals rs ON rs.referral_id=r.id
           LEFT JOIN users u1 ON u1.id=r.referrer_id
           LEFT JOIN users u2 ON u2.id=r.referred_user_id
           ORDER BY r.created_at DESC LIMIT 300`
        )
        .all();
      return ok({ referrals: r.results || [] });
    }

    if (p === "/api/admin/referrals/approve" && m === "POST") {
      const b = await body(req);
      const id = Number(b.id);
      const r = await db.prepare("SELECT * FROM referrals WHERE id=? AND status='pending'").bind(id).first();
      if (!r) return fail("NOT_FOUND", "Pending referral not found.", 404);
      if (r.referrer_id === r.referred_user_id) return fail("SELF_REFERRAL", "Self-referral cannot be approved.", 409);
      const ts = now();
      const ref = `referral:${id}`;
      const amount = Number(r.reward_coins);
      const start = istStart(istDay(ts, tzName(env)));
      const cap = normalizeCap(await readSetting(db, "daily_earning_cap"), HARD_DAILY_CAP);
      if (!Number.isSafeInteger(amount) || amount <= 0) return fail("INVALID_REWARD", "Invalid referral reward.", 409);
      const tx = await db.batch([
        db
          .prepare(
            `INSERT OR IGNORE INTO coin_transactions(user_id,amount,type,reason,reference_id,created_at)
             SELECT ?,?,'referral','Referral reward',?,?
             WHERE EXISTS(SELECT 1 FROM referrals WHERE id=? AND status='pending')
               AND NOT EXISTS(SELECT 1 FROM coin_transactions WHERE reference_id=?)
               AND EXISTS(SELECT 1 FROM users WHERE id=? AND COALESCE(status,'active')='active')
               AND (SELECT COALESCE(SUM(amount),0) FROM coin_transactions
                    WHERE user_id=? AND amount>0
                      AND type IN (${CAPPED_TYPES_SQL})
                      AND created_at>=?)+?<=?`
          )
          .bind(r.referrer_id, amount, ref, ts, id, ref, r.referrer_id, r.referrer_id, start, amount, cap),
        db.prepare("UPDATE users SET coins=coins+? WHERE id=? AND changes()>0").bind(amount, r.referrer_id),
        db
          .prepare(
            "UPDATE referrals SET status='paid',rewarded_at=? WHERE id=? AND status='pending' AND changes()>0 AND EXISTS(SELECT 1 FROM coin_transactions WHERE reference_id=? AND user_id=? AND amount=?)"
          )
          .bind(ts, id, ref, r.referrer_id, amount),
      ]);
      if (tx.some((x) => x?.meta?.changes !== 1)) {
        return fail("REWARD_FAILED", "Referral already processed or daily cap reached.", 409);
      }
      await adminLog(db, aid, "referral_paid", { id });
      return ok({ paid: true });
    }

    if (p === "/api/admin/referrals/reject" && m === "POST") {
      const b = await body(req);
      const id = Number(b.id);
      const rr = await db.prepare("UPDATE referrals SET status='rejected' WHERE id=? AND status='pending'").bind(id).run();
      if (rr.meta.changes !== 1) return fail("NOT_FOUND", "Pending referral not found.", 404);
      await adminLog(db, aid, "referral_rejected", { id, reason: clean(b.reason, 200) });
      return ok({ rejected: true });
    }

    // Admin Roles RBAC
    if (p === "/api/admin/roles" && m === "GET") {
      await ensureAdminRolesTable(db);
      const r = await db.prepare("SELECT * FROM admin_roles ORDER BY email").all();
      return ok({ allowedAdminEmails: adminEmails(env), roles: r.results || [] });
    }

    if (p === "/api/admin/roles" && ["POST", "PUT"].includes(m)) {
      await ensureAdminRolesTable(db);
      const b = await body(req);
      const email = clean(b.email, 254).toLowerCase();
      const role = clean(b.role, 32);
      if (!email || !ROLE_PERMISSIONS[role]) {
        return fail("INVALID_ROLE", `Valid email and role (${Object.keys(ROLE_PERMISSIONS).join(", ")}) required.`);
      }
      const perms = ROLE_PERMISSIONS[role];
      await db
        .prepare(
          `INSERT INTO admin_roles(email,role,permissions_json,updated_by,updated_at)
           VALUES(?,?,?,?,?)
           ON CONFLICT(email) DO UPDATE SET role=excluded.role,permissions_json=excluded.permissions_json,updated_by=excluded.updated_by,updated_at=excluded.updated_at`
        )
        .bind(email, role, JSON.stringify(perms), a.user.email, now())
        .run();
      await adminLog(db, aid, "admin_role_update", { email, role });
      return ok({ saved: true, email, role, permissions: perms });
    }

    if (p === "/api/admin/logs" && m === "GET") {
      const action = clean(u.searchParams.get("action"), 60);
      const r = await db
        .prepare(
          "SELECT action,details,admin_id,created_at FROM admin_logs WHERE (?='' OR action=?) ORDER BY created_at DESC LIMIT 300"
        )
        .bind(action, action)
        .all();
      return ok({ logs: r.results || [] });
    }

    return fail("ADMIN_ROUTE_NOT_FOUND", "Admin endpoint not found.", 404);
  }

  return fail("NOT_FOUND", "API route not found.", 404);
}
}

// ---------------------------------------------------------------------------
// Frontend Views (Mobile-First, Zero Secrets, Fully Wired to Live APIs)
// ---------------------------------------------------------------------------
function renderUnlockPageHTML() {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Unlock Link — NUVIFLICK EARN</title>
<style>
*{box-sizing:border-box}body{font-family:system-ui,-apple-system,sans-serif;background:#090e1a;color:#f1f5f9;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px}
.card{background:#111827;border:1px solid #1f2937;border-radius:16px;max-width:440px;width:100%;padding:28px;text-align:center}
h1{margin:0 0 8px;font-size:22px}.muted{color:#94a3b8;font-size:14px}.step{font-size:40px;font-weight:800;color:#60a5fa;margin:16px 0}
button{width:100%;padding:12px 18px;border:none;border-radius:10px;background:#3b82f6;color:#fff;font-size:15px;font-weight:600;cursor:pointer}
button:disabled{background:#334155;color:#94a3b8;cursor:not-allowed}.msg{margin-top:14px;font-size:13px;color:#fca5a5}
</style></head><body><div class="card">
<h1>NUVIFLICK Link Unlock</h1>
<p class="muted" id="subtitle">Verifying unlock token...</p>
<div class="step" id="stepInfo">-</div>
<button id="actionBtn" disabled>Loading...</button>
<p class="msg" id="msg"></p>
</div><script>
const token = new URLSearchParams(location.search).get('token') || '';
const btn = document.getElementById('actionBtn');
const msg = document.getElementById('msg');
const sub = document.getElementById('subtitle');
const info = document.getElementById('stepInfo');
let timer = null;
async function api(path, opts={}){
  const r = await fetch(path, {credentials:'include',headers:{'Content-Type':'application/json'},...opts});
  const d = await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d?.error?.message || 'Request failed');
  return d;
}
async function load(){
  if(!token){ sub.textContent='Missing unlock token.'; return; }
  try{
    const d = await api('/api/unlock/status?token='+encodeURIComponent(token));
    info.textContent = 'Step ' + d.step + ' / ' + d.totalSteps;
    sub.textContent = d.step === 1 ? 'Click below to start unlocking.' : 'Wait for the server timer to complete.';
    if(d.step === 1){ btn.disabled=false; btn.textContent='Continue to Step 2'; btn.onclick=complete; }
    else { await startTimer(d.requiredSeconds || 3); }
  }catch(e){ sub.textContent=e.message; btn.disabled=true; }
}
async function startTimer(sec){
  await api('/api/unlock/start',{method:'POST',body:JSON.stringify({token})});
  let left = sec;
  btn.disabled = true;
  btn.textContent = 'Please wait ' + left + 's...';
  clearInterval(timer);
  timer = setInterval(()=>{
    left--;
    if(left <= 0){
      clearInterval(timer);
      btn.disabled=false;
      btn.textContent='Continue';
      btn.onclick=complete;
    } else { btn.textContent='Please wait ' + left + 's...'; }
  }, 1000);
}
async function complete(){
  msg.textContent=''; btn.disabled=true;
  try{
    const d = await api('/api/unlock/complete',{method:'POST',body:JSON.stringify({token})});
    if(d.completed && d.destination){ sub.textContent='Unlocked! Redirecting...'; location.href=d.destination; }
    else load();
  }catch(e){ msg.textContent=e.message; btn.disabled=false; }
}
load();
</script></body></html>`;
}

function renderUserDashboardHTML() {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NUVIFLICK EARN v5.0 — Rewards Dashboard</title>
<style>
:root{--bg:#090e1a;--card:#111827;--border:#1f2937;--text:#f1f5f9;--muted:#94a3b8;--accent:#3b82f6;--green:#10b981;--amber:#f59e0b;--red:#ef4444}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);line-height:1.45}
header{position:sticky;top:0;z-index:20;background:rgba(17,24,39,.95);backdrop-filter:blur(8px);border-bottom:1px solid var(--border);padding:12px 16px;display:flex;align-items:center;justify-content:space-between;gap:12px}
.brand{font-weight:800;font-size:17px;letter-spacing:.3px}.brand span{color:var(--accent)}
.hdr-right{display:flex;align-items:center;gap:8px}
.wrap{max-width:1080px;margin:0 auto;padding:16px}
.card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:16px;margin-bottom:14px}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(170px,1fr))}
.stat-label{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.5px}
.stat-val{font-size:24px;font-weight:800;margin-top:4px}.stat-sub{font-size:12px;color:var(--muted)}
.tabs{display:flex;gap:6px;overflow-x:auto;padding-bottom:6px;margin-bottom:14px}
.tab{background:#1e293b;border:1px solid var(--border);color:var(--muted);padding:8px 14px;border-radius:999px;font-size:13px;font-weight:600;white-space:nowrap;cursor:pointer}
.tab.active{background:var(--accent);color:#fff;border-color:var(--accent)}
.btn{background:var(--accent);color:#fff;border:none;border-radius:9px;padding:9px 14px;font-weight:600;font-size:13px;cursor:pointer}
.btn:disabled{opacity:.5;cursor:not-allowed}.btn-sec{background:#1e293b;border:1px solid #334155;color:var(--text)}
.btn-green{background:var(--green)}.btn-red{background:var(--red)}
input,select,textarea{width:100%;padding:9px 11px;border-radius:9px;border:1px solid #334155;background:#0f172a;color:var(--text);font-size:14px;margin-top:4px}
label{font-size:12px;color:var(--muted);display:block;margin-top:10px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;justify-content:space-between}
.badge{display:inline-block;padding:3px 8px;border-radius:999px;font-size:11px;font-weight:700}
.b-ok{background:rgba(16,185,129,.15);color:#6ee7b7}.b-warn{background:rgba(245,158,11,.15);color:#fcd34d}.b-err{background:rgba(239,68,68,.15);color:#fca5a5}
.bar{height:8px;background:#1e293b;border-radius:999px;overflow:hidden;margin-top:6px}.bar>i{display:block;height:100%;background:var(--accent)}
.toast{position:fixed;bottom:18px;right:18px;max-width:340px;padding:12px 16px;border-radius:10px;font-size:13px;font-weight:600;display:none;z-index:100}
.toast.ok{background:#065f46;color:#ecfdf5;display:block}.toast.err{background:#7f1d1d;color:#fef2f2;display:block}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:9px 6px;border-bottom:1px solid var(--border);text-align:left}th{color:var(--muted);font-weight:600}
.hidden{display:none!important}.tbl-wrap{overflow-x:auto}
.wheel-box{text-align:center;padding:12px}.wheel-circle{width:200px;height:200px;border-radius:50%;border:6px solid #334155;margin:10px auto;display:flex;align-items:center;justify-content:center;background:radial-gradient(circle,#1e293b,#0f172a);font-size:20px;font-weight:800;transition:transform 1.2s cubic-bezier(.2,.8,.2,1)}
</style></head><body>
<header>
  <div class="brand">NUVIFLICK <span>EARN</span> v5.0</div>
  <div class="hdr-right">
    <a id="adminLink" href="/admin" class="btn btn-sec hidden" style="text-decoration:none">Admin</a>
    <button id="logoutBtn" class="btn btn-sec hidden">Logout</button>
  </div>
</header>
<div class="wrap">
  <div id="guestView" class="card hidden" style="text-align:center;padding:40px 20px">
    <h1 style="margin:0 0 10px">Earn Coins &amp; Redeem Rewards</h1>
    <p style="color:var(--muted);max-width:480px;margin:0 auto 20px">Sign in securely with Google to receive your one-time 100 coin welcome bonus, complete daily missions, spin the wheel, verify Telegram channels, and redeem UPI rewards (1,000 coins = ₹20).</p>
    <a id="googleLoginBtn" href="/api/auth/google" class="btn" style="text-decoration:none;display:inline-block;padding:12px 24px;font-size:15px">Sign in with Google</a>
  </div>

  <div id="appView" class="hidden">
    <div class="tabs" id="tabs">
      <button class="tab active" data-tab="wallet">Wallet</button>
      <button class="tab" data-tab="missions">Missions</button>
      <button class="tab" data-tab="spin">Spin Wheel</button>
      <button class="tab" data-tab="telegram">Telegram</button>
      <button class="tab" data-tab="referrals">Referrals</button>
      <button class="tab" data-tab="withdraw">Withdraw</button>
      <button class="tab" data-tab="links">Short Links</button>
    </div>

    <div id="tab-wallet">
      <div class="grid" id="walletStats"></div>
      <div class="card">
        <div class="row"><strong>Daily Earning Progress</strong><span id="earnProgText" class="stat-sub"></span></div>
        <div class="bar"><i id="earnProgBar" style="width:0%"></i></div>
        <div class="row" style="margin-top:14px"><strong>Daily Redemption Progress</strong><span id="redeemProgText" class="stat-sub"></span></div>
        <div class="bar"><i id="redeemProgBar" style="width:0%;background:var(--amber)"></i></div>
        <div style="margin-top:14px"><button id="loginRewardBtn" class="btn btn-green">Claim Daily Login Reward</button></div>
      </div>
      <div class="card"><h3 style="margin:0 0 10px">Wallet Transaction History</h3><div class="tbl-wrap" id="txList">Loading...</div></div>
      <div id="normalAdsBox"></div>
    </div>

    <div id="tab-missions" class="hidden">
      <div class="card"><h3 style="margin:0 0 10px">Active Missions</h3><div id="missionsList">Loading...</div></div>
      <div class="card"><h3 style="margin:0 0 10px">My Mission Claims</h3><div class="tbl-wrap" id="missionHistory">Loading...</div></div>
    </div>

    <div id="tab-spin" class="hidden">
      <div class="card wheel-box">
        <h3 style="margin:0">Server-Verified Spin Wheel</h3>
        <p class="stat-sub" id="spinMeta">Loading...</p>
        <div class="wheel-circle" id="wheelCircle">SPIN</div>
        <button id="spinBtn" class="btn" style="max-width:220px">Spin Now</button>
        <div id="spinPrizes" style="margin-top:14px;font-size:13px;color:var(--muted)"></div>
      </div>
    </div>

    <div id="tab-telegram" class="hidden">
      <div class="card">
        <h3 style="margin:0 0 8px">Verify &amp; Link Your Telegram Account</h3>
        <p class="stat-sub">Direct Telegram User ID entry is disabled for security. Generate a single-use expiring code and send it to our official Telegram Bot to prove ownership. Leaving a required channel immediately disables future Telegram rewards.</p>
        <div style="margin-top:10px"><button id="tgGenCodeBtn" class="btn">Generate Verification Deep-Link</button></div>
        <div id="tgCodeBox" class="stat-sub" style="margin-top:10px"></div>
        <div id="tgLinkStatus" class="stat-sub" style="margin-top:8px"></div>
      </div>
      <div class="card"><h3 style="margin:0 0 10px">Channels to Verify</h3><div id="tgChannels">Loading...</div></div>
    </div>

    <div id="tab-referrals" class="hidden">
      <div class="card">
        <h3 style="margin:0 0 8px">Your Referral Link</h3>
        <div class="row"><input id="refUrl" readonly style="flex:1"><button id="copyRefBtn" class="btn">Copy</button></div>
        <div class="grid" style="margin-top:12px" id="refStats"></div>
      </div>
      <div class="card"><h3 style="margin:0 0 10px">Referral History</h3><div class="tbl-wrap" id="refList">Loading...</div></div>
    </div>

    <div id="tab-withdraw" class="hidden">
      <div class="card">
        <h3 style="margin:0 0 8px">Request Withdrawal</h3>
        <p class="stat-sub" id="wdConfigText">Manual admin approval is mandatory.</p>
        <label>Coins to Withdraw</label><input id="wdCoins" type="number" min="100" step="100" placeholder="1000">
        <label>Payment Method</label><select id="wdMethod"></select>
        <label>Payment Details (encrypted AES-GCM at rest)</label><input id="wdDetails" placeholder="name@upi">
        <div style="margin-top:12px"><button id="wdSubmitBtn" class="btn btn-green">Submit Withdrawal Request</button></div>
      </div>
      <div class="card"><h3 style="margin:0 0 10px">Withdrawal History</h3><div class="tbl-wrap" id="wdList">Loading...</div></div>
    </div>

    <div id="tab-links" class="hidden">
      <div class="card">
        <h3 style="margin:0 0 8px">Create Short Link</h3>
        <label>Destination URL</label><input id="linkDest" placeholder="https://example.com">
        <label>Title (optional)</label><input id="linkTitle" placeholder="My link">
        <div style="margin-top:10px"><button id="createLinkBtn" class="btn">Create Short Link</button></div>
      </div>
      <div class="card"><h3 style="margin:0 0 10px">My Short Links</h3><div class="tbl-wrap" id="linksList">Loading...</div></div>
    </div>
  </div>
</div>
<div id="toast" class="toast"></div>
<script>
const $ = (id) => document.getElementById(id);
let CSRF = '';
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function toast(msg, type='ok'){const t=$('toast');t.textContent=msg;t.className='toast '+type;setTimeout(()=>{t.className='toast';},3500);}
function fmtDate(ts){return ts?new Date(ts*1000).toLocaleString():'-';}
async function api(path, opts={}){
  const h = {'Content-Type':'application/json',...(opts.headers||{})};
  if(opts.method && opts.method!=='GET' && CSRF) h['X-CSRF-Token'] = CSRF;
  const r = await fetch(path,{credentials:'include',...opts,headers:h});
  const d = await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d?.error?.message || ('Error '+r.status));
  return d;
}
document.querySelectorAll('.tab').forEach(b=>b.addEventListener('click',()=>{
  document.querySelectorAll('.tab').forEach(x=>x.classList.remove('active'));
  b.classList.add('active');
  const target = b.dataset.tab;
  ['wallet','missions','spin','telegram','referrals','withdraw','links'].forEach(t=>$('tab-'+t).classList.toggle('hidden', t!==target));
  if(target==='missions') loadMissions();
  if(target==='spin') loadSpin();
  if(target==='telegram') loadTelegram();
  if(target==='referrals') loadReferrals();
  if(target==='withdraw') loadWithdrawals();
  if(target==='links') loadLinks();
}));
async function init(){
  const ref = new URLSearchParams(location.search).get('ref');
  if(ref) $('googleLoginBtn').href = '/api/auth/google?ref=' + encodeURIComponent(ref);
  try{
    const me = await api('/api/auth/me');
    if(!me.user){ $('guestView').classList.remove('hidden'); return; }
    $('appView').classList.remove('hidden');
    $('logoutBtn').classList.remove('hidden');
    if(me.user.isAdmin) $('adminLink').classList.remove('hidden');
    const c = await api('/api/auth/csrf'); CSRF = c.csrfToken || '';
    await loadWallet();
    loadNormalAds();
  }catch(e){ $('guestView').classList.remove('hidden'); toast(e.message,'err'); }
}
$('logoutBtn').onclick = async()=>{try{await api('/api/auth/logout',{method:'POST'});location.reload();}catch(e){toast(e.message,'err');}};
$('loginRewardBtn').onclick = async()=>{try{const d=await api('/api/user/login-reward',{method:'POST',body:'{}'});toast('Credited '+d.credited+' coins!');loadWallet();}catch(e){toast(e.message,'err');}};
async function loadWallet(){
  const d = await api('/api/user/transactions');
  const w = d.wallet;
  $('walletStats').innerHTML = [
    ['Total Balance', w.totalBalance, '₹'+w.totalValueInr],
    ['Available Coins', w.availableCoins, '₹'+w.availableValueInr],
    ['Pending Coins', w.pendingCoins, 'WD: '+w.pendingWithdrawalCoins+' · M: '+w.pendingMissionCoins],
    ['Lifetime Earned', w.earnedTotal, 'Spent: '+w.spentTotal],
  ].map(([l,v,s])=>'<div class="card" style="margin:0"><div class="stat-label">'+esc(l)+'</div><div class="stat-val">'+esc(v)+'</div><div class="stat-sub">'+esc(s)+'</div></div>').join('');
  $('earnProgText').textContent = w.todayEarned+' / '+w.dailyEarningCap+' coins';
  $('earnProgBar').style.width = Math.min(100, (w.todayEarned/Math.max(1,w.dailyEarningCap))*100)+'%';
  $('redeemProgText').textContent = w.todayRedeemed+' / '+w.dailyRedemptionCap+' coins';
  $('redeemProgBar').style.width = Math.min(100, (w.todayRedeemed/Math.max(1,w.dailyRedemptionCap))*100)+'%';
  const txs = d.transactions||[];
  $('txList').innerHTML = txs.length ? '<table><tr><th>Date</th><th>Type</th><th>Reason</th><th>Amount</th></tr>'+txs.map(t=>'<tr><td>'+esc(fmtDate(t.created_at))+'</td><td>'+esc(t.type)+'</td><td>'+esc(t.reason)+'</td><td style="color:'+(t.amount>=0?'#6ee7b7':'#fca5a5')+';font-weight:700">'+(t.amount>0?'+':'')+esc(t.amount)+'</td></tr>').join('')+'</table>' : '<p class="stat-sub">No transactions yet.</p>';
}
async function loadNormalAds(){
  try{
    const d = await api('/api/ads');
    const ads = d.normalAds||[];
    if(!ads.length) return;
    $('normalAdsBox').innerHTML = ads.map(a=>'<div class="card"><div class="stat-label">Sponsored</div><a href="'+esc(a.ad_code||'#')+'" target="_blank" rel="noopener noreferrer" style="color:#93c5fd">'+esc(a.title||a.placement||a.slot_key)+'</a></div>').join('');
    ads.forEach(a=>api('/api/ads/event',{method:'POST',body:JSON.stringify({slotKey:a.slot_key,eventType:'impression'})}).catch(()=>{}));
  }catch{}
}
async function loadMissions(){
  const [mRes,hRes] = await Promise.all([api('/api/missions'), api('/api/user/missions/history')]);
  const ms = mRes.missions||[];
  $('missionsList').innerHTML = ms.length ? ms.map(m=>'<div class="card" style="background:#0f172a"><div class="row"><div><strong>'+esc(m.title)+'</strong> <span class="badge b-ok">+'+esc(m.reward_coins)+' coins</span><div class="stat-sub">'+esc(m.description||'')+'</div><div class="stat-sub">Type: '+esc(m.mission_type)+' · Verify: '+esc(m.verification_method)+' · Today: '+esc(m.today_claims)+'/'+(m.daily_limit??'∞')+'</div></div><div><input id="proof-'+m.id+'" placeholder="Proof / note" style="width:170px;margin:0 6px 0 0"><button class="btn" data-claim="'+m.id+'">Submit</button></div></div></div>').join('') : '<p class="stat-sub">No active missions right now.</p>';
  document.querySelectorAll('[data-claim]').forEach(btn=>btn.onclick=async()=>{
    const id = btn.dataset.claim;
    const proof = ($('proof-'+id)?.value||'').trim();
    try{await api('/api/missions/'+id+'/claim',{method:'POST',body:JSON.stringify({proof})});toast('Mission submitted for verification!');loadMissions();loadWallet();}catch(e){toast(e.message,'err');}
  });
  const hs = hRes.claims||[];
  $('missionHistory').innerHTML = hs.length ? '<table><tr><th>Mission</th><th>Date</th><th>Coins</th><th>Status</th></tr>'+hs.map(c=>'<tr><td>'+esc(c.mission_title)+'</td><td>'+esc(c.claim_date)+'</td><td>'+esc(c.reward_coins)+'</td><td><span class="badge '+(c.status==='approved'?'b-ok':c.status==='rejected'?'b-err':'b-warn')+'">'+esc(c.status)+'</span></td></tr>').join('')+'</table>' : '<p class="stat-sub">No mission claims yet.</p>';
}
let spinDeg = 0;
async function loadSpin(){
  const d = await api('/api/spin');
  $('spinMeta').textContent = d.enabled ? ('Used today: '+d.used+' / '+d.limit) : 'Spin wheel is currently disabled by admin.';
  $('spinBtn').disabled = !d.enabled || d.used >= d.limit;
  $('spinPrizes').textContent = 'Prizes: ' + (d.prizes||[]).map(p=>p.title+' ('+p.reward_coins+')').join(' · ');
}
$('spinBtn').onclick = async()=>{
  $('spinBtn').disabled = true;
  try{
    const d = await api('/api/spin',{method:'POST',body:'{}'});
    spinDeg += 720 + Math.floor(Math.random()*360);
    $('wheelCircle').style.transform = 'rotate('+spinDeg+'deg)';
    setTimeout(()=>{$('wheelCircle').textContent = '+'+d.prize.rewardCoins;toast('Won '+d.prize.title+' (+'+d.prize.rewardCoins+' coins)!');loadSpin();loadWallet();},900);
  }catch(e){toast(e.message,'err');loadSpin();}
};
async function loadTelegram(){
  const d = await api('/api/telegram/status');
  $('tgLinkStatus').textContent = d.linked ? ('Linked ID: '+d.link.telegram_user_id+(d.link.telegram_username?' (@'+d.link.telegram_username+')':'')) : 'Not linked yet.';
  const chs = d.channels||[];
  $('tgChannels').innerHTML = chs.length ? chs.map(c=>'<div class="card" style="background:#0f172a"><div class="row"><div><strong>'+esc(c.title)+'</strong> '+(c.isRequired?'<span class="badge b-warn">Required</span>':'')+' '+(c.rewardCoins?'<span class="badge b-ok">+'+esc(c.rewardCoins)+' coins</span>':'')+'<div class="stat-sub">Status: '+esc(c.membershipStatus)+(c.rewarded?' · Rewarded':'')+'</div></div><div class="row">'+(c.inviteUrl?'<a href="'+esc(c.inviteUrl)+'" target="_blank" rel="noopener noreferrer" class="btn btn-sec" style="text-decoration:none">Join</a>':'')+'<button class="btn" data-tgv="'+esc(c.channelId)+'">Verify</button></div></div></div>').join('') : '<p class="stat-sub">No Telegram channels configured yet.</p>';
  document.querySelectorAll('[data-tgv]').forEach(btn=>btn.onclick=async()=>{
    try{const r=await api('/api/telegram/verify',{method:'POST',body:JSON.stringify({channelId:btn.dataset.tgv})});toast(r.rewarded?('Verified! +'+r.rewardCoins+' coins credited.'):'Membership verified!');loadTelegram();loadWallet();}catch(e){toast(e.message,'err');loadTelegram();}
  });
}
$('tgGenCodeBtn').onclick = async()=>{
  try{
    const r = await api('/api/telegram/link-code',{method:'POST',body:'{}'});
    const linkHtml = r.deepLinkUrl ? ('<a href="'+esc(r.deepLinkUrl)+'" target="_blank" rel="noopener noreferrer" class="btn btn-sec" style="text-decoration:none;display:inline-block;margin-top:6px">Open Telegram Bot</a>') : '';
    $('tgCodeBox').innerHTML = 'Send this one-time command to the bot within '+Math.round(r.expiresInSeconds/60)+' min: <code>'+esc(r.startCommand)+'</code> '+linkHtml;
    toast('Verification code generated.');
    loadTelegram();
  }catch(e){toast(e.message,'err');}
};
async function loadReferrals(){
  const d = await api('/api/user/referrals');
  $('refUrl').value = d.referralUrl||'';
  $('refStats').innerHTML = [['Total',d.stats.total],['Pending',d.stats.pending],['Paid',d.stats.paid],['Earned',d.stats.coinsEarned+' coins']].map(([l,v])=>'<div class="card" style="margin:0"><div class="stat-label">'+esc(l)+'</div><div class="stat-val">'+esc(v)+'</div></div>').join('');
  const rs = d.referrals||[];
  $('refList').innerHTML = rs.length ? '<table><tr><th>Date</th><th>User #</th><th>Coins</th><th>Status</th></tr>'+rs.map(r=>'<tr><td>'+esc(fmtDate(r.created_at))+'</td><td>'+esc(r.referred_user_id)+'</td><td>'+esc(r.reward_coins)+'</td><td><span class="badge '+(r.status==='paid'?'b-ok':r.status==='rejected'?'b-err':'b-warn')+'">'+esc(r.status)+'</span></td></tr>').join('')+'</table>' : '<p class="stat-sub">No referrals yet.</p>';
}
$('copyRefBtn').onclick = ()=>{navigator.clipboard.writeText($('refUrl').value).then(()=>toast('Referral link copied!')).catch(()=>toast('Copy failed','err'));};
async function loadWithdrawals(){
  const d = await api('/api/withdrawals');
  const c = d.config;
  $('wdConfigText').textContent = 'Min: '+c.minimumWithdrawal+' · Max: '+c.maximumWithdrawal+' · Daily Cap: '+c.dailyRedemptionCap+' · Rate: '+c.coinsPerRupee+' coins = ₹1 (1,000 coins = ₹'+(1000/c.coinsPerRupee).toFixed(0)+')';
  $('wdMethod').innerHTML = (c.paymentMethods||['UPI']).map(m=>'<option value="'+esc(m)+'">'+esc(m)+'</option>').join('');
  const ws = d.withdrawals||[];
  $('wdList').innerHTML = ws.length ? '<table><tr><th>Date</th><th>Coins</th><th>INR</th><th>Method</th><th>Details</th><th>Status</th></tr>'+ws.map(w=>'<tr><td>'+esc(fmtDate(w.created_at))+'</td><td>'+esc(w.coins)+'</td><td>₹'+esc(w.amount_inr)+'</td><td>'+esc(w.payment_method)+'</td><td>'+esc(w.payment_details)+'</td><td><span class="badge '+(w.status==='paid'||w.status==='approved'?'b-ok':w.status==='rejected'?'b-err':'b-warn')+'">'+esc(w.status)+'</span></td></tr>').join('')+'</table>' : '<p class="stat-sub">No withdrawals yet.</p>';
}

let pendingWithdrawalKey = null;
let withdrawalSubmitting = false;

$('wdSubmitBtn').onclick = async () => {
  if (withdrawalSubmitting) return;

  const coins = Number($('wdCoins').value);
  const paymentMethod = $('wdMethod').value;
  const paymentDetails = $('wdDetails').value.trim();

  if (!Number.isSafeInteger(coins) || coins <= 0 || !paymentDetails) {
    toast('Enter valid withdrawal details.', 'err');
    return;
  }

  if (!pendingWithdrawalKey) {
    pendingWithdrawalKey =
      'wd-' + crypto.randomUUID();
  }

  withdrawalSubmitting = true;
  $('wdSubmitBtn').disabled = true;

  try {
    await api('/api/withdrawals', {
      method: 'POST',
      headers: {
        'Idempotency-Key': pendingWithdrawalKey
      },
      body: JSON.stringify({
        coins,
        paymentMethod,
        paymentDetails
      })
    });

    pendingWithdrawalKey = null;

    toast('Withdrawal requested! Pending admin review.');

    $('wdDetails').value = '';
    await loadWithdrawals();
    await loadWallet();

  } catch (e) {
    toast(e.message, 'err');
  } finally {
    withdrawalSubmitting = false;
    $('wdSubmitBtn').disabled = false;
  }
};

async function loadLinks(){
  const d = await api('/api/user/links');
  const ls = d.links||[];
  $('linksList').innerHTML = ls.length ? '<table><tr><th>Slug</th><th>Destination</th><th>Clicks</th><th>Status</th></tr>'+ls.map(l=>'<tr><td>/s/'+esc(l.slug)+'</td><td>'+esc(l.destination_url)+'</td><td>'+esc(l.click_count)+'</td><td>'+esc(l.status)+'</td></tr>').join('')+'</table>' : '<p class="stat-sub">No short links yet.</p>';
}
$('createLinkBtn').onclick = async()=>{
  try{
    const r = await api('/api/links',{method:'POST',body:JSON.stringify({destination:$('linkDest').value.trim(),title:$('linkTitle').value.trim()})});
    toast('Created: '+r.shortUrl);$('linkDest').value='';$('linkTitle').value='';loadLinks();
  }catch(e){toast(e.message,'err');}
};
init();
</script></body></html>`;
}

function renderAdminPanelHTML() {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NUVIFLICK EARN v5.0 — Admin Panel</title>
<style>
:root{--bg:#090e1a;--card:#111827;--border:#1f2937;--text:#f1f5f9;--muted:#94a3b8;--accent:#3b82f6;--green:#10b981;--red:#ef4444;--amber:#f59e0b}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text)}
header{background:#111827;border-bottom:1px solid var(--border);padding:12px 16px;display:flex;align-items:center;justify-content:space-between}
.wrap{max-width:1200px;margin:0 auto;padding:16px}.card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:16px;margin-bottom:14px}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(165px,1fr))}
.tabs{display:flex;gap:6px;overflow-x:auto;padding-bottom:6px;margin-bottom:14px}
.tab{background:#1e293b;border:1px solid var(--border);color:var(--muted);padding:8px 13px;border-radius:999px;font-size:13px;font-weight:600;cursor:pointer;white-space:nowrap}
.tab.active{background:var(--accent);color:#fff;border-color:var(--accent)}
.btn{background:var(--accent);color:#fff;border:none;border-radius:8px;padding:7px 12px;font-weight:600;font-size:12px;cursor:pointer}.btn-g{background:var(--green)}.btn-r{background:var(--red)}.btn-s{background:#1e293b;border:1px solid #334155}
input,select,textarea{padding:8px 10px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:var(--text);font-size:13px;width:100%;margin-top:4px}
label{display:block;font-size:12px;color:var(--muted);margin-top:8px}.hidden{display:none!important}.tbl-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:12.5px}th,td{padding:8px 6px;border-bottom:1px solid var(--border);text-align:left}th{color:var(--muted)}
.toast{position:fixed;bottom:16px;right:16px;padding:12px 16px;border-radius:10px;font-size:13px;font-weight:600;display:none;z-index:100}
.toast.ok{background:#065f46;color:#fff;display:block}.toast.err{background:#7f1d1d;color:#fff;display:block}
</style></head><body>
<header><strong>NUVIFLICK EARN — Admin Panel v5.0</strong><div><a href="/" class="btn btn-s" style="text-decoration:none">User Dashboard</a></div></header>
<div class="wrap">
  <div id="denied" class="card hidden"><h2>Admin Access Required</h2><p style="color:var(--muted)">Sign in with an authorized administrator Google account first.</p><a href="/api/auth/google" class="btn" style="text-decoration:none">Sign in with Google</a></div>
  <div id="panel" class="hidden">
    <div class="tabs">
      <button class="tab active" data-t="dash">Dashboard</button>
      <button class="tab" data-t="users">Users</button>
      <button class="tab" data-t="withdrawals">Withdrawals</button>
      <button class="tab" data-t="missions">Missions</button>
      <button class="tab" data-t="claims">Claims</button>
      <button class="tab" data-t="telegram">Telegram</button>
      <button class="tab" data-t="ads">Ads</button>
      <button class="tab" data-t="spin">Spin</button>
      <button class="tab" data-t="referrals">Referrals</button>
      <button class="tab" data-t="settings">Settings</button>
      <button class="tab" data-t="logs">Logs</button>
    </div>
    <div id="t-dash"><div class="grid" id="dashGrid"></div></div>
    <div id="t-users" class="hidden"><div class="card"><div style="display:flex;gap:8px"><input id="uq" placeholder="Search email, name or ID"><button class="btn" id="uqBtn">Search</button></div><div class="tbl-wrap" id="usersTbl" style="margin-top:10px"></div></div></div>
    <div id="t-withdrawals" class="hidden"><div class="card"><div style="display:flex;gap:8px;margin-bottom:10px"><select id="wdFilter" style="width:160px"><option value="">All</option><option value="pending">Pending</option><option value="approved">Approved</option><option value="paid">Paid</option><option value="rejected">Rejected</option></select><button class="btn" id="wdLoadBtn">Refresh</button><button class="btn btn-s" id="wdRevealBtn">Reveal Decrypted (Audited)</button></div><div class="tbl-wrap" id="wdTbl"></div></div></div>
    <div id="t-missions" class="hidden"><div class="card"><h3>Create / Update Mission</h3><div class="grid"><input id="mTitle" placeholder="Title"><input id="mCoins" type="number" placeholder="Reward coins"><select id="mType"><option value="daily">daily</option><option value="extra">extra</option><option value="telegram">telegram</option></select><select id="mVerify"><option value="manual">manual</option><option value="automatic">automatic</option></select></div><input id="mDesc" placeholder="Description" style="margin-top:8px"><button class="btn" id="mSaveBtn" style="margin-top:8px">Save Mission</button></div><div class="card tbl-wrap" id="missionsTbl"></div></div>
    <div id="t-claims" class="hidden"><div class="card tbl-wrap" id="claimsTbl"></div></div>
    <div id="t-telegram" class="hidden"><div class="card"><h3>Add Telegram Channel</h3><div class="grid"><input id="tgChId" placeholder="@channel or -100..."><input id="tgTitle" placeholder="Channel title"><input id="tgUrl" placeholder="https://t.me/..."><input id="tgReward" type="number" placeholder="Join reward coins"></div><label><input type="checkbox" id="tgReq" style="width:auto"> Required for protected missions</label><button class="btn" id="tgSaveBtn" style="margin-top:8px">Save Channel</button></div><div class="card tbl-wrap" id="tgTbl"></div></div>
    <div id="t-ads" class="hidden"><div class="card"><h3>Save Ad Slot</h3><div class="grid"><input id="adKey" placeholder="slot_key"><input id="adTitle" placeholder="Title"><select id="adType"><option value="normal">normal (never credits)</option><option value="rewarded">rewarded (S2S HMAC only)</option></select><input id="adReward" type="number" placeholder="Reward coins"></div><input id="adUrl" placeholder="https:// creative URL" style="margin-top:8px"><button class="btn" id="adSaveBtn" style="margin-top:8px">Save Ad Slot</button></div><div class="card tbl-wrap" id="adsTbl"></div></div>
    <div id="t-spin" class="hidden"><div class="card"><h3>Add Spin Prize</h3><div class="grid"><input id="spTitle" placeholder="Prize title"><input id="spCoins" type="number" placeholder="Coins"><input id="spProb" type="number" step="0.1" placeholder="Probability weight"></div><button class="btn" id="spSaveBtn" style="margin-top:8px">Save Prize</button></div><div class="card tbl-wrap" id="spinTbl"></div></div>
    <div id="t-referrals" class="hidden"><div class="card tbl-wrap" id="refTbl"></div></div>
    <div id="t-settings" class="hidden"><div class="card"><h3>System Settings (JSON)</h3><textarea id="setJson" rows="12"></textarea><button class="btn btn-g" id="setSaveBtn" style="margin-top:8px">Save Settings</button></div></div>
    <div id="t-logs" class="hidden"><div class="card tbl-wrap" id="logsTbl"></div></div>
  </div>
</div>
<div id="toast" class="toast"></div>
<script>
const $ = (id)=>document.getElementById(id);
let CSRF='';
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function toast(m,t='ok'){const el=$('toast');el.textContent=m;el.className='toast '+t;setTimeout(()=>el.className='toast',3500);}
async function api(p,o={}){
  const h={'Content-Type':'application/json',...(o.headers||{})};
  if(o.method&&o.method!=='GET'&&CSRF) h['X-CSRF-Token']=CSRF;
  const r=await fetch(p,{credentials:'include',...o,headers:h});
  const d=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d?.error?.message||('HTTP '+r.status));
  return d;
}
document.querySelectorAll('.tab').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('.tab').forEach(x=>x.classList.remove('active'));b.classList.add('active');
  const t=b.dataset.t;
  ['dash','users','withdrawals','missions','claims','telegram','ads','spin','referrals','settings','logs'].forEach(k=>$('t-'+k).classList.toggle('hidden',k!==t));
  ({dash:loadDash,users:loadUsers,withdrawals:()=>loadWd(false),missions:loadMissions,claims:loadClaims,telegram:loadTg,ads:loadAds,spin:loadSpin,referrals:loadRefs,settings:loadSet,logs:loadLogs})[t]?.();
});
async function init(){
  try{
    const me=await api('/api/auth/me');
    if(!me.user||!me.user.isAdmin){$('denied').classList.remove('hidden');return;}
    CSRF=(await api('/api/auth/csrf')).csrfToken||'';
    $('panel').classList.remove('hidden');loadDash();
  }catch{$('denied').classList.remove('hidden');}
}
async function loadDash(){
  const d=await api('/api/admin/dashboard');
  $('dashGrid').innerHTML=Object.entries({Role:d.adminRole,Users:d.users,Active:d.activeUsers,Banned:d.bannedUsers,'Today Signups':d.todaySignups,'Today Coins':d.todayCoinsIssued,'Pending WD':d.pendingWithdrawals,'Paid INR':'₹'+d.totalPaidInr,'Pending Claims':d.pendingMissionClaims,'Circulation':d.totalCoinsInCirculation,'TG Channels':d.activeTelegramChannels,'Ad Slots':d.activeAdSlots}).map(([k,v])=>'<div class="card" style="margin:0"><div style="font-size:11px;color:#94a3b8">'+esc(k)+'</div><div style="font-size:22px;font-weight:800">'+esc(v)+'</div></div>').join('');
}
async function loadUsers(){
  const d=await api('/api/admin/users?q='+encodeURIComponent($('uq').value));
  $('usersTbl').innerHTML='<table><tr><th>ID</th><th>Name</th><th>Email</th><th>Coins</th><th>Status</th><th>Actions</th></tr>'+(d.users||[]).map(u=>'<tr><td>'+u.id+'</td><td>'+esc(u.name)+'</td><td>'+esc(u.email)+'</td><td>'+u.coins+'</td><td>'+esc(u.status)+'</td><td><button class="btn btn-r" data-ban="'+u.id+'">'+(u.status==='active'?'Ban':'Unban')+'</button> <button class="btn btn-s" data-adj="'+u.id+'">±Coins</button></td></tr>').join('')+'</table>';
  document.querySelectorAll('[data-ban]').forEach(b=>b.onclick=async()=>{const act=b.textContent==='Ban'?'ban':'unban';try{await api('/api/admin/users/'+b.dataset.ban+'/'+act,{method:'POST',body:'{}'});toast('User updated');loadUsers();}catch(e){toast(e.message,'err');}});
  document.querySelectorAll('[data-adj]').forEach(b=>b.onclick=async()=>{const v=prompt('Enter coin adjustment (e.g. 50 or -20):');if(!v)return;try{await api('/api/admin/users/'+b.dataset.adj,{method:'PATCH',body:JSON.stringify({adjustCoins:Number(v),reason:'Admin manual adjustment'})});toast('Coins adjusted');loadUsers();}catch(e){toast(e.message,'err');}});
}
$('uqBtn').onclick=loadUsers;
async function loadWd(reveal){
  const d=await api('/api/admin/withdrawals?status='+encodeURIComponent($('wdFilter').value)+(reveal?'&reveal=1':''));
  $('wdTbl').innerHTML='<table><tr><th>ID</th><th>User</th><th>Coins</th><th>INR</th><th>Details</th><th>Status</th><th>Actions</th></tr>'+(d.withdrawals||[]).map(w=>'<tr><td>'+w.id+'</td><td>'+esc(w.email)+'</td><td>'+w.coins+'</td><td>₹'+w.amount_inr+'</td><td>'+esc(w.payment_details)+'</td><td>'+esc(w.status)+'</td><td>'+(w.status==='pending'||w.status==='approved'?'<button class="btn btn-g" data-wd="'+w.id+':approved">Approve</button> <button class="btn" data-wd="'+w.id+':paid">Paid</button> <button class="btn btn-r" data-wd="'+w.id+':rejected">Reject</button>':'-')+'</td></tr>').join('')+'</table>';
  document.querySelectorAll('[data-wd]').forEach(b=>b.onclick=async()=>{const [id,st]=b.dataset.wd.split(':');try{await api('/api/admin/withdrawals/'+id,{method:'PATCH',body:JSON.stringify({status:st})});toast('Updated to '+st);loadWd(false);}catch(e){toast(e.message,'err');}});
}
$('wdLoadBtn').onclick=()=>loadWd(false);$('wdRevealBtn').onclick=()=>loadWd(true);
async function loadMissions(){
  const d=await api('/api/admin/missions');
  $('missionsTbl').innerHTML='<table><tr><th>ID</th><th>Title</th><th>Type</th><th>Verify</th><th>Coins</th><th>Status</th><th>Del</th></tr>'+(d.missions||[]).map(m=>'<tr><td>'+m.id+'</td><td>'+esc(m.title)+'</td><td>'+esc(m.mission_type)+'</td><td>'+esc(m.verification_method)+'</td><td>'+m.reward_coins+'</td><td>'+esc(m.status)+'</td><td><button class="btn btn-r" data-md="'+m.id+'">Delete</button></td></tr>').join('')+'</table>';
  document.querySelectorAll('[data-md]').forEach(b=>b.onclick=async()=>{try{await api('/api/admin/missions/'+b.dataset.md,{method:'DELETE'});toast('Deleted');loadMissions();}catch(e){toast(e.message,'err');}});
}
$('mSaveBtn').onclick=async()=>{try{await api('/api/admin/missions',{method:'POST',body:JSON.stringify({title:$('mTitle').value,description:$('mDesc').value,rewardCoins:Number($('mCoins').value),missionType:$('mType').value,verificationMethod:$('mVerify').value})});toast('Mission saved');loadMissions();}catch(e){toast(e.message,'err');}};
async function loadClaims(){
  const d=await api('/api/admin/mission-claims?status=pending');
  $('claimsTbl').innerHTML='<table><tr><th>ID</th><th>User</th><th>Mission</th><th>Coins</th><th>Proof</th><th>Actions</th></tr>'+(d.claims||[]).map(c=>'<tr><td>'+c.id+'</td><td>'+esc(c.user_email)+'</td><td>'+esc(c.mission_title)+'</td><td>'+c.reward_coins+'</td><td>'+esc(c.proof)+'</td><td><button class="btn btn-g" data-cl="'+c.id+':approved">Approve</button> <button class="btn btn-r" data-cl="'+c.id+':rejected">Reject</button></td></tr>').join('')+'</table>';
  document.querySelectorAll('[data-cl]').forEach(b=>b.onclick=async()=>{const [id,st]=b.dataset.cl.split(':');try{await api('/api/admin/mission-claims/'+id,{method:'PATCH',body:JSON.stringify({status:st})});toast('Claim '+st);loadClaims();}catch(e){toast(e.message,'err');}});
}
async function loadTg(){
  const d=await api('/api/admin/telegram/channels');
  $('tgTbl').innerHTML='<table><tr><th>ID</th><th>Channel</th><th>Title</th><th>Coins</th><th>Bot OK</th><th>Actions</th></tr>'+(d.channels||[]).map(c=>'<tr><td>'+c.id+'</td><td>'+esc(c.channel_id)+'</td><td>'+esc(c.title)+'</td><td>'+c.reward_coins+'</td><td>'+(c.bot_can_check?'Yes':'No')+'</td><td><button class="btn" data-tgc="'+c.id+'">Check Bot</button> <button class="btn btn-r" data-tgd="'+c.id+'">Delete</button></td></tr>').join('')+'</table>';
  document.querySelectorAll('[data-tgc]').forEach(b=>b.onclick=async()=>{try{const r=await api('/api/admin/telegram/channels/'+b.dataset.tgc+'/check-bot',{method:'POST',body:'{}'});toast(r.canCheck?'Bot is admin!':'Bot error: '+r.error, r.canCheck?'ok':'err');loadTg();}catch(e){toast(e.message,'err');}});
  document.querySelectorAll('[data-tgd]').forEach(b=>b.onclick=async()=>{try{await api('/api/admin/telegram/channels/'+b.dataset.tgd,{method:'DELETE'});toast('Deleted');loadTg();}catch(e){toast(e.message,'err');}});
}
$('tgSaveBtn').onclick=async()=>{try{await api('/api/admin/telegram/channels',{method:'POST',body:JSON.stringify({channelId:$('tgChId').value,title:$('tgTitle').value,inviteUrl:$('tgUrl').value,rewardCoins:Number($('tgReward').value||0),isRequired:$('tgReq').checked})});toast('Channel saved');loadTg();}catch(e){toast(e.message,'err');}};
async function loadAds(){
  const d=await api('/api/admin/ads');
  $('adsTbl').innerHTML='<table><tr><th>Key</th><th>Type</th><th>Coins</th><th>Status</th><th>Del</th></tr>'+(d.ads||[]).map(a=>'<tr><td>'+esc(a.slot_key)+'</td><td>'+esc(a.ad_type)+'</td><td>'+a.reward_coins+'</td><td>'+esc(a.status)+'</td><td><button class="btn btn-r" data-add="'+esc(a.slot_key)+'">Delete</button></td></tr>').join('')+'</table>';
  document.querySelectorAll('[data-add]').forEach(b=>b.onclick=async()=>{try{await api('/api/admin/ads/'+encodeURIComponent(b.dataset.add),{method:'DELETE'});toast('Deleted');loadAds();}catch(e){toast(e.message,'err');}});
}
$('adSaveBtn').onclick=async()=>{try{await api('/api/admin/ads',{method:'POST',body:JSON.stringify({slotKey:$('adKey').value,title:$('adTitle').value,adType:$('adType').value,rewardCoins:Number($('adReward').value||0),adCode:$('adUrl').value})});toast('Ad slot saved');loadAds();}catch(e){toast(e.message,'err');}};
async function loadSpin(){
  const d=await api('/api/admin/spin-prizes');
  $('spinTbl').innerHTML='<table><tr><th>ID</th><th>Title</th><th>Coins</th><th>Weight</th><th>Status</th><th>Del</th></tr>'+(d.prizes||[]).map(p=>'<tr><td>'+p.id+'</td><td>'+esc(p.title)+'</td><td>'+p.reward_coins+'</td><td>'+p.probability+'</td><td>'+esc(p.status)+'</td><td><button class="btn btn-r" data-spd="'+p.id+'">Delete</button></td></tr>').join('')+'</table>';
  document.querySelectorAll('[data-spd]').forEach(b=>b.onclick=async()=>{try{await api('/api/admin/spin-prizes/'+b.dataset.spd,{method:'DELETE'});toast('Deleted');loadSpin();}catch(e){toast(e.message,'err');}});
}
$('spSaveBtn').onclick=async()=>{try{await api('/api/admin/spin-prizes',{method:'POST',body:JSON.stringify({title:$('spTitle').value,rewardCoins:Number($('spCoins').value||0),probability:Number($('spProb').value||1)})});toast('Prize saved');loadSpin();}catch(e){toast(e.message,'err');}};
async function loadRefs(){
  const d=await api('/api/admin/referrals');
  $('refTbl').innerHTML='<table><tr><th>ID</th><th>Referrer</th><th>Referred</th><th>Coins</th><th>Risk</th><th>Status</th><th>Actions</th></tr>'+(d.referrals||[]).map(r=>'<tr><td>'+r.id+'</td><td>'+esc(r.referrer_email||r.referrer_id)+'</td><td>'+esc(r.referred_email||r.referred_user_id)+'</td><td>'+r.reward_coins+'</td><td>'+esc(r.risk_score??0)+'</td><td>'+esc(r.status)+'</td><td>'+(r.status==='pending'?'<button class="btn btn-g" data-ra="'+r.id+'">Approve</button> <button class="btn btn-r" data-rr="'+r.id+'">Reject</button>':'-')+'</td></tr>').join('')+'</table>';
  document.querySelectorAll('[data-ra]').forEach(b=>b.onclick=async()=>{try{await api('/api/admin/referrals/approve',{method:'POST',body:JSON.stringify({id:Number(b.dataset.ra)})});toast('Approved');loadRefs();}catch(e){toast(e.message,'err');}});
  document.querySelectorAll('[data-rr]').forEach(b=>b.onclick=async()=>{try{await api('/api/admin/referrals/reject',{method:'POST',body:JSON.stringify({id:Number(b.dataset.rr)})});toast('Rejected');loadRefs();}catch(e){toast(e.message,'err');}});
}
async function loadSet(){const d=await api('/api/admin/settings');$('setJson').value=JSON.stringify(d.settings,null,2);}
$('setSaveBtn').onclick=async()=>{try{await api('/api/admin/settings',{method:'PATCH',body:$('setJson').value});toast('Settings saved');}catch(e){toast(e.message,'err');}};
async function loadLogs(){
  const d=await api('/api/admin/logs');
  $('logsTbl').innerHTML='<table><tr><th>Time</th><th>Admin</th><th>Action</th><th>Details</th></tr>'+(d.logs||[]).map(l=>'<tr><td>'+esc(new Date(l.created_at*1000).toLocaleString())+'</td><td>'+esc(l.admin_id)+'</td><td>'+esc(l.action)+'</td><td>'+esc(l.details)+'</td></tr>').join('')+'</table>';
}
init();
</script></body></html>`;
}

// ---------------------------------------------------------------------------
// Cloudflare Worker Export & Durable Object
// ---------------------------------------------------------------------------
export default {
  async fetch(request, env, ctx) {
    const requestId = randomHex(8);
    try {
      const res = await route(request, env);
      return wrap(res, request, env, requestId);
    } catch (e) {
      if (e instanceof InputError) {
        return wrap(fail("BAD_REQUEST", e.message, 400), request, env, requestId);
      }
      console.error(
        JSON.stringify({
          level: "error",
          version: VERSION,
          requestId,
          method: request.method,
          path: new URL(request.url).pathname,
          message: e?.message || String(e),
        })
      );
      return wrap(fail("SERVER_ERROR", "An internal error occurred. Check Worker logs for details.", 500), request, env, requestId);
    }
  },
};

export class RateLimitDO {
  constructor(state) {
    this.state = state;
  }

  async cleanupExpired(nowSec) {
    const PAGE_LIMIT = 128;
    const MAX_PAGES_PER_ALARM = 10;
    let cursor = undefined;
    let nextExpiryMs = null;
    let pagesScanned = 0;
    let hasMore = false;

    do {
      const opts = { limit: PAGE_LIMIT };
      if (cursor !== undefined) opts.startAfter = cursor;
      const entries = await this.state.storage.list(opts);

      const expiredKeys = [];
      for (const [k, v] of entries.entries()) {
        cursor = k;
        if (!v || typeof v !== "object") {
          expiredKeys.push(k);
          continue;
        }
        const exp = Number(v.expiresAt || 0);
        if (!Number.isFinite(exp) || exp <= nowSec) {
          expiredKeys.push(k);
        } else {
          const expMs = exp * 1000;
          if (nextExpiryMs === null || expMs < nextExpiryMs) nextExpiryMs = expMs;
        }
      }

      if (expiredKeys.length > 0) await this.state.storage.delete(expiredKeys);
      pagesScanned += 1;
      hasMore = entries.size === PAGE_LIMIT;
    } while (hasMore && pagesScanned < MAX_PAGES_PER_ALARM);

    if (hasMore) {
      await this.state.storage.setAlarm(Date.now() + 1000);
    } else if (nextExpiryMs !== null) {
      await this.state.storage.setAlarm(Math.max(Date.now() + 5000, nextExpiryMs));
    }
  }

  async alarm() {
    const nowSec = Math.floor(Date.now() / 1000);
    try {
      await this.state.blockConcurrencyWhile(async () => {
        await this.cleanupExpired(nowSec);
      });
    } catch (err) {
      console.error("RateLimitDO alarm cleanup error:", err);
      await this.state.storage.setAlarm(Date.now() + 10000);
    }
  }

  async fetch(request) {
    return this.state.blockConcurrencyWhile(async () => {
      const url = new URL(request.url);
      let key = url.searchParams.get("key") || "global";
      let limit = Math.max(1, Number(url.searchParams.get("limit") || 60));
      let windowSec = Math.max(1, Number(url.searchParams.get("window") || url.searchParams.get("seconds") || 60));

      if (request.method === "POST") {
        try {
          const body = await request.json();
          if (body?.key) key = String(body.key);
          if (body?.limit != null) limit = Math.max(1, Number(body.limit));
          if (body?.seconds != null || body?.window != null) {
            windowSec = Math.max(1, Number(body.seconds ?? body.window));
          }
        } catch {
          // Fallback to query params
        }
      }

      const nowSec = Math.floor(Date.now() / 1000);
      const bucket = Math.floor(nowSec / windowSec);
      const storageKey = `${key}:${bucket}`;
      const expiresAt = (bucket + 1) * windowSec + 5;
      const resetIn = windowSec - (nowSec % windowSec);

      const cur = await this.state.storage.get(storageKey);
      const count = cur && typeof cur === "object" && Number(cur.expiresAt || 0) > nowSec ? Number(cur.count || 0) : 0;
      if (count >= limit) {
        return new Response(
          JSON.stringify({ allowed: false, remaining: 0, count, limit, resetIn, retryAfter: resetIn, scope: "global-do" }),
          { status: 429, headers: { "Content-Type": "application/json" } }
        );
      }

      const nextCount = count + 1;
      await this.state.storage.put(storageKey, { count: nextCount, expiresAt });

      const existingAlarm = await this.state.storage.getAlarm();
      const desiredAlarm = expiresAt * 1000;
      if (!existingAlarm || desiredAlarm < existingAlarm) {
        await this.state.storage.setAlarm(desiredAlarm);
      }

      return new Response(
        JSON.stringify({ allowed: true, remaining: Math.max(0, limit - nextCount), count: nextCount, limit, resetIn, scope: "global-do" }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    });
  }
}
