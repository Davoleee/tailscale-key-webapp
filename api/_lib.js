// Shared helpers for all /api/* functions. Filename starts with "_" so
// Vercel does NOT turn this into its own public route.
const crypto = require("crypto");

// Accept either naming: Vercel's Upstash integration uses KV_REST_API_URL/TOKEN,
// a manually-created Upstash DB uses UPSTASH_REDIS_REST_URL/TOKEN.
const REDIS_URL = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const REDIS_TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;

async function redisCmd(args) {
  if (!REDIS_URL || !REDIS_TOKEN) throw new Error("Redis is not configured");
  const r = await fetch(REDIS_URL, {
    method: "POST",
    headers: { Authorization: "Bearer " + REDIS_TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify(args),
  });
  const data = await r.json();
  if (data.error) throw new Error("Redis error: " + data.error);
  return data.result;
}

async function redisSetJSON(key, obj, exSeconds) {
  const val = JSON.stringify(obj);
  const args = exSeconds ? ["SET", key, val, "EX", String(exSeconds)] : ["SET", key, val];
  return redisCmd(args);
}
async function redisGetJSON(key) {
  const val = await redisCmd(["GET", key]);
  return val ? JSON.parse(val) : null;
}
async function redisDel(key) {
  return redisCmd(["DEL", key]);
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (err, derivedKey) => {
      if (err) reject(err);
      else resolve(salt + ":" + derivedKey.toString("hex"));
    });
  });
}
function verifyPassword(password, stored) {
  return new Promise((resolve, reject) => {
    const parts = String(stored || "").split(":");
    if (parts.length !== 2) return resolve(false);
    const [salt, hashHex] = parts;
    crypto.scrypt(password, salt, 64, (err, derivedKey) => {
      if (err) return reject(err);
      const hashBuffer = Buffer.from(hashHex, "hex");
      if (hashBuffer.length !== derivedKey.length) return resolve(false);
      resolve(crypto.timingSafeEqual(hashBuffer, derivedKey));
    });
  });
}

const OTP_TTL_SECONDS = 15 * 60;

function genOtp() {
  return crypto.randomInt(0, 10000).toString().padStart(4, "0");
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function isAllowed(email) {
  const list = (process.env.ALLOWED_EMAILS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  return list.includes(email.toLowerCase());
}

// Gmail SMTP via nodemailer. Needs GMAIL_USER (your Gmail address) and
// GMAIL_APP_PASSWORD (a 16-char Google "App Password", not your real password).
const nodemailer = require("nodemailer");
let _transporter = null;
function getTransporter() {
  if (!_transporter) {
    _transporter = nodemailer.createTransport({
      service: "gmail",
      auth: {
        user: process.env.GMAIL_USER,
        pass: process.env.GMAIL_APP_PASSWORD,
      },
    });
  }
  return _transporter;
}

async function sendOtpEmail(to, otp) {
  if (!process.env.GMAIL_USER || !process.env.GMAIL_APP_PASSWORD) {
    throw new Error("Gmail credentials are not configured");
  }
  await getTransporter().sendMail({
    from: '"Key Generator" <' + process.env.GMAIL_USER + ">",
    to,
    subject: "Your verification code",
    text: "Your verification code is " + otp + ". It expires in 15 minutes.",
  });
}

function requireSecret() {
  const s = process.env.SESSION_SECRET;
  if (!s) throw new Error("SESSION_SECRET is not set");
  return s;
}

function signSession(payloadObj) {
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
  const sig = crypto.createHmac("sha256", requireSecret()).update(payload).digest("base64url");
  return payload + "." + sig;
}
function verifySession(token) {
  if (!token) return null;
  const idx = token.indexOf(".");
  if (idx === -1) return null;
  const payload = token.slice(0, idx);
  const sig = token.slice(idx + 1);
  const expected = crypto.createHmac("sha256", requireSecret()).update(payload).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const obj = JSON.parse(Buffer.from(payload, "base64url").toString());
    if (!obj.exp || Date.now() > obj.exp) return null;
    return obj;
  } catch (e) {
    return null;
  }
}


// ---------- Short-lived purpose tokens (MFA step / setup step) ----------
function signPurposeToken(email, purpose, ttlMs) {
  return signSession({ email, purpose, exp: Date.now() + ttlMs });
}
function verifyPurposeToken(token, purpose) {
  const s = verifySession(token);
  if (!s || s.purpose !== purpose || !s.email) return null;
  return s;
}

function issueSession(res, email) {
  const token = signSession({ email, mfa: true, exp: Date.now() + 12 * 3600 * 1000 });
  res.setHeader("Set-Cookie", "session=" + token + "; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=" + 12 * 3600);
}

// ---------- TOTP (RFC 6238, SHA-1, 6 digits, 30s) ----------
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32Encode(buf) {
  let bits = 0, value = 0, out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(str) {
  let bits = 0, value = 0;
  const out = [];
  for (const ch of String(str).replace(/=+$/, "").toUpperCase()) {
    const idx = B32.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function genTotpSecret() {
  return base32Encode(crypto.randomBytes(20));
}
function hotp(secretB32, counter) {
  const key = base32Decode(secretB32);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac("sha1", key).update(buf).digest();
  const off = h[h.length - 1] & 0xf;
  const code = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(code % 1000000).padStart(6, "0");
}
// Returns the matching time-step (number) or null. Allows +-1 step of clock drift.
function verifyTotp(secretB32, code, nowMs) {
  code = String(code || "").replace(/\s+/g, "");
  if (!/^\d{6}$/.test(code)) return null;
  const step = Math.floor((nowMs || Date.now()) / 30000);
  let found = null;
  for (let d = -1; d <= 1; d++) {
    const expected = hotp(secretB32, step + d);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(code))) found = step + d;
  }
  return found;
}
function otpauthUri(email, secretB32) {
  const issuer = "Tailscale Key";
  return "otpauth://totp/" + encodeURIComponent(issuer + ":" + email) +
    "?secret=" + secretB32 + "&issuer=" + encodeURIComponent(issuer) + "&algorithm=SHA1&digits=6&period=30";
}

// ---------- Encrypt TOTP secrets at rest (AES-256-GCM, key from SESSION_SECRET) ----------
function encKey() {
  return crypto.createHash("sha256").update("mfa-enc:" + requireSecret()).digest();
}
function encryptSecret(plain) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", encKey(), iv);
  const ct = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  return iv.toString("base64") + "." + c.getAuthTag().toString("base64") + "." + ct.toString("base64");
}
function decryptSecret(blob) {
  const [iv, tag, ct] = String(blob).split(".").map((x) => Buffer.from(x, "base64"));
  const d = crypto.createDecipheriv("aes-256-gcm", encKey(), iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]).toString("utf8");
}

// ---------- Recovery codes (stored as HMAC hashes, shown once) ----------
function genRecoveryCodes(n) {
  const out = [];
  for (let i = 0; i < (n || 8); i++) {
    const raw = base32Encode(crypto.randomBytes(5)).slice(0, 8);
    out.push(raw.slice(0, 4) + "-" + raw.slice(4));
  }
  return out;
}
function normRecovery(code) {
  return String(code || "").toUpperCase().replace(/[^A-Z2-7]/g, "");
}
function hashRecovery(code) {
  return crypto.createHmac("sha256", requireSecret()).update("recovery:" + normRecovery(code)).digest("hex");
}

// ---------- MFA failure rate limit ----------
const MFA_MAX_FAILS = 5;
const MFA_LOCK_SECONDS = 15 * 60;
async function mfaLocked(email) {
  return Number((await redisCmd(["GET", "mfa-fail:" + email])) || 0) >= MFA_MAX_FAILS;
}
async function mfaFail(email) {
  await redisCmd(["INCR", "mfa-fail:" + email]);
  await redisCmd(["EXPIRE", "mfa-fail:" + email, String(MFA_LOCK_SECONDS)]);
}
async function mfaClear(email) {
  await redisDel("mfa-fail:" + email);
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  header.split(";").forEach((pair) => {
    const idx = pair.indexOf("=");
    if (idx === -1) return;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch (e) {
      out[k] = v;
    }
  });
  return out;
}

function bodyOf(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string") {
    try {
      return JSON.parse(req.body);
    } catch (e) {
      return {};
    }
  }
  return {};
}

module.exports = {
  redisCmd,
  redisSetJSON,
  redisGetJSON,
  redisDel,
  hashPassword,
  verifyPassword,
  genOtp,
  OTP_TTL_SECONDS,
  isValidEmail,
  isAllowed,
  sendOtpEmail,
  signSession,
  verifySession,
  parseCookies,
  bodyOf,
  signPurposeToken, verifyPurposeToken, issueSession,
  genTotpSecret, verifyTotp, hotp, otpauthUri, base32Encode, base32Decode,
  encryptSecret, decryptSecret,
  genRecoveryCodes, hashRecovery,
  mfaLocked, mfaFail, mfaClear,
};
