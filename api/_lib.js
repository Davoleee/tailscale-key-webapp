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
};
