// Shared helpers: errors, passwords, OTPs, dates, money, signed member-card tokens.
import crypto from 'node:crypto';
import { db, getSettings } from './db.js';

export const DEV_MODE = process.env.ANWS_LIVE !== '1'; // test mode: OTPs shown on screen, payments simulated

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}
export const fail = (status, message) => {
  throw new HttpError(status, message);
};
export const need = (value, label) => {
  if (value === undefined || value === null || String(value).trim() === '') fail(400, `${label} is required`);
  return String(value).trim();
};

// ---------- passwords ----------
export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  return `${salt}:${crypto.scryptSync(password, salt, 64).toString('hex')}`;
}
export function checkPassword(password, stored) {
  const [salt, hash] = stored.split(':');
  return crypto.timingSafeEqual(crypto.scryptSync(password, salt, 64), Buffer.from(hash, 'hex'));
}
export const randomId = (bytes = 16) => crypto.randomBytes(bytes).toString('hex');

// ---------- OTPs (email in production; shown on screen in test mode) ----------
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
export function sendOtp(email, purpose) {
  const code = String(crypto.randomInt(100000, 1000000));
  db.prepare("UPDATE otps SET used=1 WHERE email=? AND purpose=? AND used=0").run(email, purpose);
  db.prepare("INSERT INTO otps (email, purpose, code_hash, expires_at) VALUES (?, ?, ?, datetime('now','+10 minutes'))").run(
    email,
    purpose,
    sha(code)
  );
  console.log(`[email] OTP for ${email} (${purpose}): ${code}`);
  return DEV_MODE ? { sent: true, dev_otp: code } : { sent: true };
}
export function verifyOtp(email, purpose, code) {
  const row = db
    .prepare("SELECT * FROM otps WHERE email=? AND purpose=? AND used=0 AND expires_at > datetime('now') ORDER BY id DESC LIMIT 1")
    .get(email, purpose);
  if (!row) fail(400, 'The code has expired. Ask for a new one.');
  if (row.attempts >= 5) fail(429, 'Too many wrong codes. Ask for a new one.');
  if (row.code_hash !== sha(String(code || '').trim())) {
    db.prepare('UPDATE otps SET attempts = attempts + 1 WHERE id=?').run(row.id);
    fail(400, 'That code is not right');
  }
  db.prepare('UPDATE otps SET used=1 WHERE id=?').run(row.id);
}

// ---------- rate limits (S4) ----------
const hits = new Map();
export function rateLimit(key, max, windowMs) {
  const now = Date.now();
  const list = (hits.get(key) || []).filter((t) => now - t < windowMs);
  if (list.length >= max) fail(429, 'Too many attempts. Please wait a few minutes and try again.');
  list.push(now);
  hits.set(key, list);
}

// ---------- dates & financial year (April–March) ----------
export const today = () => new Date().toISOString().slice(0, 10);
export function fyOf(dateStr = today()) {
  const d = new Date(dateStr.slice(0, 10) + 'T00:00:00Z');
  const y = d.getUTCFullYear();
  const start = d.getUTCMonth() >= 3 ? y : y - 1;
  return `${start}-${String((start + 1) % 100).padStart(2, '0')}`;
}
export function fyEndOf(dateStr) {
  const start = Number(fyOf(dateStr).slice(0, 4));
  return `${start + 1}-03-31`;
}
export function addDays(dateStr, n) {
  const d = new Date(dateStr + 'T00:00:00Z');
  d.setUTCDate(d.getUTCDate() + n);
  return d.toISOString().slice(0, 10);
}
export function ageOn(dob) {
  if (!dob) return null;
  const b = new Date(dob + 'T00:00:00Z');
  if (Number.isNaN(b.getTime())) return null;
  const n = new Date();
  let age = n.getUTCFullYear() - b.getUTCFullYear();
  if (n.getUTCMonth() < b.getUTCMonth() || (n.getUTCMonth() === b.getUTCMonth() && n.getUTCDate() < b.getUTCDate())) age--;
  return age;
}

// ---------- money in words (Indian system) ----------
const ones = ['', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine', 'Ten', 'Eleven', 'Twelve', 'Thirteen', 'Fourteen', 'Fifteen', 'Sixteen', 'Seventeen', 'Eighteen', 'Nineteen'];
const tens = ['', '', 'Twenty', 'Thirty', 'Forty', 'Fifty', 'Sixty', 'Seventy', 'Eighty', 'Ninety'];
function two(n) {
  return n < 20 ? ones[n] : `${tens[Math.floor(n / 10)]}${n % 10 ? ' ' + ones[n % 10] : ''}`;
}
function three(n) {
  const h = Math.floor(n / 100);
  const r = n % 100;
  return [h ? `${ones[h]} Hundred` : '', r ? two(r) : ''].filter(Boolean).join(' ');
}
export function rupeesInWords(amount) {
  let n = Math.floor(amount);
  if (n === 0) return 'Rupees Zero Only';
  const parts = [];
  const crore = Math.floor(n / 1e7); n %= 1e7;
  const lakh = Math.floor(n / 1e5); n %= 1e5;
  const thousand = Math.floor(n / 1e3); n %= 1e3;
  if (crore) parts.push(`${three(crore)} Crore`);
  if (lakh) parts.push(`${two(lakh)} Lakh`);
  if (thousand) parts.push(`${two(thousand)} Thousand`);
  if (n) parts.push(three(n));
  return `Rupees ${parts.join(' ')} Only`;
}

// ---------- signed member-card QR tokens (M3.2) ----------
function cardSecret() {
  let row = db.prepare("SELECT value FROM settings WHERE key='_card_secret'").get();
  if (!row) {
    const v = randomId(32);
    db.prepare("INSERT INTO settings (key, value) VALUES ('_card_secret', ?)").run(v);
    row = { value: v };
  }
  return row.value;
}
const sign = (payload) => crypto.createHmac('sha256', cardSecret()).update(payload).digest('base64url').slice(0, 22);
export const CARD_TOKEN_SECONDS = 120;
export function issueCardToken(userId) {
  const exp = Math.floor(Date.now() / 1000) + CARD_TOKEN_SECONDS;
  const payload = `ANWS1.${userId}.${exp}`;
  return { token: `${payload}.${sign(payload)}`, expires_at: exp };
}
export function verifyCardToken(token) {
  const parts = String(token || '').trim().split('.');
  if (parts.length !== 4 || parts[0] !== 'ANWS1') fail(400, 'This is not an ANWS member card code');
  const payload = parts.slice(0, 3).join('.');
  const expected = sign(payload);
  if (parts[3].length !== expected.length || !crypto.timingSafeEqual(Buffer.from(parts[3]), Buffer.from(expected)))
    fail(400, 'This card code is not genuine');
  // allow a few minutes' grace for a card shown offline
  if (Number(parts[2]) + 300 < Date.now() / 1000) fail(400, 'This card code has expired. Ask the member to reopen their card.');
  return Number(parts[1]);
}

export function audit(userId, action, detail = '') {
  db.prepare('INSERT INTO audit_log (user_id, action, detail) VALUES (?, ?, ?)').run(userId, action, detail);
}

export function publicSettings() {
  const s = getSettings();
  for (const k of Object.keys(s)) if (k.startsWith('_')) delete s[k];
  return s;
}
