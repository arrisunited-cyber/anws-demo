// ANWS app API (prototype of the additions the real backend at api.anws.org.in needs).
// No dependencies: Node's http + built-in sqlite. Run: node server.js  (port 4000)
// All app routes live under /api/v1 so older app versions keep working after changes.
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { db, getSettings } from './db.js';
import {
  DEV_MODE, HttpError, fail, need, hashPassword, checkPassword, randomId, sendOtp, verifyOtp, rateLimit,
  today, fyOf, fyEndOf, addDays, ageOn, rupeesInWords, issueCardToken, verifyCardToken, CARD_TOKEN_SECONDS,
  audit, publicSettings,
} from './lib.js';

export { hashPassword };
const PORT = Number(process.env.PORT || 4000);
const COUNCIL_IDLE_MINUTES = 15;

// ---------- users ----------
const USER_FIELDS = `u.id, u.member_no, u.email, u.name, u.phone, u.dob, u.address, u.school_id, s.name AS school_name,
  u.batch_year, u.city, u.profession, u.company, u.bio, u.linkedin, u.membership_type, u.valid_till, u.role, u.status,
  u.status_note, u.directory_opt_in, u.is_mentor, u.notify_events, u.notify_csr, u.notify_gbm, u.created_at`;
const userRow = (id) => db.prepare(`SELECT ${USER_FIELDS} FROM users u LEFT JOIN schools s ON s.id=u.school_id WHERE u.id=?`).get(id);

function workingFundThisFy(userId) {
  const fy = fyOf();
  const rows = db.prepare("SELECT amount, paid_at FROM payments WHERE user_id=? AND type='working_fund' AND status='paid'").all(userId);
  return rows.filter((r) => fyOf(r.paid_at) === fy).reduce((a, r) => a + r.amount, 0);
}
function enrich(u) {
  if (!u) return u;
  const s = getSettings();
  const wf = workingFundThisFy(u.id);
  const active = u.status === 'approved' && (u.membership_type === 'lifetime' || (u.valid_till && u.valid_till >= today()));
  const daysLeft = u.valid_till ? Math.round((new Date(u.valid_till) - new Date(today())) / 86400000) : null;
  return {
    ...u,
    is_council: u.status === 'approved' && (u.role === 'council' || u.role === 'admin'),
    is_active: active,
    working_fund_this_fy: wf,
    voting_eligible: active && wf >= Number(s.working_fund_min || 500),
    has_paid_membership: !!db.prepare("SELECT 1 FROM payments WHERE user_id=? AND status='paid' AND type IN ('annual','lifetime')").get(u.id),
    renewal_due: u.status === 'approved' && u.membership_type === 'annual' && daysLeft !== null && daysLeft <= 30,
    days_left: daysLeft,
    age: ageOn(u.dob),
  };
}
const me = (id) => enrich(userRow(id));

function nextMemberNo() {
  const n = db.prepare("SELECT COUNT(*) AS n FROM users WHERE member_no IS NOT NULL").get().n + 1;
  return `ANWS-${String(n).padStart(4, '0')}`;
}

// ---------- router ----------
const routes = [];
// access: public | user (logged in, any status) | member (approved) | council | council_verified | admin
function route(method, pattern, access, handler) {
  const keys = [];
  const regex = new RegExp('^/api/v1' + pattern.replace(/:(\w+)/g, (_, k) => (keys.push(k), '([^/]+)')) + '/?$');
  routes.push({ method, regex, keys, access, handler });
}

// =====================================================================
// Auth (M1)
// =====================================================================
route('POST', '/auth/otp', 'public', ({ body, ip }) => {
  const email = need(body.email, 'Email').toLowerCase();
  const purpose = body.purpose;
  if (!['signup', 'reset'].includes(purpose)) fail(400, 'Unknown OTP purpose');
  rateLimit(`otp:${ip}`, 8, 10 * 60e3);
  rateLimit(`otp:${email}`, 5, 10 * 60e3);
  const exists = db.prepare("SELECT id FROM users WHERE email=? AND status!='deleted'").get(email);
  if (purpose === 'signup' && exists) fail(409, 'That email is already registered. Log in instead.');
  if (purpose === 'reset' && !exists) return { sent: true }; // don't reveal which emails exist
  return sendOtp(email, purpose);
});

route('POST', '/auth/register', 'public', ({ body, ip }) => {
  rateLimit(`register:${ip}`, 10, 10 * 60e3);
  const email = need(body.email, 'Email').toLowerCase();
  const password = need(body.password, 'Password');
  const name = need(body.name, 'Full name');
  const phone = need(body.phone, 'Phone');
  const dob = need(body.dob, 'Date of birth');
  if (ageOn(dob) === null) fail(400, 'Date of birth should look like 1995-06-21');
  need(body.school_id, 'JNV school');
  need(body.batch_year, 'Batch year');
  if (!body.consent) fail(400, 'Please accept the data consent to continue');
  if (password.length < 8) fail(400, 'Password must be at least 8 characters');
  if (db.prepare('SELECT 1 FROM users WHERE email = ?').get(email)) fail(409, 'That email is already registered');
  verifyOtp(email, 'signup', body.otp);
  const first = db.prepare('SELECT COUNT(*) AS n FROM users').get().n === 0;
  const info = db
    .prepare(
      `INSERT INTO users (email, email_verified, password_hash, name, phone, dob, address, school_id, batch_year, city, profession,
        role, status, member_no, consent_at) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))`
    )
    .run(email, hashPassword(password), name, phone, dob, body.address || '', Number(body.school_id), Number(body.batch_year),
      body.city || '', body.profession || '', first ? 'admin' : 'member', first ? 'approved' : 'pending', first ? 'ANWS-0001' : null);
  const id = Number(info.lastInsertRowid);
  audit(id, 'register', email);
  return { token: newSession(id), user: me(id) };
});

const failedLogins = new Map();
route('POST', '/auth/login', 'public', ({ body, ip }) => {
  const email = need(body.email, 'Email').toLowerCase();
  const password = need(body.password, 'Password');
  rateLimit(`login:${ip}`, 20, 10 * 60e3);
  const f = failedLogins.get(email);
  if (f && f.count >= 5 && Date.now() - f.at < 15 * 60e3) fail(429, 'Account locked for 15 minutes after too many wrong passwords. Use "Forgot password" if needed.');
  const row = db.prepare("SELECT id, password_hash FROM users WHERE email = ? AND status!='deleted'").get(email);
  if (!row || !checkPassword(password, row.password_hash)) {
    failedLogins.set(email, { count: (f && Date.now() - f.at < 15 * 60e3 ? f.count : 0) + 1, at: Date.now() });
    fail(401, 'Wrong email or password');
  }
  failedLogins.delete(email);
  return { token: newSession(row.id), user: me(row.id) };
});

route('POST', '/auth/reset', 'public', ({ body, ip }) => {
  rateLimit(`reset:${ip}`, 10, 10 * 60e3);
  const email = need(body.email, 'Email').toLowerCase();
  const password = need(body.password, 'New password');
  if (password.length < 8) fail(400, 'Password must be at least 8 characters');
  verifyOtp(email, 'reset', body.otp);
  const u = db.prepare("SELECT id FROM users WHERE email=? AND status!='deleted'").get(email);
  if (!u) fail(400, 'No account for that email');
  db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hashPassword(password), u.id);
  db.prepare('DELETE FROM sessions WHERE user_id=?').run(u.id); // revoke every device
  audit(u.id, 'password_reset');
  return { token: newSession(u.id), user: me(u.id) };
});

route('POST', '/auth/logout', 'user', ({ token }) => {
  db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
  return { ok: true };
});
route('POST', '/auth/logout-all', 'user', ({ me }) => {
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(me.id);
  return { ok: true };
});

function newSession(userId) {
  const token = randomId(32);
  db.prepare('INSERT INTO sessions (token, user_id) VALUES (?, ?)').run(token, userId);
  return token;
}

// =====================================================================
// My account (M8)
// =====================================================================
route('GET', '/me', 'user', ({ me }) => ({ user: me }));

route('PUT', '/me', 'user', ({ me: u, body }) => {
  const editable = ['name', 'phone', 'address', 'city', 'profession', 'company', 'bio', 'linkedin', 'directory_opt_in', 'is_mentor', 'notify_events', 'notify_csr', 'notify_gbm'];
  const next = { ...u };
  for (const f of editable) if (body[f] !== undefined) next[f] = body[f];
  if (!String(next.name || '').trim()) fail(400, 'Name is required');
  const flag = (v) => (v === true || v === 1 || v === '1' ? 1 : 0);
  if (flag(next.directory_opt_in) && u.age !== null && u.age < 18) fail(400, 'The directory is for members aged 18 and over');
  db.prepare(
    `UPDATE users SET name=?, phone=?, address=?, city=?, profession=?, company=?, bio=?, linkedin=?, directory_opt_in=?, is_mentor=?,
     notify_events=?, notify_csr=?, notify_gbm=? WHERE id=?`
  ).run(String(next.name).trim(), next.phone || '', next.address || '', next.city || '', next.profession || '', next.company || '',
    next.bio || '', next.linkedin || '', flag(next.directory_opt_in), flag(next.is_mentor), flag(next.notify_events),
    flag(next.notify_csr), flag(next.notify_gbm), u.id);
  return { user: me(u.id) };
});

route('GET', '/me/export', 'user', ({ me: u }) => ({
  exported_at: new Date().toISOString(),
  profile: u,
  payments: db.prepare("SELECT p.*, r.receipt_no FROM payments p LEFT JOIN receipts r ON r.payment_id=p.id WHERE p.user_id=?").all(u.id),
  rsvps: db.prepare('SELECT e.title, r.status FROM rsvps r JOIN events e ON e.id=r.event_id WHERE r.user_id=?').all(u.id),
  connections: db.prepare('SELECT * FROM connections WHERE from_id=? OR to_id=?').all(u.id, u.id),
  messages_sent: db.prepare('SELECT recipient_id, body, created_at FROM messages WHERE sender_id=?').all(u.id),
}));

// Delete my account (M8.5): personal data removed, payment records kept for audit (8 years).
route('POST', '/me/delete', 'user', ({ me: u, body }) => {
  const row = db.prepare('SELECT password_hash FROM users WHERE id=?').get(u.id);
  if (!checkPassword(String(body.password || ''), row.password_hash)) fail(401, 'Password is not right');
  db.prepare(
    `UPDATE users SET name='Deleted member', email=?, phone='', dob='', address='', city='', profession='', company='', bio='',
     linkedin='', directory_opt_in=0, is_mentor=0, status='deleted', deleted_at=datetime('now'), password_hash=? WHERE id=?`
  ).run(`deleted-${u.id}@deleted.invalid`, hashPassword(randomId()), u.id);
  for (const sql of ['DELETE FROM sessions WHERE user_id=?', 'DELETE FROM connections WHERE from_id=? OR to_id=?', 'DELETE FROM messages WHERE sender_id=? OR recipient_id=?',
    'DELETE FROM rsvps WHERE user_id=?', 'DELETE FROM chapter_members WHERE user_id=?', 'DELETE FROM posts WHERE author_id=?', 'DELETE FROM project_volunteers WHERE user_id=?'])
    db.prepare(sql).run(...(sql.includes(' OR ') ? [u.id, u.id] : [u.id]));
  audit(u.id, 'account_deleted');
  return { ok: true };
});

// =====================================================================
// Member card (M3)
// =====================================================================
route('GET', '/me/card', 'member', ({ me: u }) => {
  const s = getSettings();
  return {
    card: {
      name: u.name, member_no: u.member_no, school_name: u.school_name, batch_year: u.batch_year,
      membership_type: u.membership_type, valid_till: u.valid_till, is_active: u.is_active,
      voting_eligible: u.voting_eligible, society: s.group_name, reg_no: s.reg_no,
    },
    qr: issueCardToken(u.id),
    refresh_seconds: CARD_TOKEN_SECONDS - 20,
  };
});

// =====================================================================
// Public content (M10) — the same content the website shows
// =====================================================================
route('GET', '/society', 'public', () => publicSettings());
route('GET', '/schools', 'public', () => ({ schools: db.prepare('SELECT id, name, district, state FROM schools ORDER BY name').all() }));

// =====================================================================
// Payments & receipts (M1.3, M5, M8.2, F1–F7). Test gateway stands in for Razorpay.
// =====================================================================
const SERIES = { annual: 'MEM', lifetime: 'MEM', working_fund: 'WF', donation: 'DON', ticket: 'TKT' };
const TYPE_LABEL = { annual: 'Annual membership fee', lifetime: 'Lifetime membership fee', working_fund: 'Working fund contribution', donation: 'Donation', ticket: 'Event ticket' };
const DONATION_PURPOSES = ['General fund', 'Medical support', 'Scholarships', 'CSR project'];

route('POST', '/payments/checkout', 'public', ({ me: u, body, ip }) => {
  rateLimit(`pay:${ip}`, 30, 10 * 60e3);
  const s = getSettings();
  const key = need(body.idempotency_key, 'idempotency_key');
  const existing = db.prepare('SELECT order_ref FROM payments WHERE idempotency_key=? LIMIT 1').get(key);
  if (existing) return orderSummary(existing.order_ref); // a repeated tap never creates a second charge (M5.4)

  const items = Array.isArray(body.items) ? body.items.filter((i) => !(i.type === 'working_fund' && Number(i.amount) === 0)) : [];
  if (!items.length) fail(400, 'Nothing to pay');
  const payer = u
    ? { name: u.name, email: u.email, phone: u.phone, is_navodayan: 1 }
    : { name: need(body.payer?.name, 'Name'), email: need(body.payer?.email, 'Email'), phone: need(body.payer?.phone, 'Phone'), is_navodayan: body.payer?.is_navodayan ? 1 : 0 };
  const pan = String(body.payer?.pan || '').trim().toUpperCase();
  if (pan && !/^[A-Z]{5}[0-9]{4}[A-Z]$/.test(pan)) fail(400, 'PAN should look like ABCDE1234F');

  for (const it of items) {
    it.amount = Number(it.amount);
    if (!Number.isInteger(it.amount) || it.amount <= 0) fail(400, 'Amount must be a whole number of rupees');
    if (!SERIES[it.type] || it.type === 'ticket') fail(400, 'Unknown payment type');
    if (['annual', 'lifetime', 'working_fund'].includes(it.type) && !u) fail(401, 'Please log in to pay membership fees');
    if (it.type === 'annual' && it.amount !== Number(s.annual_fee)) fail(400, `The annual fee is ₹${s.annual_fee}`);
    if (it.type === 'lifetime') {
      if (!s.lifetime_fee) fail(400, 'Lifetime membership is not open yet');
      if (it.amount !== Number(s.lifetime_fee)) fail(400, `The lifetime fee is ₹${s.lifetime_fee}`);
    }
    if (it.type === 'working_fund' && it.amount < Number(s.working_fund_min)) fail(400, `Working fund must be ₹0 or at least ₹${s.working_fund_min}`);
    if (it.type === 'donation') {
      if (!body.citizen_declared) fail(400, 'Please confirm you are an Indian citizen (FCRA)');
      if (!DONATION_PURPOSES.includes(it.donation_purpose)) fail(400, 'Choose what the donation is for');
      if (it.donation_purpose === 'CSR project' && !db.prepare('SELECT 1 FROM projects WHERE id=?').get(Number(it.project_id))) fail(400, 'Choose a project');
    }
  }
  const orderRef = `order_${randomId(8)}`;
  const ins = db.prepare(
    `INSERT INTO payments (order_ref, idempotency_key, user_id, payer_name, payer_email, payer_phone, pan, is_navodayan, citizen_declared, type, donation_purpose, project_id, amount)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const it of items)
    ins.run(orderRef, key, u?.id ?? null, payer.name, payer.email.toLowerCase(), payer.phone || '', pan, payer.is_navodayan, body.citizen_declared ? 1 : 0,
      it.type, it.donation_purpose || '', it.project_id ? Number(it.project_id) : null, it.amount);
  return orderSummary(orderRef);
});

function orderSummary(orderRef) {
  const rows = db.prepare('SELECT * FROM payments WHERE order_ref=? ORDER BY id').all(orderRef);
  if (!rows.length) fail(404, 'Order not found');
  const receipts = db.prepare(`SELECT r.receipt_no FROM receipts r JOIN payments p ON p.id=r.payment_id WHERE p.order_ref=?`).all(orderRef).map((r) => r.receipt_no);
  return {
    order_ref: orderRef,
    status: rows[0].status,
    total: rows.reduce((a, r) => a + r.amount, 0),
    items: rows.map((r) => ({ type: r.type, label: TYPE_LABEL[r.type], purpose: r.donation_purpose, amount: r.amount })),
    receipts,
    test_mode: DEV_MODE,
  };
}

route('GET', '/payments/:order', 'public', ({ params }) => orderSummary(params.order));

// In production this is Razorpay's server-to-server webhook (verified signature); in test mode the app's
// test checkout calls it. Calling it twice never creates a second payment or receipt.
route('POST', '/payments/:order/confirm', 'public', ({ params, body }) => {
  const rows = db.prepare('SELECT * FROM payments WHERE order_ref=?').all(params.order);
  if (!rows.length) fail(404, 'Order not found');
  if (!DEV_MODE) fail(403, 'Payments are confirmed by the payment gateway');
  if (rows[0].status !== 'created') return orderSummary(params.order);
  if (body.result !== 'success') {
    db.prepare("UPDATE payments SET status='failed' WHERE order_ref=?").run(params.order);
    return orderSummary(params.order);
  }
  const payId = `pay_test_${randomId(7)}`;
  const mode = ['UPI', 'Card', 'Net banking'].includes(body.mode) ? body.mode : 'UPI';
  db.exec('BEGIN');
  try {
    for (const p of rows) {
      db.prepare("UPDATE payments SET status='paid', paid_at=datetime('now'), gateway_payment_id=?, mode=? WHERE id=?").run(payId, mode, p.id);
      issueReceipt(p.id);
      applyPaymentEffects(p);
    }
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
  const s = orderSummary(params.order);
  console.log(`[email] Receipt(s) ${s.receipts.join(', ')} emailed to ${rows[0].payer_email}`);
  return s;
});

function issueReceipt(paymentId) {
  const p = db.prepare('SELECT * FROM payments WHERE id=?').get(paymentId);
  const series = SERIES[p.type];
  const fy = fyOf(today());
  const seq = db.prepare('SELECT COALESCE(MAX(seq),0)+1 AS n FROM receipts WHERE series=? AND fy=?').get(series, fy).n;
  const no = `ANWS/${series}/${fy}/${String(seq).padStart(4, '0')}`;
  db.prepare('INSERT INTO receipts (payment_id, receipt_no, series, fy, seq) VALUES (?, ?, ?, ?, ?)').run(paymentId, no, series, fy, seq);
  return no;
}

function applyPaymentEffects(p) {
  if (!p.user_id) return;
  const u = db.prepare('SELECT valid_till, membership_type FROM users WHERE id=?').get(p.user_id);
  if (p.type === 'annual' && u.membership_type !== 'lifetime') {
    const base = u.valid_till && u.valid_till >= today() ? u.valid_till : today();
    db.prepare('UPDATE users SET valid_till=? WHERE id=?').run(fyEndOf(addDays(base, 1)), p.user_id);
  }
  if (p.type === 'lifetime') db.prepare("UPDATE users SET membership_type='lifetime', valid_till=NULL WHERE id=?").run(p.user_id);
}

function receiptDetail(no) {
  const r = db.prepare(`SELECT r.receipt_no, r.created_at, p.* FROM receipts r JOIN payments p ON p.id=r.payment_id WHERE r.receipt_no=?`).get(no);
  if (!r) fail(404, 'Receipt not found');
  const s = getSettings();
  const project = r.project_id ? db.prepare('SELECT title FROM projects WHERE id=?').get(r.project_id) : null;
  return {
    receipt_no: r.receipt_no, date: r.paid_at, payer_name: r.payer_name, payer_email: r.payer_email, pan: r.pan,
    amount: r.amount, amount_words: rupeesInWords(r.amount), type: r.type, label: TYPE_LABEL[r.type],
    purpose: r.type === 'donation' ? (project ? `CSR project: ${project.title}` : r.donation_purpose) : TYPE_LABEL[r.type],
    payment_id: r.gateway_payment_id, mode: r.mode, test_mode: r.gateway === 'test',
    society: { name: s.group_name, reg_no: s.reg_no, address: s.address, pan: s.pan, email: s.email, has_80g: s.has_80g === '1', reg_80g: s.reg_80g },
    user_id: r.user_id,
  };
}
route('GET', '/me/receipts', 'user', ({ me: u }) => ({
  receipts: db
    .prepare(`SELECT r.receipt_no, p.type, p.donation_purpose, p.amount, p.paid_at FROM receipts r JOIN payments p ON p.id=r.payment_id
              WHERE p.user_id=? OR (p.user_id IS NULL AND p.payer_email=?) ORDER BY p.paid_at DESC, r.id DESC`)
    .all(u.id, u.email)
    .map((r) => ({ ...r, label: TYPE_LABEL[r.type] })),
}));
route('GET', '/receipts', 'public', ({ me: u, query }) => {
  // Members see their own receipts; a guest donor can open the receipts of the order they just paid.
  const no = need(query.get('no'), 'Receipt number');
  const d = receiptDetail(no);
  const order = query.get('order');
  const okOwner = u && (d.user_id === u.id || d.payer_email === u.email);
  const okOrder = order && db.prepare('SELECT 1 FROM payments p JOIN receipts r ON r.payment_id=p.id WHERE r.receipt_no=? AND p.order_ref=?').get(no, order);
  const okCouncil = u?.is_council;
  if (!okOwner && !okOrder && !okCouncil) fail(403, 'Not your receipt');
  return { receipt: d };
});

// =====================================================================
// Events (M4)
// =====================================================================
const eventSelect = (meId) => `SELECT e.*,
  (SELECT COUNT(*) FROM rsvps r WHERE r.event_id=e.id AND r.status='going') AS going_count,
  (SELECT COUNT(*) FROM rsvps r WHERE r.event_id=e.id AND r.status='maybe') AS maybe_count,
  (SELECT status FROM rsvps r WHERE r.event_id=e.id AND r.user_id=${Number(meId) || 0}) AS my_rsvp,
  EXISTS(SELECT 1 FROM event_volunteers v WHERE v.event_id=e.id AND v.user_id=${Number(meId) || 0}) AS i_volunteer
  FROM events e`;
const canSeeAll = (u) => u && u.status === 'approved';

route('GET', '/events', 'public', ({ me: u }) => {
  const vis = canSeeAll(u) ? '' : 'AND e.is_public=1';
  return {
    upcoming: db.prepare(`${eventSelect(u?.id)} WHERE e.starts_at >= datetime('now','-1 day') ${vis} ORDER BY e.starts_at`).all(),
    past: db.prepare(`${eventSelect(u?.id)} WHERE e.starts_at < datetime('now','-1 day') ${vis} ORDER BY e.starts_at DESC LIMIT 20`).all(),
  };
});
route('GET', '/events/:id', 'public', ({ me: u, params }) => {
  const event = db.prepare(`${eventSelect(u?.id)} WHERE e.id=?`).get(Number(params.id));
  if (!event || (!event.is_public && !canSeeAll(u))) fail(404, 'Event not found');
  const attendees = canSeeAll(u)
    ? db.prepare(`SELECT u.id, u.name, u.batch_year, r.status FROM rsvps r JOIN users u ON u.id=r.user_id
                  WHERE r.event_id=? AND r.status IN ('going','maybe') AND u.directory_opt_in=1 ORDER BY r.status, u.name`).all(event.id)
    : [];
  return { event, attendees };
});
route('POST', '/events/:id/rsvp', 'member', ({ me: u, params, body }) => {
  if (!['going', 'maybe', 'no'].includes(body.status)) fail(400, 'RSVP must be going, maybe or no');
  if (!db.prepare('SELECT 1 FROM events WHERE id=?').get(Number(params.id))) fail(404, 'Event not found');
  db.prepare(`INSERT INTO rsvps (event_id, user_id, status) VALUES (?, ?, ?) ON CONFLICT(event_id, user_id) DO UPDATE SET status=excluded.status`)
    .run(Number(params.id), u.id, body.status);
  return { event: db.prepare(`${eventSelect(u.id)} WHERE e.id=?`).get(Number(params.id)) };
});

// =====================================================================
// CSR projects (M6)
// =====================================================================
const projectSelect = (meId) => `SELECT p.*,
  p.offline_raised + COALESCE((SELECT SUM(amount) FROM payments x WHERE x.project_id=p.id AND x.status='paid'),0) AS raised,
  (SELECT COUNT(*) FROM project_volunteers v WHERE v.project_id=p.id) AS volunteer_count,
  EXISTS(SELECT 1 FROM project_volunteers v WHERE v.project_id=p.id AND v.user_id=${Number(meId) || 0}) AS i_volunteered
  FROM projects p`;
route('GET', '/projects', 'public', ({ me: u, query }) => {
  const st = query.get('status');
  const where = ['upcoming', 'ongoing', 'completed'].includes(st) ? `WHERE p.status='${st}'` : '';
  const projects = db.prepare(`${projectSelect(u?.id)} ${where} ORDER BY CASE p.status WHEN 'ongoing' THEN 0 WHEN 'upcoming' THEN 1 ELSE 2 END, p.id DESC`).all();
  return { projects };
});
route('GET', '/projects/:id', 'public', ({ me: u, params }) => {
  const project = db.prepare(`${projectSelect(u?.id)} WHERE p.id=?`).get(Number(params.id));
  if (!project) fail(404, 'Project not found');
  const updates = db.prepare(`SELECT pu.id, pu.body, pu.created_at, u.name AS posted_by FROM project_updates pu LEFT JOIN users u ON u.id=pu.posted_by
                              WHERE pu.project_id=? ORDER BY pu.created_at DESC, pu.id DESC`).all(project.id);
  return { project, updates };
});
route('POST', '/projects/:id/volunteer', 'member', ({ me: u, params, body }) => {
  const id = Number(params.id);
  if (!db.prepare('SELECT 1 FROM projects WHERE id=?').get(id)) fail(404, 'Project not found');
  if (body.on === false) db.prepare('DELETE FROM project_volunteers WHERE project_id=? AND user_id=?').run(id, u.id);
  else db.prepare('INSERT OR IGNORE INTO project_volunteers (project_id, user_id) VALUES (?, ?)').run(id, u.id);
  return { project: db.prepare(`${projectSelect(u.id)} WHERE p.id=?`).get(id) };
});

// =====================================================================
// Notices (M2.3, M9.1)
// =====================================================================
function audienceSql(u) {
  // which notices this member should see
  const conds = ["n.audience='all'"];
  if (u.voting_eligible) conds.push("n.audience='voting'");
  if (u.school_id) conds.push(`n.audience='school:${Number(u.school_id)}'`);
  conds.push(`(n.audience LIKE 'event:%' AND CAST(substr(n.audience,7) AS INTEGER) IN (SELECT event_id FROM rsvps WHERE user_id=${Number(u.id)} AND status='going'))`);
  if (u.is_council) conds.push('1=1');
  return conds.join(' OR ');
}
route('GET', '/notices', 'member', ({ me: u, query }) => {
  const kind = query.get('kind');
  const kindSql = ['gbm', 'announcement'].includes(kind) ? `AND n.kind='${kind}'` : '';
  return { notices: db.prepare(`SELECT n.* FROM notices n WHERE (${audienceSql(u)}) ${kindSql} ORDER BY n.created_at DESC, n.id DESC LIMIT 50`).all() };
});
route('GET', '/notices/:id', 'member', ({ me: u, params }) => {
  const n = db.prepare(`SELECT n.* FROM notices n WHERE n.id=? AND (${audienceSql(u)})`).get(Number(params.id));
  if (!n) fail(404, 'Notice not found');
  return { notice: n };
});

// =====================================================================
// Alumni directory, connect, report (M7)
// =====================================================================
function connectionBetween(a, b) {
  return db.prepare('SELECT * FROM connections WHERE (from_id=? AND to_id=?) OR (from_id=? AND to_id=?)').get(a, b, b, a);
}
const isConnected = (a, b) => connectionBetween(a, b)?.status === 'accepted';
const adultOnly = (u) => {
  if (u.age !== null && u.age < 18) fail(403, 'The directory is for members aged 18 and over');
};
const DIR_FIELDS = `u.id, u.name, s.name AS school_name, u.school_id, u.batch_year, u.profession, u.company, u.city, u.is_mentor`;

route('GET', '/directory', 'member', ({ me: u, query }) => {
  adultOnly(u);
  const like = (k) => `%${(query.get(k) || '').trim()}%`;
  const args = [u.id, like('q'), like('q'), like('q'), like('city'), like('profession'), like('profession')];
  let extra = '';
  if (query.get('school')) { extra += ' AND u.school_id=?'; args.push(Number(query.get('school'))); }
  if (query.get('batch')) { extra += ' AND u.batch_year=?'; args.push(Number(query.get('batch'))); }
  if (query.get('mentor') === '1') extra += ' AND u.is_mentor=1';
  const rows = db.prepare(
    `SELECT ${DIR_FIELDS} FROM users u LEFT JOIN schools s ON s.id=u.school_id
     WHERE u.status='approved' AND u.directory_opt_in=1 AND u.id != ?
       AND (u.name LIKE ? OR s.name LIKE ? OR u.company LIKE ?) AND u.city LIKE ? AND (u.profession LIKE ? OR u.company LIKE ?) ${extra}
     ORDER BY u.name COLLATE NOCASE LIMIT 200`
  ).all(...args);
  const batches = db.prepare(`SELECT DISTINCT batch_year FROM users WHERE status='approved' AND directory_opt_in=1 AND batch_year IS NOT NULL ORDER BY batch_year DESC`).all().map((r) => r.batch_year);
  return {
    members: rows.map((m) => ({ ...m, connection: connectionBetween(u.id, m.id)?.status || null })),
    batches,
    me_listed: !!u.directory_opt_in,
  };
});

route('GET', '/directory/:id', 'member', ({ me: u, params }) => {
  adultOnly(u);
  const id = Number(params.id);
  const c = connectionBetween(u.id, id);
  const m = db.prepare(`SELECT ${DIR_FIELDS}, u.bio, u.directory_opt_in, u.email, u.phone, u.linkedin, u.status FROM users u LEFT JOIN schools s ON s.id=u.school_id WHERE u.id=?`).get(id);
  if (!m || m.status !== 'approved' || (!m.directory_opt_in && c?.status !== 'accepted' && id !== u.id)) fail(404, 'Member not found');
  const connected = c?.status === 'accepted' || id === u.id;
  const { email, phone, linkedin, directory_opt_in, status, ...pub } = m;
  return {
    member: { ...pub, ...(connected ? { email, phone, linkedin } : {}) },
    connection: c ? { id: c.id, status: c.status, incoming: c.to_id === u.id } : null,
    chapters: db.prepare(`SELECT c.id, c.name FROM chapters c JOIN chapter_members m ON m.chapter_id=c.id WHERE m.user_id=?`).all(id),
  };
});

route('POST', '/connections', 'member', ({ me: u, body }) => {
  adultOnly(u);
  const to = Number(body.to_id);
  if (to === u.id) fail(400, "You can't connect with yourself");
  const target = db.prepare("SELECT id, directory_opt_in FROM users WHERE id=? AND status='approved'").get(to);
  if (!target || !target.directory_opt_in) fail(404, 'Member not found');
  const c = connectionBetween(u.id, to);
  if (c) {
    if (c.status === 'declined' && c.from_id === u.id) fail(400, 'This member did not accept your earlier request');
    return { connection: c };
  }
  db.prepare('INSERT INTO connections (from_id, to_id) VALUES (?, ?)').run(u.id, to);
  console.log(`[push] Connect request from ${u.name} to member ${to}`);
  return { connection: connectionBetween(u.id, to) };
});
route('POST', '/connections/:id/:action', 'member', ({ me: u, params }) => {
  const c = db.prepare('SELECT * FROM connections WHERE id=?').get(Number(params.id));
  if (!c) fail(404, 'Request not found');
  if (params.action === 'cancel') {
    if (c.from_id !== u.id && c.to_id !== u.id) fail(403, 'Not allowed');
    db.prepare('DELETE FROM connections WHERE id=?').run(c.id);
    return { ok: true };
  }
  if (c.to_id !== u.id) fail(403, 'Only the person asked can answer');
  if (!['accept', 'decline'].includes(params.action)) fail(404, 'Unknown action');
  db.prepare('UPDATE connections SET status=? WHERE id=?').run(params.action === 'accept' ? 'accepted' : 'declined', c.id);
  return { ok: true };
});
route('GET', '/connections', 'member', ({ me: u }) => {
  const q = (sql, ...a) => db.prepare(sql).all(...a);
  const sel = `SELECT c.id, c.status, c.created_at, u.id AS user_id, u.name, s.name AS school_name, u.batch_year, u.profession, u.city
               FROM connections c JOIN users u ON u.id = CASE WHEN c.from_id=? THEN c.to_id ELSE c.from_id END LEFT JOIN schools s ON s.id=u.school_id`;
  return {
    incoming: q(`${sel} WHERE c.to_id=? AND c.status='pending' ORDER BY c.created_at DESC`, u.id, u.id),
    outgoing: q(`${sel} WHERE c.from_id=? AND c.status='pending' ORDER BY c.created_at DESC`, u.id, u.id),
    connected: q(`${sel} WHERE (c.from_id=? OR c.to_id=?) AND c.status='accepted' ORDER BY u.name`, u.id, u.id, u.id),
  };
});
route('POST', '/reports', 'member', ({ me: u, body }) => {
  const reason = need(body.reason, 'Reason');
  db.prepare('INSERT INTO reports (reporter_id, target_user_id, message_id, reason) VALUES (?, ?, ?, ?)')
    .run(u.id, body.target_user_id ? Number(body.target_user_id) : null, body.message_id ? Number(body.message_id) : null, reason);
  return { ok: true };
});

// =====================================================================
// Messages — only between connected members
// =====================================================================
route('GET', '/conversations', 'member', ({ me: u }) => {
  const rows = db.prepare(
    `SELECT other_id, MAX(id) AS last_id FROM (SELECT id, CASE WHEN sender_id=? THEN recipient_id ELSE sender_id END AS other_id
     FROM messages WHERE sender_id=? OR recipient_id=?) GROUP BY other_id ORDER BY last_id DESC`
  ).all(u.id, u.id, u.id);
  return {
    conversations: rows.map((r) => ({
      other: db.prepare('SELECT id, name, batch_year FROM users WHERE id=?').get(r.other_id),
      last: db.prepare('SELECT body, sender_id, created_at FROM messages WHERE id=?').get(r.last_id),
      unread: db.prepare('SELECT COUNT(*) AS n FROM messages WHERE sender_id=? AND recipient_id=? AND read_at IS NULL').get(r.other_id, u.id).n,
    })),
  };
});
route('GET', '/messages/:userId', 'member', ({ me: u, params }) => {
  const other = db.prepare("SELECT id, name, batch_year FROM users WHERE id=? AND status='approved'").get(Number(params.userId));
  if (!other) fail(404, 'Member not found');
  db.prepare("UPDATE messages SET read_at=datetime('now') WHERE sender_id=? AND recipient_id=? AND read_at IS NULL").run(other.id, u.id);
  return {
    other,
    can_send: isConnected(u.id, other.id),
    messages: db.prepare(`SELECT id, sender_id, body, created_at FROM messages WHERE (sender_id=? AND recipient_id=?) OR (sender_id=? AND recipient_id=?) ORDER BY id`)
      .all(u.id, other.id, other.id, u.id),
  };
});
route('POST', '/messages/:userId', 'member', ({ me: u, params, body }) => {
  const otherId = Number(params.userId);
  if (!isConnected(u.id, otherId)) fail(403, 'You can message a member after they accept your Connect request');
  const info = db.prepare('INSERT INTO messages (sender_id, recipient_id, body) VALUES (?, ?, ?)').run(u.id, otherId, need(body.body, 'Message'));
  return { message: db.prepare('SELECT * FROM messages WHERE id=?').get(Number(info.lastInsertRowid)) };
});

// =====================================================================
// Community extras: feed, groups, jobs
// =====================================================================
const postSelect = `SELECT p.id, p.body, p.chapter_id, p.created_at, u.id AS author_id, u.name AS author_name, u.batch_year AS author_batch
  FROM posts p JOIN users u ON u.id = p.author_id`;
route('GET', '/posts', 'member', () => ({ posts: db.prepare(`${postSelect} WHERE p.chapter_id IS NULL ORDER BY p.created_at DESC, p.id DESC LIMIT 100`).all() }));
route('POST', '/posts', 'member', ({ me: u, body }) => {
  const chapterId = body.chapter_id ? Number(body.chapter_id) : null;
  if (chapterId && !db.prepare('SELECT 1 FROM chapter_members WHERE chapter_id=? AND user_id=?').get(chapterId, u.id)) fail(403, 'Join the group to post in it');
  const info = db.prepare('INSERT INTO posts (author_id, chapter_id, body) VALUES (?, ?, ?)').run(u.id, chapterId, need(body.body, 'Post text'));
  return { post: db.prepare(`${postSelect} WHERE p.id = ?`).get(Number(info.lastInsertRowid)) };
});
route('DELETE', '/posts/:id', 'member', ({ me: u, params }) => {
  const p = db.prepare('SELECT author_id FROM posts WHERE id=?').get(Number(params.id));
  if (!p) fail(404, 'Post not found');
  if (p.author_id !== u.id && !u.is_council) fail(403, 'Not allowed');
  db.prepare('DELETE FROM posts WHERE id=?').run(Number(params.id));
  return { ok: true };
});

const chapterSelect = (meId) => `SELECT c.*, (SELECT COUNT(*) FROM chapter_members m WHERE m.chapter_id=c.id) AS member_count,
  EXISTS(SELECT 1 FROM chapter_members m WHERE m.chapter_id=c.id AND m.user_id=${Number(meId)}) AS joined FROM chapters c`;
route('GET', '/chapters', 'member', ({ me: u }) => ({ chapters: db.prepare(`${chapterSelect(u.id)} ORDER BY c.name COLLATE NOCASE`).all() }));
route('GET', '/chapters/:id', 'member', ({ me: u, params }) => {
  const id = Number(params.id);
  const chapter = db.prepare(`${chapterSelect(u.id)} WHERE c.id=?`).get(id);
  if (!chapter) fail(404, 'Group not found');
  return {
    chapter,
    members: db.prepare(`SELECT u.id, u.name, u.batch_year FROM chapter_members m JOIN users u ON u.id=m.user_id WHERE m.chapter_id=? AND u.status='approved' ORDER BY u.name`).all(id),
    posts: db.prepare(`${postSelect} WHERE p.chapter_id=? ORDER BY p.created_at DESC, p.id DESC LIMIT 100`).all(id),
  };
});
route('POST', '/chapters/:id/:action', 'member', ({ me: u, params }) => {
  const id = Number(params.id);
  if (!db.prepare('SELECT 1 FROM chapters WHERE id=?').get(id)) fail(404, 'Group not found');
  if (params.action === 'join') db.prepare('INSERT OR IGNORE INTO chapter_members (chapter_id, user_id) VALUES (?, ?)').run(id, u.id);
  else if (params.action === 'leave') db.prepare('DELETE FROM chapter_members WHERE chapter_id=? AND user_id=?').run(id, u.id);
  else fail(404, 'Unknown action');
  return { ok: true };
});

const jobSelect = `SELECT j.*, u.name AS posted_by_name FROM jobs j JOIN users u ON u.id=j.posted_by`;
route('GET', '/jobs', 'member', () => ({ jobs: db.prepare(`${jobSelect} ORDER BY j.created_at DESC, j.id DESC`).all() }));
route('GET', '/jobs/:id', 'member', ({ params }) => {
  const job = db.prepare(`${jobSelect} WHERE j.id=?`).get(Number(params.id));
  if (!job) fail(404, 'Job not found');
  return { job };
});
route('POST', '/jobs', 'member', ({ me: u, body }) => {
  const info = db.prepare('INSERT INTO jobs (title, company, location, description, apply_link, posted_by) VALUES (?, ?, ?, ?, ?, ?)')
    .run(need(body.title, 'Job title'), need(body.company, 'Company'), body.location || '', body.description || '', body.apply_link || '', u.id);
  return { job: db.prepare(`${jobSelect} WHERE j.id=?`).get(Number(info.lastInsertRowid)) };
});
route('DELETE', '/jobs/:id', 'member', ({ me: u, params }) => {
  const job = db.prepare('SELECT posted_by FROM jobs WHERE id=?').get(Number(params.id));
  if (!job) fail(404, 'Job not found');
  if (job.posted_by !== u.id && !u.is_council) fail(403, 'Not allowed');
  db.prepare('DELETE FROM jobs WHERE id=?').run(Number(params.id));
  return { ok: true };
});

// =====================================================================
// Council mode (C1–C8)
// =====================================================================
route('POST', '/council/verify/send', 'council', ({ me: u, ip }) => {
  rateLimit(`cotp:${ip}`, 6, 10 * 60e3);
  return sendOtp(u.email, 'council');
});
route('POST', '/council/verify', 'council', ({ me: u, body, token }) => {
  verifyOtp(u.email, 'council', body.otp);
  db.prepare("UPDATE sessions SET council_verified_at=datetime('now') WHERE token=?").run(token);
  return { ok: true, idle_minutes: COUNCIL_IDLE_MINUTES };
});
route('GET', '/council/status', 'council', ({ session }) => ({ verified: councilFresh(session) }));

route('GET', '/council/dashboard', 'council_verified', () => {
  const s = getSettings();
  const month = new Date().toISOString().slice(0, 7);
  const approved = db.prepare("SELECT id FROM users WHERE status='approved'").all().map((r) => me(r.id));
  return {
    pending_approvals: db.prepare("SELECT COUNT(*) AS n FROM users WHERE status IN ('pending','query')").get().n,
    donations_this_month: db.prepare("SELECT COALESCE(SUM(amount),0) AS n FROM payments WHERE type='donation' AND status='paid' AND substr(paid_at,1,7)=?").get(month).n,
    collected_this_month: db.prepare("SELECT COALESCE(SUM(amount),0) AS n FROM payments WHERE status='paid' AND substr(paid_at,1,7)=?").get(month).n,
    active_members: approved.filter((u) => u.is_active).length,
    voting_members: approved.filter((u) => u.voting_eligible).length,
    open_reports: db.prepare("SELECT COUNT(*) AS n FROM reports WHERE status='open'").get().n,
    upcoming_events: db.prepare(`${eventSelect(0)} WHERE e.starts_at >= datetime('now') ORDER BY e.starts_at LIMIT 5`).all(),
    fy: fyOf(),
    working_fund_min: Number(s.working_fund_min),
  };
});

route('GET', '/council/applications', 'council_verified', () => ({
  applications: db.prepare(`SELECT ${USER_FIELDS} FROM users u LEFT JOIN schools s ON s.id=u.school_id WHERE u.status IN ('pending','query') ORDER BY u.created_at`).all()
    .map((a) => ({
      ...a,
      paid: db.prepare("SELECT COALESCE(SUM(amount),0) AS n FROM payments WHERE user_id=? AND status='paid' AND type IN ('annual','lifetime','working_fund')").get(a.id).n,
      history: db.prepare('SELECT l.action, l.note, l.at, d.name AS by_name FROM approvals_log l JOIN users d ON d.id=l.decided_by WHERE l.user_id=? ORDER BY l.id').all(a.id),
    })),
}));
route('POST', '/council/applications/:id/:action', 'council_verified', ({ me: u, params, body }) => {
  const id = Number(params.id);
  const target = db.prepare('SELECT * FROM users WHERE id=?').get(id);
  if (!target || !['pending', 'query'].includes(target.status)) fail(404, 'Application not found');
  const note = String(body.note || '').trim();
  if (params.action === 'approve') {
    db.prepare("UPDATE users SET status='approved', status_note='', member_no=COALESCE(member_no, ?) WHERE id=?").run(nextMemberNo(), id);
    console.log(`[email+push] Welcome message sent to ${target.email}; member card activated`);
  } else if (params.action === 'query') {
    if (!note) fail(400, 'Write the question for the applicant');
    db.prepare("UPDATE users SET status='query', status_note=? WHERE id=?").run(note, id);
    console.log(`[email] Query sent to ${target.email}: ${note}`);
  } else if (params.action === 'reject') {
    db.prepare("UPDATE users SET status='rejected', status_note=? WHERE id=?").run(note, id);
  } else fail(404, 'Unknown action');
  db.prepare('INSERT INTO approvals_log (user_id, decided_by, action, note) VALUES (?, ?, ?, ?)').run(id, u.id, params.action, note);
  return { member: me(id) };
});
// Applicant answers a council query
route('POST', '/me/answer-query', 'user', ({ me: u, body }) => {
  if (u.status !== 'query') fail(400, 'There is no open question');
  const answer = need(body.answer, 'Answer');
  db.prepare("UPDATE users SET status='pending', status_note='' WHERE id=?").run(u.id);
  db.prepare('INSERT INTO approvals_log (user_id, decided_by, action, note) VALUES (?, ?, ?, ?)').run(u.id, u.id, 'answer', answer);
  return { user: me(u.id) };
});

function audienceMembers(audience) {
  const approved = db.prepare("SELECT id FROM users WHERE status='approved'").all().map((r) => me(r.id));
  if (audience === 'all') return approved;
  if (audience === 'voting') return approved.filter((x) => x.voting_eligible);
  if (audience.startsWith('school:')) return approved.filter((x) => x.school_id === Number(audience.slice(7)));
  if (audience.startsWith('event:')) {
    const ids = new Set(db.prepare("SELECT user_id FROM rsvps WHERE event_id=? AND status='going'").all(Number(audience.slice(6))).map((r) => r.user_id));
    return approved.filter((x) => ids.has(x.id));
  }
  fail(400, 'Unknown audience');
}
route('POST', '/council/notices/preview', 'council_verified', ({ body }) => {
  const list = audienceMembers(String(body.audience || 'all'));
  const pref = body.kind === 'gbm' ? 'notify_gbm' : null;
  return { recipients: list.length, push_enabled: pref ? list.filter((x) => x[pref]).length : list.length };
});
route('POST', '/council/notices', 'council_verified', ({ me: u, body }) => {
  const kind = body.kind === 'gbm' ? 'gbm' : 'announcement';
  const audience = String(body.audience || 'all');
  const list = audienceMembers(audience);
  const info = db.prepare('INSERT INTO notices (kind, title, body, link, doc_url, audience, recipients, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
    .run(kind, need(body.title, 'Title'), need(body.body, 'Message'), body.link || '', body.doc_url || '', audience, list.length, u.id);
  console.log(`[push] Notice "${body.title}" sent to ${list.length} member(s) (${audience})`);
  audit(u.id, 'notice_sent', `${Number(info.lastInsertRowid)} to ${audience}`);
  return { notice: db.prepare('SELECT * FROM notices WHERE id=?').get(Number(info.lastInsertRowid)) };
});
route('GET', '/council/notices', 'council_verified', () => ({
  notices: db.prepare('SELECT n.*, u.name AS sent_by FROM notices n LEFT JOIN users u ON u.id=n.created_by ORDER BY n.id DESC LIMIT 50').all(),
}));

// Event check-in (C4): council members, or volunteers for that event
route('POST', '/checkin', 'member', ({ me: u, body, session }) => {
  const eventId = Number(body.event_id);
  const event = db.prepare('SELECT id, title FROM events WHERE id=?').get(eventId);
  if (!event) fail(404, 'Event not found');
  const volunteer = db.prepare('SELECT 1 FROM event_volunteers WHERE event_id=? AND user_id=?').get(eventId, u.id);
  if (!volunteer && !(u.is_council && councilFresh(session))) fail(403, 'Only council members or this event’s volunteers can check people in');
  const memberId = verifyCardToken(body.code);
  const m = me(memberId);
  if (!m || m.status !== 'approved') fail(404, 'Not an approved member');
  const already = db.prepare('SELECT at FROM checkins WHERE event_id=? AND user_id=?').get(eventId, memberId);
  if (!already) db.prepare('INSERT INTO checkins (event_id, user_id, checked_by) VALUES (?, ?, ?)').run(eventId, memberId, u.id);
  return {
    member: { name: m.name, member_no: m.member_no, school_name: m.school_name, batch_year: m.batch_year, membership_type: m.membership_type,
      valid_till: m.valid_till, is_active: m.is_active, voting_eligible: m.voting_eligible },
    already_checked_in: !!already,
    checked_in_count: db.prepare('SELECT COUNT(*) AS n FROM checkins WHERE event_id=?').get(eventId).n,
  };
});
route('GET', '/checkin/events', 'member', ({ me: u, session }) => {
  const all = u.is_council && councilFresh(session);
  const rows = db.prepare(`SELECT e.id, e.title, e.starts_at, (SELECT COUNT(*) FROM checkins c WHERE c.event_id=e.id) AS checked_in FROM events e
    WHERE e.starts_at >= datetime('now','-2 day') ${all ? '' : `AND e.id IN (SELECT event_id FROM event_volunteers WHERE user_id=${Number(u.id)})`} ORDER BY e.starts_at`).all();
  return { events: rows };
});

route('POST', '/council/events', 'council_verified', ({ me: u, body }) => {
  const startsAt = need(body.starts_at, 'Date & time');
  if (Number.isNaN(Date.parse(startsAt))) fail(400, 'Date & time should look like 2027-01-20 18:30');
  const iso = new Date(startsAt).toISOString().slice(0, 19).replace('T', ' ');
  const info = db.prepare('INSERT INTO events (title, description, location, online_link, starts_at, is_public, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(need(body.title, 'Title'), body.description || '', body.location || '', body.online_link || '', iso, body.is_public === false ? 0 : 1, u.id);
  return { event: db.prepare(`${eventSelect(u.id)} WHERE e.id=?`).get(Number(info.lastInsertRowid)) };
});
route('DELETE', '/council/events/:id', 'council_verified', ({ params }) => {
  db.prepare('DELETE FROM events WHERE id=?').run(Number(params.id));
  return { ok: true };
});
route('POST', '/council/events/:id/volunteers', 'council_verified', ({ params, body }) => {
  const m = db.prepare("SELECT id FROM users WHERE (member_no=? OR email=?) AND status='approved'").get(String(body.member || '').trim(), String(body.member || '').trim().toLowerCase());
  if (!m) fail(404, 'No approved member with that member number or email');
  db.prepare('INSERT OR IGNORE INTO event_volunteers (event_id, user_id) VALUES (?, ?)').run(Number(params.id), m.id);
  return { ok: true };
});

route('POST', '/council/projects', 'council_verified', ({ body }) => {
  const st = ['upcoming', 'ongoing', 'completed'].includes(body.status) ? body.status : 'ongoing';
  const info = db.prepare('INSERT INTO projects (title, location, description, status, target) VALUES (?, ?, ?, ?, ?)')
    .run(need(body.title, 'Title'), body.location || '', body.description || '', st, Number(body.target) || 0);
  return { project: db.prepare(`${projectSelect(0)} WHERE p.id=?`).get(Number(info.lastInsertRowid)) };
});
route('POST', '/council/projects/:id/updates', 'council_verified', ({ me: u, params, body }) => {
  const id = Number(params.id);
  const p = db.prepare('SELECT title FROM projects WHERE id=?').get(id);
  if (!p) fail(404, 'Project not found');
  db.prepare('INSERT INTO project_updates (project_id, body, notify, posted_by) VALUES (?, ?, ?, ?)').run(id, need(body.body, 'Update'), body.notify ? 1 : 0, u.id);
  if (body.status && ['upcoming', 'ongoing', 'completed'].includes(body.status)) db.prepare('UPDATE projects SET status=? WHERE id=?').run(body.status, id);
  if (body.notify) {
    const n = db.prepare("SELECT COUNT(*) AS n FROM users WHERE status='approved' AND notify_csr=1").get().n;
    console.log(`[push] CSR update for "${p.title}" sent to ${n} member(s)`);
  }
  return { ok: true };
});

route('GET', '/council/reports', 'council_verified', () => ({
  reports: db.prepare(`SELECT r.*, a.name AS reporter, t.name AS target FROM reports r JOIN users a ON a.id=r.reporter_id LEFT JOIN users t ON t.id=r.target_user_id
                       ORDER BY r.status='open' DESC, r.id DESC LIMIT 100`).all(),
}));
route('POST', '/council/reports/:id/close', 'council_verified', ({ params }) => {
  db.prepare("UPDATE reports SET status='closed' WHERE id=?").run(Number(params.id));
  return { ok: true };
});

route('PUT', '/council/settings', 'council_verified', ({ me: u, body }) => {
  const keys = ['group_name', 'tagline', 'address', 'pan', 'email', 'whatsapp', 'about', 'annual_fee', 'working_fund_min', 'lifetime_fee'];
  for (const k of keys) if (body[k] !== undefined) db.prepare('UPDATE settings SET value=? WHERE key=?').run(String(body[k]).trim(), k);
  audit(u.id, 'settings_changed', keys.filter((k) => body[k] !== undefined).join(','));
  return publicSettings();
});
route('POST', '/council/members/:id/role', 'admin', ({ me: u, params, body }) => {
  const id = Number(params.id);
  if (!['member', 'council'].includes(body.role)) fail(400, 'Role must be member or council');
  if (id === u.id) fail(400, "You can't change your own role");
  db.prepare('UPDATE users SET role=? WHERE id=? AND role != ?').run(body.role, id, 'admin');
  db.prepare('INSERT INTO approvals_log (user_id, decided_by, action, note) VALUES (?, ?, ?, ?)').run(id, u.id, 'role', body.role);
  return { member: me(id) };
});

// =====================================================================
// Photo gallery: council creates albums, members upload event photos
// =====================================================================
const UPLOAD_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), 'uploads');
const MAX_PHOTO_BYTES = 6 * 1024 * 1024;
const IMAGE_TYPES = { jpeg: '.jpg', jpg: '.jpg', png: '.png', webp: '.webp' };
const photoUrl = (file) => `/uploads/${file}`;

function albumVisible(a, u) {
  return a && (a.is_public || u?.status === 'approved');
}
const albumSelect = `SELECT a.id, a.title, a.description, a.event_id, a.is_public, a.created_at, e.title AS event_title, e.starts_at AS event_date,
  (SELECT COUNT(*) FROM photos p WHERE p.album_id=a.id) AS photo_count,
  (SELECT p.file FROM photos p WHERE p.album_id=a.id ORDER BY p.id LIMIT 1) AS cover_file
  FROM albums a LEFT JOIN events e ON e.id=a.event_id`;
const albumOut = (a) => ({ ...a, cover_url: a.cover_file ? photoUrl(a.cover_file) : null, cover_file: undefined });

route('GET', '/gallery', 'public', ({ me: u }) => {
  const member = u?.status === 'approved';
  const rows = db.prepare(`${albumSelect} ${member ? '' : 'WHERE a.is_public=1'} ORDER BY COALESCE(e.starts_at, a.created_at) DESC, a.id DESC`).all();
  return { albums: rows.map(albumOut) };
});
route('GET', '/gallery/:id', 'public', ({ me: u, params }) => {
  const a = db.prepare(`${albumSelect} WHERE a.id=?`).get(Number(params.id));
  if (!albumVisible(a, u)) fail(404, 'Album not found');
  const photos = db.prepare(`SELECT p.id, p.file, p.caption, p.created_at, p.uploaded_by, us.name AS uploaded_by_name FROM photos p
    LEFT JOIN users us ON us.id=p.uploaded_by WHERE p.album_id=? ORDER BY p.id`).all(a.id);
  return {
    album: albumOut(a),
    photos: photos.map((p) => ({ ...p, url: photoUrl(p.file), file: undefined, can_delete: !!u && (u.is_council || p.uploaded_by === u.id) })),
    can_upload: u?.status === 'approved',
  };
});
route('POST', '/gallery/:id/photos', 'member', ({ me: u, params, body }) => {
  const a = db.prepare('SELECT id FROM albums WHERE id=?').get(Number(params.id));
  if (!a) fail(404, 'Album not found');
  // The app sends the picture as a data URL: data:image/jpeg;base64,....
  const m = /^data:image\/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=\s]+)$/.exec(String(body.image || ''));
  if (!m) fail(400, 'Please choose a JPG, PNG or WebP photo');
  const buf = Buffer.from(m[2], 'base64');
  if (buf.length > MAX_PHOTO_BYTES) fail(413, 'That photo is too large (6 MB at most)');
  // Check the file really is the image type it claims to be.
  const sig = buf.subarray(0, 12).toString('hex');
  const ok = { jpeg: sig.startsWith('ffd8ff'), jpg: sig.startsWith('ffd8ff'), png: sig.startsWith('89504e47'), webp: sig.startsWith('52494646') && sig.endsWith('57454250') }[m[1]];
  if (!ok) fail(400, 'That file is not a valid photo');
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
  const file = `${randomId(12)}${IMAGE_TYPES[m[1]]}`;
  fs.writeFileSync(path.join(UPLOAD_DIR, file), buf);
  const info = db.prepare('INSERT INTO photos (album_id, file, caption, uploaded_by) VALUES (?, ?, ?, ?)').run(a.id, file, String(body.caption || '').slice(0, 200), u.id);
  return { photo: { id: Number(info.lastInsertRowid), url: photoUrl(file), caption: body.caption || '', can_delete: true, uploaded_by_name: u.name } };
});
route('DELETE', '/gallery/photos/:id', 'member', ({ me: u, params }) => {
  const p = db.prepare('SELECT * FROM photos WHERE id=?').get(Number(params.id));
  if (!p) fail(404, 'Photo not found');
  if (p.uploaded_by !== u.id && !u.is_council) fail(403, 'Only the person who uploaded it or the council can remove this photo');
  db.prepare('DELETE FROM photos WHERE id=?').run(p.id);
  fs.rmSync(path.join(UPLOAD_DIR, path.basename(p.file)), { force: true });
  return { ok: true };
});
route('POST', '/council/gallery', 'council_verified', ({ me: u, body }) => {
  const eventId = body.event_id ? Number(body.event_id) : null;
  if (eventId && !db.prepare('SELECT 1 FROM events WHERE id=?').get(eventId)) fail(400, 'That event does not exist');
  const info = db.prepare('INSERT INTO albums (title, description, event_id, is_public, created_by) VALUES (?, ?, ?, ?, ?)')
    .run(need(body.title, 'Album name'), body.description || '', eventId, body.is_public === false ? 0 : 1, u.id);
  return { album: albumOut(db.prepare(`${albumSelect} WHERE a.id=?`).get(Number(info.lastInsertRowid))) };
});
route('DELETE', '/council/gallery/:id', 'council_verified', ({ params }) => {
  const id = Number(params.id);
  for (const p of db.prepare('SELECT file FROM photos WHERE album_id=?').all(id)) fs.rmSync(path.join(UPLOAD_DIR, path.basename(p.file)), { force: true });
  db.prepare('DELETE FROM photos WHERE album_id=?').run(id);
  db.prepare('DELETE FROM albums WHERE id=?').run(id);
  return { ok: true };
});

function serveUpload(pathname, res) {
  const name = path.basename(decodeURIComponent(pathname.slice('/uploads/'.length)));
  const file = path.join(UPLOAD_DIR, name);
  const ext = path.extname(name).toLowerCase();
  const types = { '.jpg': 'image/jpeg', '.png': 'image/png', '.webp': 'image/webp', '.svg': 'image/svg+xml' };
  if (!types[ext] || !fs.existsSync(file)) return send(res, 404, { error: 'Not found' });
  res.writeHead(200, {
    'Content-Type': types[ext],
    'Cache-Control': 'public, max-age=604800',
    'X-Content-Type-Options': 'nosniff',
    'Access-Control-Allow-Origin': '*',
    // Seeded pictures are SVG: never let one run scripts.
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; sandbox",
  });
  fs.createReadStream(file).pipe(res);
}

// =====================================================================
// Public summary for the website widget
// =====================================================================
function publicSummary() {
  const allProjects = db.prepare(`${projectSelect(0)}`).all();
  return {
    group: publicSettings(),
    member_count: db.prepare("SELECT COUNT(*) AS n FROM users WHERE status='approved'").get().n,
    // For the animated counters on the home page.
    stats: {
      members: db.prepare("SELECT COUNT(*) AS n FROM users WHERE status='approved'").get().n,
      events: db.prepare('SELECT COUNT(*) AS n FROM events').get().n,
      projects: allProjects.length,
      raised: allProjects.reduce((sum, p) => sum + (p.raised || 0), 0),
      photos: db.prepare('SELECT COUNT(*) AS n FROM photos').get().n,
      schools: db.prepare("SELECT COUNT(DISTINCT school_id) AS n FROM users WHERE status='approved' AND school_id IS NOT NULL").get().n,
    },
    upcoming_events: db.prepare(`SELECT id, title, location, starts_at FROM events WHERE is_public=1 AND starts_at >= datetime('now') ORDER BY starts_at LIMIT 5`).all(),
    announcements: db.prepare(`SELECT id, title, body, created_at FROM notices WHERE audience='all' AND kind='announcement' ORDER BY created_at DESC LIMIT 5`).all(),
    projects: db.prepare(`${projectSelect(0)} WHERE p.status!='completed' ORDER BY p.id DESC LIMIT 5`).all().map(({ id, title, location, status, target, raised }) => ({ id, title, location, status, target, raised })),
  };
}
route('GET', '/public/summary', 'public', publicSummary);
route('GET', '/health', 'public', () => ({ ok: true, test_mode: DEV_MODE }));

// =====================================================================
// Event reminders (M4.3): day-before reminder to members who RSVP'd going
// =====================================================================
function sendEventReminders() {
  const events = db.prepare("SELECT id, title FROM events WHERE starts_at BETWEEN datetime('now','+12 hours') AND datetime('now','+36 hours')").all();
  for (const e of events) {
    if (db.prepare("SELECT 1 FROM audit_log WHERE action='event_reminder' AND detail=?").get(`event:${e.id}`)) continue;
    const n = db.prepare("SELECT COUNT(*) AS n FROM rsvps r JOIN users u ON u.id=r.user_id WHERE r.event_id=? AND r.status='going' AND u.notify_events=1").get(e.id).n;
    console.log(`[push] Reminder for "${e.title}" sent to ${n} member(s)`);
    audit(null, 'event_reminder', `event:${e.id}`);
  }
}

// =====================================================================
// HTTP server
// =====================================================================
function councilFresh(session) {
  if (!session?.council_verified_at) return false;
  const t = new Date(session.council_verified_at.replace(' ', 'T') + 'Z').getTime();
  return Date.now() - t < COUNCIL_IDLE_MINUTES * 60e3;
}

function send(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.end(status === 204 ? '' : JSON.stringify(data));
}
async function readBody(req, limit = 1e6) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > limit) fail(413, 'Request too large');
  }
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    fail(400, 'Invalid JSON');
  }
}

// Optional: the web version of the app (npx expo export --platform web → server/public) served from the same address.
const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), 'public');
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css', '.json': 'application/json',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.ttf': 'font/ttf', '.woff2': 'font/woff2', '.map': 'application/json' };
function serveStatic(pathname, res) {
  if (!fs.existsSync(PUBLIC_DIR)) return false;
  let file = path.normalize(path.join(PUBLIC_DIR, decodeURIComponent(pathname)));
  if (!file.startsWith(PUBLIC_DIR)) return false;
  if (!fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    if (path.extname(pathname)) return false; // a missing asset, not an app page
    file = path.join(PUBLIC_DIR, 'index.html'); // app pages like /events or /council are handled by the app itself
  }
  const ext = path.extname(file);
  res.writeHead(200, {
    'Content-Type': MIME[ext] || 'application/octet-stream',
    'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=86400',
    'X-Content-Type-Options': 'nosniff',
  });
  fs.createReadStream(file).pipe(res);
  return true;
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') return send(res, 204, {});
  try {
    const url = new URL(req.url, 'http://localhost');
    if (req.method === 'GET' && url.pathname.startsWith('/uploads/')) return serveUpload(url.pathname, res);
    if (req.method === 'GET' && !url.pathname.startsWith('/api/') && serveStatic(url.pathname, res)) return;
    if (url.pathname === '/api/public/summary') return send(res, 200, publicSummary()); // old widget URL
    const r = routes.find((x) => x.method === req.method && x.regex.test(url.pathname));
    if (!r) fail(404, 'Not found');
    const match = url.pathname.match(r.regex);
    const params = Object.fromEntries(r.keys.map((k, i) => [k, decodeURIComponent(match[i + 1])]));
    const ip = req.socket.remoteAddress || '';

    let user = null;
    let session = null;
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (token) {
      session = db.prepare('SELECT * FROM sessions WHERE token=?').get(token);
      if (session) user = me(session.user_id);
      if (user?.status === 'deleted') user = null;
    }
    if (r.access !== 'public') {
      if (!user) fail(401, 'Please log in');
      if (r.access !== 'user' && user.status !== 'approved') fail(403, 'Your membership is waiting for council approval');
      if (['council', 'council_verified'].includes(r.access) && !user.is_council) fail(403, 'Council members only');
      if (r.access === 'admin' && user.role !== 'admin') fail(403, 'Admins only');
      if (r.access === 'council_verified') {
        if (!councilFresh(session)) fail(428, 'Council mode needs your email code again');
        db.prepare("UPDATE sessions SET council_verified_at=datetime('now') WHERE token=?").run(token); // idle timer restarts
      }
    }
    // Photo uploads arrive as base64 (about 4/3 of the file size), so they get a larger limit.
    const isUpload = /^\/api\/v1\/gallery\/\d+\/photos\/?$/.test(url.pathname);
    const body = ['POST', 'PUT', 'DELETE'].includes(req.method) ? await readBody(req, isUpload ? 9e6 : 1e6) : {};
    const result = await r.handler({ req, params, query: url.searchParams, body, me: user, token, session, ip });
    send(res, 200, result);
  } catch (err) {
    if (err instanceof HttpError) return send(res, err.status, { error: err.message });
    console.error(err);
    send(res, 500, { error: 'Something went wrong' });
  }
});

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split(/[\\/]/).pop())) {
  server.listen(PORT, '0.0.0.0', () => console.log(`ANWS API on http://localhost:${PORT} ${DEV_MODE ? '(TEST MODE: OTPs shown, payments simulated)' : ''}`));
  sendEventReminders();
  setInterval(sendEventReminders, 60 * 60e3);
}
