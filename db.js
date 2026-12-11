// Database for the ANWS app prototype: one SQLite file (alumni.db), Node's built-in sqlite.
// In production the app talks to the society's existing backend (api.anws.org.in) and its database;
// this schema shows what that backend needs (see INTEGRATION.md).
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const file = process.env.ALUMNI_DB || path.join(here, 'alumni.db');

export const db = new DatabaseSync(file);
db.exec('PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;');

db.exec(`
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS schools (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, district TEXT DEFAULT '', state TEXT DEFAULT '');

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  member_no TEXT UNIQUE,                       -- e.g. ANWS-0001, given on approval
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  email_verified INTEGER NOT NULL DEFAULT 0,
  password_hash TEXT NOT NULL,
  name TEXT NOT NULL,
  phone TEXT DEFAULT '',
  dob TEXT DEFAULT '',
  address TEXT DEFAULT '',
  school_id INTEGER REFERENCES schools(id),
  batch_year INTEGER,
  city TEXT DEFAULT '',
  profession TEXT DEFAULT '',
  company TEXT DEFAULT '',
  bio TEXT DEFAULT '',
  linkedin TEXT DEFAULT '',
  membership_type TEXT NOT NULL DEFAULT 'annual',  -- annual | lifetime
  valid_till TEXT,                             -- YYYY-MM-DD for annual; NULL for lifetime
  role TEXT NOT NULL DEFAULT 'member',         -- member | council | admin
  status TEXT NOT NULL DEFAULT 'pending',      -- pending | query | approved | rejected | deleted
  status_note TEXT DEFAULT '',                 -- council's query or reason
  directory_opt_in INTEGER NOT NULL DEFAULT 0, -- off by default (M7.1)
  is_mentor INTEGER NOT NULL DEFAULT 0,
  notify_events INTEGER NOT NULL DEFAULT 1,
  notify_csr INTEGER NOT NULL DEFAULT 1,
  notify_gbm INTEGER NOT NULL DEFAULT 1,
  consent_at TEXT,                             -- DPDP consent time
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  deleted_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  council_verified_at TEXT,                    -- C8: council mode re-check
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS otps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL COLLATE NOCASE,
  purpose TEXT NOT NULL,                       -- signup | reset | council
  code_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  used INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS approvals_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  decided_by INTEGER NOT NULL REFERENCES users(id),
  action TEXT NOT NULL,                        -- approve | query | reject | role
  note TEXT DEFAULT '',
  at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Payments: one row per purpose (F2). Several rows can share one checkout (order_ref).
CREATE TABLE IF NOT EXISTS payments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  order_ref TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  user_id INTEGER REFERENCES users(id),
  payer_name TEXT NOT NULL,
  payer_email TEXT NOT NULL,
  payer_phone TEXT DEFAULT '',
  pan TEXT DEFAULT '',
  is_navodayan INTEGER NOT NULL DEFAULT 1,
  citizen_declared INTEGER NOT NULL DEFAULT 0,
  type TEXT NOT NULL,                          -- annual | working_fund | lifetime | donation | ticket
  donation_purpose TEXT DEFAULT '',            -- General fund | Medical support | Scholarships | CSR project
  project_id INTEGER REFERENCES projects(id),
  amount INTEGER NOT NULL,                     -- whole rupees
  status TEXT NOT NULL DEFAULT 'created',      -- created | paid | failed
  gateway TEXT NOT NULL DEFAULT 'test',        -- test | razorpay
  gateway_payment_id TEXT,
  mode TEXT DEFAULT '',                        -- UPI | Card | Net banking
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  paid_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS payments_idem ON payments(idempotency_key, type);

CREATE TABLE IF NOT EXISTS receipts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  payment_id INTEGER NOT NULL UNIQUE REFERENCES payments(id),
  receipt_no TEXT NOT NULL UNIQUE,             -- ANWS/MEM/2026-27/0001 (F3)
  series TEXT NOT NULL,                        -- MEM | WF | DON | TKT
  fy TEXT NOT NULL,
  seq INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  description TEXT DEFAULT '',
  location TEXT DEFAULT '',
  online_link TEXT DEFAULT '',
  starts_at TEXT NOT NULL,
  is_public INTEGER NOT NULL DEFAULT 1,
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS rsvps (
  event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL,                        -- going | maybe | no
  PRIMARY KEY (event_id, user_id)
);
CREATE TABLE IF NOT EXISTS event_volunteers (
  event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (event_id, user_id)
);
CREATE TABLE IF NOT EXISTS checkins (
  event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  checked_by INTEGER REFERENCES users(id),
  at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (event_id, user_id)
);

CREATE TABLE IF NOT EXISTS notices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL DEFAULT 'announcement',   -- announcement | gbm
  title TEXT NOT NULL,
  body TEXT DEFAULT '',
  link TEXT DEFAULT '',
  doc_url TEXT DEFAULT '',                     -- agenda / minutes / accounts PDF
  audience TEXT NOT NULL DEFAULT 'all',        -- all | voting | school:<id> | event:<id>
  recipients INTEGER NOT NULL DEFAULT 0,       -- how many members it was sent to (log, C3)
  created_by INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  location TEXT DEFAULT '',
  description TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'ongoing',      -- upcoming | ongoing | completed
  target INTEGER NOT NULL DEFAULT 0,
  offline_raised INTEGER NOT NULL DEFAULT 0,   -- money raised outside the app
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS project_updates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  notify INTEGER NOT NULL DEFAULT 0,
  posted_by INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS project_volunteers (
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (project_id, user_id)
);

-- Directory: connect requests (M7.4) and reports (M7.5)
CREATE TABLE IF NOT EXISTS connections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  from_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  to_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending',      -- pending | accepted | declined
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (from_id, to_id)
);
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reporter_id INTEGER NOT NULL REFERENCES users(id),
  target_user_id INTEGER REFERENCES users(id),
  message_id INTEGER,
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  read_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Community extras (kept from v1): feed, groups, jobs
CREATE TABLE IF NOT EXISTS chapters (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, description TEXT DEFAULT '',
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL, created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS chapter_members (
  chapter_id INTEGER NOT NULL REFERENCES chapters(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (chapter_id, user_id)
);
CREATE TABLE IF NOT EXISTS posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  chapter_id INTEGER REFERENCES chapters(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, company TEXT NOT NULL, location TEXT DEFAULT '',
  description TEXT DEFAULT '', apply_link TEXT DEFAULT '',
  posted_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Photo gallery: albums (usually one per event) and the photos members upload to them.
CREATE TABLE IF NOT EXISTS albums (
  id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, description TEXT DEFAULT '',
  event_id INTEGER REFERENCES events(id) ON DELETE SET NULL,
  is_public INTEGER NOT NULL DEFAULT 1,          -- 1: anyone can see it; 0: members only
  created_by INTEGER REFERENCES users(id), created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS photos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  album_id INTEGER NOT NULL REFERENCES albums(id) ON DELETE CASCADE,
  file TEXT NOT NULL, caption TEXT DEFAULT '',
  uploaded_by INTEGER REFERENCES users(id) ON DELETE SET NULL, created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER, action TEXT NOT NULL, detail TEXT DEFAULT '',
  at TEXT NOT NULL DEFAULT (datetime('now'))
);
`);

// Society settings. Fees come from here, never hard-coded in the app (M1.2).
const defaults = {
  group_name: 'All Navodayan Welfare Society',
  short_name: 'ANWS',
  tagline: 'Connecting Navodayans everywhere',
  reg_no: 'EKM/9/2026',
  address: '',
  pan: '',
  email: '',
  whatsapp: '',
  website: 'https://anws.org.in',
  about: 'All Navodayan Welfare Society brings together alumni of Jawahar Navodaya Vidyalayas for welfare, mentorship and community service.',
  annual_fee: '20',
  working_fund_min: '500',
  lifetime_fee: '',                // to be decided by the council; Lifetime is hidden until set
  has_80g: '0',
  reg_80g: '',
};
for (const [key, value] of Object.entries(defaults)) {
  db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)').run(key, value);
}

export function getSettings() {
  return Object.fromEntries(db.prepare('SELECT key, value FROM settings').all().map((r) => [r.key, r.value]));
}
