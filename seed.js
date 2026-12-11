// Demo data for the ANWS app prototype. Run: node seed.js  (deletes and rebuilds alumni.db)
// Demo logins (test accounts only; password for all: Navodaya@123):
//   admin@example.com    - admin (office bearer), council mode
//   council@example.com  - council member, council mode
//   priya@example.com    - voting member (paid working fund), listed in directory
//   rahul@example.com    - member, listed in directory, connected to Priya
//   sara@example.com     - member, listed, renewal due soon
//   arjun@example.com    - member, NOT listed in directory; volunteer for the reunion check-in
//   neha@example.com     - registered and paid, waiting for approval
// In test mode OTP codes appear on screen and in this server's console.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
for (const f of ['alumni.db', 'alumni.db-wal', 'alumni.db-shm']) fs.rmSync(path.join(here, f), { force: true });

const { db } = await import('./db.js');
const { hashPassword } = await import('./lib.js');
const { fyOf, fyEndOf, today, addDays } = await import('./lib.js');

// Kerala JNVs and nearby (the live backend's schools list replaces this)
const schools = [
  ['JNV Ernakulam', 'Ernakulam'], ['JNV Thrissur', 'Thrissur'], ['JNV Kottayam', 'Kottayam'], ['JNV Alappuzha', 'Alappuzha'],
  ['JNV Idukki', 'Idukki'], ['JNV Pathanamthitta', 'Pathanamthitta'], ['JNV Kollam', 'Kollam'], ['JNV Thiruvananthapuram', 'Thiruvananthapuram'],
  ['JNV Palakkad', 'Palakkad'], ['JNV Malappuram', 'Malappuram'], ['JNV Kozhikode', 'Kozhikode'], ['JNV Wayanad', 'Wayanad'],
  ['JNV Kannur', 'Kannur'], ['JNV Kasaragod', 'Kasaragod'], ['JNV Lakshadweep (Minicoy)', 'Lakshadweep'], ['JNV Mahe', 'Mahe'],
];
const addSchool = db.prepare("INSERT INTO schools (name, district, state) VALUES (?, ?, 'Kerala')");
schools.forEach(([n, d]) => addSchool.run(n, d));

const set = (k, v) => db.prepare('UPDATE settings SET value=? WHERE key=?').run(v, k);
set('address', 'Ernakulam, Kerala (full office address to be added by the society)');
set('email', 'info@anws.org.in');
set('website', 'https://anws.org.in');

const pw = hashPassword('Navodaya@123');
const fyEnd = fyEndOf(today());
const addUser = db.prepare(
  `INSERT INTO users (member_no, email, email_verified, password_hash, name, phone, dob, address, school_id, batch_year, city, profession, company, bio,
    membership_type, valid_till, role, status, directory_opt_in, is_mentor, consent_at)
   VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now','-60 days'))`
);
const users = [
  // member_no, email, name, phone, dob, school_id, batch, city, profession, company, bio, type, valid_till, role, status, listed, mentor
  ['ANWS-0001', 'admin@example.com', 'Anil Kumar', '9000000001', '1984-05-10', 1, 2001, 'Kochi', 'Chartered Accountant', 'Self-employed', 'Treasurer of ANWS.', 'lifetime', null, 'admin', 'approved', 1, 1],
  ['ANWS-0002', 'council@example.com', 'Deepa Menon', '9000000002', '1988-11-02', 2, 2005, 'Thrissur', 'Doctor', 'District Hospital', 'Council member, medical support lead.', 'annual', fyEnd, 'council', 'approved', 1, 1],
  ['ANWS-0003', 'priya@example.com', 'Priya Nair', '9000000003', '1994-02-14', 3, 2011, 'Bengaluru', 'Software Engineer', 'Infosys', 'Happy to guide juniors on IT careers.', 'annual', fyEnd, 'member', 'approved', 1, 1],
  ['ANWS-0004', 'rahul@example.com', 'Rahul Varghese', '9000000004', '1996-07-21', 1, 2013, 'Kochi', 'Civil Engineer', 'KMRL', 'Trekking and travel with Navodayan Knights.', 'annual', fyEnd, 'member', 'approved', 1, 0],
  ['ANWS-0005', 'sara@example.com', 'Sara Ibrahim', '9000000005', '1993-03-30', 11, 2010, 'Dubai', 'Finance Analyst', 'Emaar', '', 'annual', addDays(today(), 12), 'member', 'approved', 1, 0],
  ['ANWS-0006', 'arjun@example.com', 'Arjun Das', '9000000006', '1999-09-09', 2, 2016, 'Thrissur', 'Event Planner', 'Freelance', '', 'annual', fyEnd, 'member', 'approved', 0, 0],
  [null, 'neha@example.com', 'Neha Thomas', '9000000007', '2005-01-15', 4, 2023, 'Alappuzha', 'Student', '', '', 'annual', null, 'member', 'pending', 0, 0],
];
for (const u of users) addUser.run(u[0], u[1], pw, u[2], u[3], u[4], '', u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15], u[16]);

// Paid payments with receipts (one series per type and financial year)
const fy = fyOf();
const seq = {};
function pay(userId, type, amount, extra = {}) {
  const u = userId ? db.prepare('SELECT name, email, phone FROM users WHERE id=?').get(userId) : extra.payer;
  const info = db.prepare(
    `INSERT INTO payments (order_ref, idempotency_key, user_id, payer_name, payer_email, payer_phone, pan, is_navodayan, citizen_declared, type, donation_purpose,
      project_id, amount, status, gateway_payment_id, mode, created_at, paid_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?, 'paid', ?, 'UPI', datetime('now', ?), datetime('now', ?))`
  ).run(`order_seed${Math.random().toString(16).slice(2, 10)}`, `seed-${Math.random()}`, userId, u.name, u.email, u.phone || '', extra.pan || '',
    type, extra.purpose || '', extra.project_id || null, amount, `pay_test_seed${Math.random().toString(16).slice(2, 8)}`, extra.when || '-30 days', extra.when || '-30 days');
  const series = { annual: 'MEM', lifetime: 'MEM', working_fund: 'WF', donation: 'DON' }[type];
  seq[series] = (seq[series] || 0) + 1;
  db.prepare('INSERT INTO receipts (payment_id, receipt_no, series, fy, seq) VALUES (?, ?, ?, ?, ?)')
    .run(Number(info.lastInsertRowid), `ANWS/${series}/${fy}/${String(seq[series]).padStart(4, '0')}`, series, fy, seq[series]);
}
pay(2, 'annual', 20); pay(2, 'working_fund', 500);
pay(3, 'annual', 20); pay(3, 'working_fund', 1000);
pay(4, 'annual', 20);
pay(5, 'annual', 20, { when: '-300 days' });
pay(6, 'annual', 20);
pay(7, 'annual', 20, { when: '-1 days' }); // Neha paid while registering

// CSR projects (M6)
const proj = db.prepare('INSERT INTO projects (title, location, description, status, target, offline_raised) VALUES (?, ?, ?, ?, ?, ?)');
proj.run('Scholarships for JNV toppers from low-income families', 'All Kerala JNVs', 'Yearly scholarships of ₹10,000 for Class 12 students joining college.', 'ongoing', 300000, 120000);
proj.run('Smart classroom for JNV Idukki', 'Painavu, Idukki', 'Projector, laptop and internet for two classrooms.', 'upcoming', 150000, 0);
proj.run('Flood relief kits 2025', 'Alappuzha', 'Food and hygiene kits for families of alumni affected by floods.', 'completed', 200000, 215000);
pay(3, 'donation', 2500, { purpose: 'CSR project', project_id: 1, when: '-10 days' });
pay(4, 'donation', 1000, { purpose: 'Medical support', when: '-5 days' });
db.prepare("INSERT INTO project_updates (project_id, body, notify, posted_by, created_at) VALUES (1, ?, 1, 2, datetime('now','-4 days'))")
  .run('12 students selected for this year. Award ceremony at the annual meet.');
db.prepare("INSERT INTO project_updates (project_id, body, notify, posted_by, created_at) VALUES (3, ?, 0, 1, datetime('now','-200 days'))")
  .run('All 400 kits delivered. Thank you to every donor and volunteer!');
db.prepare('INSERT INTO project_volunteers (project_id, user_id) VALUES (2, 4)').run();

// Events (13:00 UTC = 6:30 PM IST)
const ev = db.prepare("INSERT INTO events (title, description, location, online_link, starts_at, is_public, created_by) VALUES (?, ?, ?, ?, datetime(date('now', ?) || ' 13:00:00'), ?, 1)");
ev.run('ANWS Annual Navodayan Meet', 'Reunion dinner, cultural programme and scholarship awards. Families welcome. Show your member card at the entrance.', 'Bolgatty Palace, Kochi', '', '+20 days', 1);
ev.run('Career Guidance Session for JNV Students', 'Alumni speak to Class 10–12 students about careers and entrance exams.', '', 'https://meet.google.com/', '+8 days', 1);
ev.run('Navodayan Knights Ride: Kochi to Munnar', 'Weekend road trip with the travel group. Members only.', 'Starts at Vyttila Hub, Kochi', '', '+3 days', 0);
ev.run('Navodaya Day Celebration 2025', 'Last year’s celebration.', 'Kochi', '', '-350 days', 1);
const rsvp = db.prepare('INSERT INTO rsvps (event_id, user_id, status) VALUES (?, ?, ?)');
[[1, 3, 'going'], [1, 4, 'going'], [1, 5, 'maybe'], [2, 3, 'going'], [3, 4, 'going']].forEach((r) => rsvp.run(...r));
db.prepare('INSERT INTO event_volunteers (event_id, user_id) VALUES (1, 6)').run();

// Notices (M2.3, M9.1)
const notice = db.prepare("INSERT INTO notices (kind, title, body, link, doc_url, audience, recipients, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, datetime('now', ?))");
notice.run('announcement', 'Welcome to the ANWS app', 'Your member card, events, donations and receipts are now on your phone. Switch on "Show me in the directory" in your profile to be found by fellow Navodayans.', '', '', 'all', 6, '-3 days');
notice.run('gbm', 'Notice: Annual General Body Meeting', 'The GBM will be held on the day of the Annual Navodayan Meet. Agenda and last year’s accounts are attached.', '', 'https://anws.org.in/documents', 'all', 6, '-2 days');
notice.run('announcement', 'Voting members: working fund reminder', `Members who contribute at least ₹500 to the working fund in ${fy} can vote at the GBM.`, '', '', 'all', 6, '-1 days');

// Directory connections & messages
db.prepare("INSERT INTO connections (from_id, to_id, status) VALUES (3, 4, 'accepted')").run();
db.prepare("INSERT INTO connections (from_id, to_id, status) VALUES (5, 3, 'pending')").run();
const msg = db.prepare("INSERT INTO messages (sender_id, recipient_id, body, created_at) VALUES (?, ?, ?, datetime('now', ?))");
msg.run(4, 3, 'Hi Priya! Can you guide my cousin on campus placements?', '-1 hour');
msg.run(3, 4, 'Sure, ask her to message me here once she joins.', '-40 minutes');

// Community extras
const chapter = db.prepare('INSERT INTO chapters (name, description, created_by) VALUES (?, ?, 1)');
chapter.run('Navodayan Knights', 'The ANWS travel group: trips, treks and road journeys together.');
chapter.run('Kochi Chapter', 'Navodayans living in or around Kochi.');
chapter.run('Mentorship & Careers', 'Seniors guiding juniors on higher studies, exams and jobs.');
[[1, 1], [1, 4], [1, 6], [2, 1], [2, 4], [3, 2], [3, 3]].forEach(([c, u]) => db.prepare('INSERT INTO chapter_members (chapter_id, user_id) VALUES (?, ?)').run(c, u));
const post = db.prepare("INSERT INTO posts (author_id, chapter_id, body, created_at) VALUES (?, ?, ?, datetime('now', ?))");
post.run(3, null, 'Placement season tips for 2027 graduates: I’m doing a free session next week, details soon!', '-2 days');
post.run(4, 1, 'Navodayan Knights: who is in for the Munnar ride?', '-5 hours');
db.prepare('INSERT INTO jobs (title, company, location, description, apply_link, posted_by) VALUES (?, ?, ?, ?, ?, ?)')
  .run('Graduate Engineer Trainee (freshers)', 'Infosys', 'Bengaluru', 'B.E./B.Tech 2026 pass-outs. Referral available for Navodayans.', 'https://example.com/jobs/get', 3);

// Photo gallery: two albums of illustrated placeholder pictures (real photos are uploaded from the app).
const uploads = path.join(here, 'uploads');
fs.rmSync(uploads, { recursive: true, force: true });
fs.mkdirSync(uploads, { recursive: true });
const palettes = [['#0B3C5D', '#2E7D32'], ['#1B5E8C', '#F6C21C'], ['#2E7D32', '#9CCC65'], ['#7A1F2B', '#E5303F'], ['#0B3C5D', '#5DADE2'], ['#3E2723', '#F6C21C']];
function scene(i, caption) {
  const [a, b] = palettes[i % palettes.length];
  const people = Array.from({ length: 7 }, (_, k) => {
    const x = 90 + k * 105 + ((i * 37 + k * 23) % 30);
    const h = 70 + ((i * 13 + k * 29) % 40);
    return `<circle cx="${x}" cy="${430 - h - 22}" r="20" fill="#fff" opacity=".9"/><rect x="${x - 24}" y="${430 - h}" width="48" height="${h}" rx="20" fill="#fff" opacity=".85"/>`;
  }).join('');
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 600" width="800" height="600">
<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${a}"/><stop offset="1" stop-color="${b}"/></linearGradient></defs>
<rect width="800" height="600" fill="url(#g)"/>
<circle cx="${620 - (i % 3) * 120}" cy="130" r="60" fill="#F6C21C" opacity=".85"/>
<path d="M0 430 Q200 ${360 + (i % 4) * 15} 400 420 T800 410 V600 H0 Z" fill="#000" opacity=".18"/>
${people}
<rect x="0" y="520" width="800" height="80" fill="#000" opacity=".35"/>
<text x="400" y="570" font-family="Arial, sans-serif" font-size="30" font-weight="700" fill="#fff" text-anchor="middle">${caption}</text>
</svg>`;
}
const album = db.prepare('INSERT INTO albums (title, description, event_id, is_public, created_by, created_at) VALUES (?, ?, ?, 1, 1, datetime(\'now\', ?))');
const photo = db.prepare('INSERT INTO photos (album_id, file, caption, uploaded_by) VALUES (?, ?, ?, ?)');
const albums = [
  ['Navodaya Day Celebration 2025', 'Moments from last year’s celebration in Kochi.', 4, '-340 days', ['Lighting the lamp', 'Cultural programme', 'Alumni of every batch', 'Felicitating teachers', 'Group photo', 'Dinner together']],
  ['Flood relief kits 2025', 'Volunteers packing and delivering kits in Alappuzha.', null, '-200 days', ['Packing the kits', 'Loading the truck', 'Delivery day', 'Thank you, volunteers']],
];
let n = 0;
for (const [title, desc, eventId, when, captions] of albums) {
  const albumId = Number(album.run(title, desc, eventId, when).lastInsertRowid);
  for (const c of captions) {
    const file = `demo-${++n}.svg`;
    fs.writeFileSync(path.join(uploads, file), scene(n, c));
    photo.run(albumId, file, c, [1, 3, 4, 2][n % 4]);
  }
}

console.log('Seeded ANWS demo data. Logins are listed at the top of seed.js (password Navodaya@123).');
