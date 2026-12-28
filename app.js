/* ============ Quickkey v7 – shared logic (demo storage: localStorage) ============ */
const QK = {
  get(k, d) { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch (e) { return false; } },
  del(k) { try { localStorage.removeItem(k); } catch (e) {} }
};
const ICONS = { Car: '🚗', SUV: '🚙', Bike: '🏍️', Scooter: '🛵', Van: '🚐' };
const FEE = 0.08;                       // platform service fee charged to customers
const BLOCK = ['Pending', 'Confirmed']; // statuses that reserve a vehicle
const SESSION_HOURS = 8, MAX_FAILS = 5, LOCK_MIN = 15;

/* ---------- small helpers ---------- */
const nextId = a => a.length ? Math.max(...a.map(x => x.id)) + 1 : 1;
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const money = n => '₹' + Number(n).toLocaleString('en-IN');
const initials = n => n.split(' ').filter(Boolean).slice(0, 2).map(w => w[0].toUpperCase()).join('') || 'U';
const iso = d => new Date(d.getTime() - d.getTimezoneOffset() * 6e4).toISOString().slice(0, 10);
const addDays = (s, n) => { const d = new Date(s + 'T12:00:00'); d.setDate(d.getDate() + n); return iso(d); };
const dayDiff = (a, b) => Math.round((new Date(b + 'T12:00:00') - new Date(a + 'T12:00:00')) / 864e5);
const TODAY = iso(new Date());
const stCls = s => s === 'Pending' ? 'warn' : (s === 'Confirmed' || s === 'Completed') ? 'ok' : 'no';

/* ---------- validation rules ---------- */
const HAS_DIGIT = /[\p{N}]/u, BAD = /[^\p{L}\p{M} ]/u, BADG = /[^\p{L}\p{M} ]/gu;
const NAME_OK = /^[\p{L}\p{M}]+( [\p{L}\p{M}]+)*$/u, PHONE_OK = /^[6-9]\d{9}$/;
const NUM_MSG = 'Numbers are not allowed in the name.', SPEC_MSG = 'Special characters are not allowed in the name.';
const badMsg = s => HAS_DIGIT.test(s) ? NUM_MSG : SPEC_MSG;
const strongPw = p => p.length >= 6 && /[A-Za-z]/.test(p) && /\d/.test(p);

/* Gmail rules: 6-30 characters before @, must start with a letter,
   only letters, numbers and single dots, no dot at the end, domain gmail.com */
const GMAIL_OK = /^(?=[^@]{6,30}@)[a-z][a-z0-9]*(\.[a-z0-9]+)*@gmail\.com$/;
/* quickkey.com addresses are only the built-in sample accounts */
const validEmail = e => GMAIL_OK.test(e) || /^[a-z][a-z0-9]*@quickkey\.com$/.test(e);

/* inputs marked data-letters accept only letters and spaces (typing, mobile keyboards, paste) */
const isL = t => t && t.dataset && t.dataset.letters !== undefined;
const fe = m => { if (typeof fieldErr === 'function') fieldErr(m); };
document.addEventListener('keydown', e => {
  if (isL(e.target) && e.key && e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey && BAD.test(e.key)) { e.preventDefault(); fe(badMsg(e.key)); }
});
document.addEventListener('beforeinput', e => {
  if (isL(e.target) && e.data && BAD.test(e.data)) { e.preventDefault(); fe(badMsg(e.data)); }
});
document.addEventListener('paste', e => {
  const t = e.target; if (!isL(t)) return;
  const x = (e.clipboardData || window.clipboardData).getData('text');
  if (BAD.test(x)) {
    e.preventDefault();
    const s = t.selectionStart, n = t.selectionEnd;
    t.value = t.value.slice(0, s) + x.replace(BADG, '') + t.value.slice(n);
    fe(badMsg(x));
  }
});
document.addEventListener('input', e => {
  const t = e.target; if (!isL(t)) return;
  const c = t.value.replace(BADG, '');
  if (c !== t.value) { const o = t.value; t.value = c; fe(badMsg(o)); }
});

/* ---------- password hashing: salted SHA-256, plain passwords are never stored ---------- */
async function sha(s) {
  try {
    const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
    return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
  } catch (e) { let h = 5381; for (const c of s) h = ((h << 5) + h + c.charCodeAt(0)) | 0; return 'f' + h; }
}
async function mkUser(o, pw) {
  const salt = Math.random().toString(36).slice(2) + Date.now().toString(36);
  return { ...o, salt, hash: await sha(salt + pw), created: Date.now() };
}

/* ---------- users and session ---------- */
const users = () => QK.get('qk7_users', []);
function me() {
  const s = QK.get('qk7_sess', null);
  if (!s || s.exp < Date.now()) return null;           // session expires after 8 hours
  return users().find(u => u.id === s.id) || null;
}
function startSession(u) { QK.set('qk7_sess', { id: u.id, exp: Date.now() + SESSION_HOURS * 36e5 }); }
function requireRole(role) {
  const u = me();
  if (!u || u.role !== role) { QK.del('qk7_sess'); location.href = 'login.html?role=' + role; return null; }
  return u;
}
function logout() { QK.del('qk7_sess'); location.href = 'index.html'; }

async function register(d, pw) {
  const us = users(), email = String(d.email).trim().toLowerCase();
  if (!GMAIL_OK.test(email)) return { error: 'Use a valid gmail address, for example rahul.sharma@gmail.com' };
  if (us.some(x => x.email === email)) return { error: 'An account with this gmail already exists.' };
  const u = await mkUser({ id: nextId(us), ...d, email }, pw);
  us.push(u);
  if (!QK.set('qk7_users', us)) return { error: 'Could not save your account. Browser storage is full.' };
  startSession(u);
  return { user: u };
}
async function login(email, pw, role) {
  email = String(email).trim().toLowerCase();
  if (!validEmail(email)) return { error: 'Enter a valid gmail address, for example rahul.sharma@gmail.com' };
  const fails = QK.get('qk7_fail', {}), f = fails[email] || { n: 0, until: 0 };
  if (f.until > Date.now()) return { error: 'Too many failed attempts. Try again in ' + Math.ceil((f.until - Date.now()) / 6e4) + ' minute(s).' };
  const u = users().find(x => x.email === email && x.role === role);
  if (!u || await sha(u.salt + pw) !== u.hash) {
    f.n++;
    if (f.n >= MAX_FAILS) { f.n = 0; f.until = Date.now() + LOCK_MIN * 6e4; }
    fails[email] = f; QK.set('qk7_fail', fails);
    return { error: 'Invalid credentials for the ' + (role === 'owner' ? 'Business Owner' : 'Customer') + ' portal.' };
  }
  delete fails[email]; QK.set('qk7_fail', fails);
  startSession(u);
  return { user: u };
}

/* ---------- sample data (created once) ---------- */
async function seed() {
  /* remove any previously saved accounts whose email is not valid (for example 123@gmail.com) */
  const saved = QK.get('qk7_users');
  if (saved) {
    const clean = saved.filter(u => validEmail(String(u.email || '').toLowerCase()));
    if (clean.length !== saved.length) QK.set('qk7_users', clean);
  }
  if (!QK.get('qk7_users')) QK.set('qk7_users', [
    await mkUser({ id: 1, name: 'Demo Customer', email: 'customer@quickkey.com', role: 'customer' }, 'Customer@123'),
    await mkUser({ id: 2, name: 'Quickkey Owner', email: 'owner@quickkey.com', role: 'owner', business: 'Quickkey Rentals', phone: '9876543210' }, 'Owner@123'),
    await mkUser({ id: 3, name: 'Rohit Sharma', email: 'owner2@quickkey.com', role: 'owner', business: 'Sharma Rentals', phone: '9123456780' }, 'Owner@123')
  ]);
  if (!QK.get('qk7_veh')) {
    const v = (id, o, name, type, seats, fuel, rate, city) => ({ id, ownerId: o, name, type, seats, fuel, rate, city, photo: '', active: true });
    QK.set('qk7_veh', [
      v(1, 2, 'Maruti Swift Dzire', 'Car', 5, 'Petrol', 1800, 'Bengaluru'), v(2, 2, 'Hyundai Creta', 'SUV', 5, 'Diesel', 2800, 'Bengaluru'),
      v(3, 2, 'Tata Nexon EV', 'Car', 5, 'Electric', 2200, 'Bengaluru'), v(4, 3, 'Royal Enfield Classic', 'Bike', 2, 'Petrol', 900, 'Mysuru'),
      v(5, 3, 'Honda Activa', 'Scooter', 2, 'Petrol', 450, 'Mysuru'), v(6, 3, 'Tempo Traveller', 'Van', 12, 'Diesel', 5500, 'Mysuru')]);
  }
  if (!QK.get('qk7_book')) QK.set('qk7_book', []);
}
const ready = seed();

/* ---------- data helpers ---------- */
function ownerInfo(id) {
  const u = users().find(x => x.id === id) || {};
  return { name: u.name || 'Owner', business: u.business || 'Rental owner', phone: u.phone || '', email: u.email || '' };
}
/* a vehicle is free only if no Pending/Confirmed booking overlaps the dates */
const isFree = (vid, s, e) => !QK.get('qk7_book', []).some(b => b.vehicleId === vid && BLOCK.includes(b.status) && s < b.end && b.start < e);
const vehPhoto = v => v.photo ? `<img src="${v.photo}" alt="${esc(v.name)}">` : (ICONS[v.type] || '🚗');

function compressImage(file, cb, max) {
  max = max || 720;
  if (!file || !file.type || file.type.indexOf('image/') !== 0) return cb(null, 'Please choose an image file.');
  if (file.size > 10 * 1024 * 1024) return cb(null, 'Image is too large (max 10 MB).');
  const r = new FileReader();
  r.onerror = () => cb(null, 'Could not read this file.');
  r.onload = () => {
    const img = new Image();
    img.onerror = () => cb(null, 'Could not read this image.');
    img.onload = () => {
      const k = Math.min(1, max / Math.max(img.width, img.height)), c = document.createElement('canvas');
      c.width = Math.round(img.width * k); c.height = Math.round(img.height * k);
      c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
      cb(c.toDataURL('image/jpeg', 0.72));
    };
    img.src = r.result;
  };
  r.readAsDataURL(file);
}

let _tt;
function toast(msg) {
  let t = document.getElementById('toast');
  if (!t) { t = document.createElement('div'); t.id = 'toast'; t.className = 'toast'; document.body.appendChild(t); }
  t.textContent = msg;
  requestAnimationFrame(() => t.classList.add('show'));
  clearTimeout(_tt); _tt = setTimeout(() => t.classList.remove('show'), 2800);
}
function renderUserPill(targetId) {
  const u = me(), el = document.getElementById(targetId);
  if (!u || !el) return;
  el.innerHTML = `<div class="pill-user"><div class="avatar">${esc(initials(u.name))}</div><span class="nm">${esc(u.name)}</span></div>` +
    `<button class="btn btn-ghost btn-sm" onclick="logout()">Logout</button>`;
}