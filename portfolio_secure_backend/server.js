require('dotenv').config();

const path = require('path');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const SQLiteStoreFactory = require('connect-sqlite3');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const { z } = require('zod');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const NODE_ENV = process.env.NODE_ENV || 'development';
const IS_PROD = NODE_ENV === 'production';
const DB_DIR = path.join(__dirname, 'data');
const DB_PATH = path.join(DB_DIR, 'portfolio.sqlite');

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  throw new Error('Set SESSION_SECRET to a random value of at least 32 characters in .env');
}
if (!process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD.length < 12) {
  throw new Error('Set ADMIN_USERNAME and an ADMIN_PASSWORD of at least 12 characters in .env');
}
if (IS_PROD && !process.env.APP_ORIGIN) {
  throw new Error('Set APP_ORIGIN in production, e.g. https://your-domain.com');
}
if (IS_PROD) app.set('trust proxy', 1);

require('fs').mkdirSync(DB_DIR, { recursive: true });
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.pragma('busy_timeout = 5000');

db.exec(`
  CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL DEFAULT 'Project',
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    tech TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    message TEXT NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

const adminCount = db.prepare('SELECT COUNT(*) AS count FROM admins').get().count;
if (adminCount === 0) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare('INSERT INTO admins (username, password_hash) VALUES (?, ?)').run(process.env.ADMIN_USERNAME, hash);
  console.log('Initial admin account created from environment settings.');
} else {
  console.log('Existing admin account retained. Environment credentials do not overwrite it.');
}

const projectCount = db.prepare('SELECT COUNT(*) AS count FROM projects').get().count;
if (projectCount === 0) {
  const insert = db.prepare('INSERT INTO projects (category,title,description,tech,url) VALUES (?,?,?,?,?)');
  const seed = db.transaction(() => {
    insert.run('Project 01', 'Calculator', 'A responsive calculator for everyday arithmetic.', 'HTML · CSS · JavaScript', '');
    insert.run('Project 02', 'Digital Clock', 'A simple digital clock with a clear time display.', 'Python · SQL', '');
  });
  seed();
}

const SQLiteStore = SQLiteStoreFactory(session);
app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
      imgSrc: ["'self'", 'data:', 'https:'],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      frameAncestors: ["'none'"],
      formAction: ["'self'"],
      upgradeInsecureRequests: IS_PROD ? [] : null
    }
  },
  crossOriginEmbedderPolicy: false
}));
app.use(express.json({ limit: '20kb', strict: true }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));

app.use(session({
  name: 'portfolio.sid',
  store: new SQLiteStore({ db: 'sessions.sqlite', dir: DB_DIR, table: 'sessions' }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    secure: IS_PROD,
    sameSite: 'strict',
    maxAge: 1000 * 60 * 60 * 2
  }
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Try again later.' }
});
const contactLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Too many messages. Please try again later.' }
});

function csrfToken(req) {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  return req.session.csrfToken;
}
function requireCsrf(req, res, next) {
  const supplied = req.get('X-CSRF-Token');
  const expected = req.session.csrfToken;
  if (!supplied || !expected) return res.status(403).json({ error: 'Security token missing. Refresh and try again.' });
  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(403).json({ error: 'Invalid security token. Refresh and try again.' });
  }
  next();
}
function requireAdmin(req, res, next) {
  if (!req.session.adminId) return res.status(401).json({ error: 'Admin login required.' });
  next();
}
function asyncRoute(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

app.get('/api/csrf', (req, res) => res.json({ csrfToken: csrfToken(req) }));

app.get('/api/projects', (req, res) => {
  const projects = db.prepare('SELECT id,category,title,description,tech,url FROM projects ORDER BY id DESC').all();
  res.json(projects);
});

const contactSchema = z.object({
  name: z.string().trim().min(2).max(80),
  email: z.string().trim().email().max(254),
  message: z.string().trim().min(10).max(5000),
  website: z.string().max(0).optional().default('')
}).strict();

app.post('/api/contact', contactLimiter, requireCsrf, (req, res) => {
  const parsed = contactSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Please check your name, email and message.' });
  // Honeypot: respond successfully without storing spam.
  if (parsed.data.website) return res.status(201).json({ ok: true });
  db.prepare('INSERT INTO messages (name,email,message) VALUES (?,?,?)')
    .run(parsed.data.name, parsed.data.email, parsed.data.message);
  res.status(201).json({ ok: true });
});

app.post('/api/admin/login', loginLimiter, requireCsrf, (req, res, next) => {
  const schema = z.object({
    username: z.string().trim().min(1).max(80),
    password: z.string().min(1).max(200)
  }).strict();
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Enter your username and password.' });

  const admin = db.prepare('SELECT id, username, password_hash FROM admins WHERE username = ?')
    .get(parsed.data.username);
  const valid = admin ? bcrypt.compareSync(parsed.data.password, admin.password_hash) : false;
  if (!valid) return res.status(401).json({ error: 'Invalid username or password.' });

  req.session.regenerate(err => {
    if (err) return next(err);
    req.session.adminId = admin.id;
    req.session.adminUsername = admin.username;
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
    res.json({ ok: true, username: admin.username, csrfToken: req.session.csrfToken });
  });
});

app.get('/api/admin/me', requireAdmin, (req, res) => {
  res.json({ authenticated: true, username: req.session.adminUsername });
});
app.post('/api/admin/logout', requireAdmin, requireCsrf, (req, res, next) => {
  req.session.destroy(err => {
    if (err) return next(err);
    res.clearCookie('portfolio.sid', { httpOnly: true, secure: IS_PROD, sameSite: 'strict' });
    res.json({ ok: true });
  });
});

const projectSchema = z.object({
  category: z.string().trim().min(1).max(60),
  title: z.string().trim().min(1).max(100),
  description: z.string().trim().min(1).max(1000),
  tech: z.string().trim().max(200).default(''),
  url: z.string().trim().max(500).refine(v => !v || /^https:\/\/[^\s]+$/i.test(v), 'Use an HTTPS project URL').default('')
}).strict();

app.get('/api/admin/projects', requireAdmin, (req, res) => {
  res.json(db.prepare('SELECT * FROM projects ORDER BY id DESC').all());
});
app.post('/api/admin/projects', requireAdmin, requireCsrf, (req, res) => {
  const parsed = projectSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Invalid project details. Check all fields and use HTTPS links.' });
  const p = parsed.data;
  const result = db.prepare('INSERT INTO projects (category,title,description,tech,url) VALUES (?,?,?,?,?)')
    .run(p.category, p.title, p.description, p.tech, p.url);
  res.status(201).json({ id: result.lastInsertRowid, ...p });
});
app.put('/api/admin/projects/:id', requireAdmin, requireCsrf, (req, res) => {
  const id = Number(req.params.id);
  const parsed = projectSchema.safeParse(req.body);
  if (!Number.isSafeInteger(id) || id < 1 || !parsed.success) return res.status(400).json({ error: 'Invalid project details.' });
  const p = parsed.data;
  const result = db.prepare('UPDATE projects SET category=?,title=?,description=?,tech=?,url=? WHERE id=?')
    .run(p.category, p.title, p.description, p.tech, p.url, id);
  if (!result.changes) return res.status(404).json({ error: 'Project not found.' });
  res.json({ id, ...p });
});
app.delete('/api/admin/projects/:id', requireAdmin, requireCsrf, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: 'Invalid project ID.' });
  const result = db.prepare('DELETE FROM projects WHERE id=?').run(id);
  if (!result.changes) return res.status(404).json({ error: 'Project not found.' });
  res.json({ ok: true });
});

app.get('/api/admin/messages', requireAdmin, (req, res) => {
  res.json(db.prepare('SELECT id,name,email,message,is_read,created_at FROM messages ORDER BY id DESC').all());
});
app.patch('/api/admin/messages/:id/read', requireAdmin, requireCsrf, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: 'Invalid message ID.' });
  const result = db.prepare('UPDATE messages SET is_read=1 WHERE id=?').run(id);
  if (!result.changes) return res.status(404).json({ error: 'Message not found.' });
  res.json({ ok: true });
});
app.delete('/api/admin/messages/:id', requireAdmin, requireCsrf, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: 'Invalid message ID.' });
  const result = db.prepare('DELETE FROM messages WHERE id=?').run(id);
  if (!result.changes) return res.status(404).json({ error: 'Message not found.' });
  res.json({ ok: true });
});

app.use(express.static(__dirname, { extensions: ['html'], index: 'portfolio.html', dotfiles: 'ignore' }));
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'admin.html')));
app.get('/health', (req, res) => res.json({ ok: true }));

app.use((req, res) => res.status(404).json({ error: 'Not found.' }));
app.use((err, req, res, next) => {
  console.error(err);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: 'An unexpected server error occurred.' });
});

const server = app.listen(PORT, () => console.log(`Portfolio running on http://localhost:${PORT}`));
function shutdown() {
  server.close(() => {
    db.close();
    process.exit(0);
  });
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
