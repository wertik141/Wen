'use strict';

const express = require('express');
const http = require('http');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookie = require('cookie');
const { Pool } = require('pg');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 1e6 });
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) throw new Error('JWT_SECRET environment variable is required');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '32kb' }));
app.use(express.static('public'));

// Start listening immediately; API endpoints wait for PostgreSQL schema setup.
let dbReady = false;
const dbInit = initDb().then(() => { dbReady = true; }).catch(err => {
  console.error('Database initialization failed:', err);
  process.exitCode = 1;
  throw err;
});
app.use('/api', async (_req, res, next) => {
  try { await dbInit; next(); }
  catch { res.status(503).json({ error: 'База данных запускается. Попробуй ещё раз через несколько секунд.' }); }
});

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(24) UNIQUE NOT NULL,
      display_name VARCHAR(40) NOT NULL,
      password_hash TEXT NOT NULL,
      avatar_color VARCHAR(16) NOT NULL DEFAULT '#7c6cff',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS messages (
      id BIGSERIAL PRIMARY KEY,
      sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      receiver_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      body VARCHAR(4000) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      CHECK (sender_id <> receiver_id)
    );
    CREATE INDEX IF NOT EXISTS messages_pair_time_idx
      ON messages (sender_id, receiver_id, created_at DESC);
  `);
}

function tokenFor(user) {
  return jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '14d' });
}
function setAuthCookie(res, token) {
  res.setHeader('Set-Cookie', cookie.serialize('wenfit_session', token, {
    httpOnly: true, secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax', maxAge: 14 * 24 * 60 * 60, path: '/'
  }));
}
function getToken(req) {
  return req.cookies?.wenfit_session || cookie.parse(req.headers.cookie || '').wenfit_session;
}
function auth(req, res, next) {
  try {
    const token = getToken(req);
    if (!token) return res.status(401).json({ error: 'Войдите в аккаунт' });
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch { return res.status(401).json({ error: 'Сессия истекла. Войдите снова.' }); }
}
function publicUser(row) {
  return { id: row.id, username: row.username, displayName: row.display_name, avatarColor: row.avatar_color };
}
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });

app.get('/health', (_req, res) => res.json({ ok: true, service: 'WenFit Chat' }));

app.post('/api/register', authLimiter, async (req, res) => {
  try {
    let { username, displayName, password } = req.body || {};
    username = String(username || '').trim().toLowerCase();
    displayName = String(displayName || '').trim();
    password = String(password || '');
    if (!/^[a-z0-9_]{3,24}$/.test(username)) return res.status(400).json({ error: 'Username: 3–24 символа, латиница, цифры и _' });
    if (displayName.length < 2 || displayName.length > 40) return res.status(400).json({ error: 'Имя должно содержать 2–40 символов' });
    if (password.length < 8 || password.length > 72) return res.status(400).json({ error: 'Пароль должен содержать 8–72 символа' });
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      'INSERT INTO users(username, display_name, password_hash) VALUES($1,$2,$3) RETURNING *',
      [username, displayName, hash]
    );
    const user = publicUser(result.rows[0]);
    setAuthCookie(res, tokenFor(user));
    res.status(201).json({ user });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Этот username уже занят' });
    console.error(e); res.status(500).json({ error: 'Не удалось создать аккаунт' });
  }
});

app.post('/api/login', authLimiter, async (req, res) => {
  try {
    const username = String(req.body?.username || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const result = await pool.query('SELECT * FROM users WHERE username=$1', [username]);
    const row = result.rows[0];
    if (!row || !(await bcrypt.compare(password, row.password_hash))) {
      return res.status(401).json({ error: 'Неверный username или пароль' });
    }
    const user = publicUser(row);
    setAuthCookie(res, tokenFor(user));
    res.json({ user });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Ошибка входа' }); }
});

app.post('/api/logout', (_req, res) => {
  res.setHeader('Set-Cookie', cookie.serialize('wenfit_session', '', {
    httpOnly: true, secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax', maxAge: 0, path: '/'
  }));
  res.json({ ok: true });
});

app.get('/api/me', auth, async (req, res) => {
  const result = await pool.query('SELECT * FROM users WHERE id=$1', [req.user.id]);
  if (!result.rows[0]) return res.status(401).json({ error: 'Аккаунт не найден' });
  res.json({ user: publicUser(result.rows[0]) });
});

app.get('/api/users/search', auth, async (req, res) => {
  const q = String(req.query.q || '').trim().replace(/^@/, '').toLowerCase();
  if (q.length < 2) return res.json({ users: [] });
  const result = await pool.query(
    `SELECT id, username, display_name, avatar_color FROM users
     WHERE id <> $1 AND (username ILIKE $2 OR display_name ILIKE $3)
     ORDER BY username LIMIT 20`,
    [req.user.id, `%${q}%`, `%${q}%`]
  );
  res.json({ users: result.rows.map(publicUser) });
});

app.get('/api/chats', auth, async (req, res) => {
  const result = await pool.query(`
    SELECT u.id, u.username, u.display_name, u.avatar_color,
      m.body AS last_message, m.created_at AS last_time, m.sender_id AS last_sender
    FROM users u
    JOIN LATERAL (
      SELECT body, created_at, sender_id FROM messages
      WHERE (sender_id=$1 AND receiver_id=u.id) OR (sender_id=u.id AND receiver_id=$1)
      ORDER BY created_at DESC LIMIT 1
    ) m ON true
    WHERE u.id <> $1
    ORDER BY m.created_at DESC
  `, [req.user.id]);
  res.json({ chats: result.rows.map(r => ({
    ...publicUser(r), lastMessage: r.last_message, lastTime: r.last_time, lastSender: r.last_sender
  })) });
});

app.get('/api/messages/:userId', auth, async (req, res) => {
  const otherId = Number(req.params.userId);
  if (!Number.isInteger(otherId) || otherId < 1 || otherId === req.user.id) return res.status(400).json({ error: 'Некорректный собеседник' });
  const exists = await pool.query('SELECT id, username, display_name, avatar_color FROM users WHERE id=$1', [otherId]);
  if (!exists.rows[0]) return res.status(404).json({ error: 'Пользователь не найден' });
  const result = await pool.query(`
    SELECT id, sender_id, receiver_id, body, created_at FROM messages
    WHERE (sender_id=$1 AND receiver_id=$2) OR (sender_id=$2 AND receiver_id=$1)
    ORDER BY created_at ASC LIMIT 300
  `, [req.user.id, otherId]);
  res.json({ user: publicUser(exists.rows[0]), messages: result.rows });
});

app.post('/api/messages', auth, async (req, res) => {
  const receiverId = Number(req.body?.receiverId);
  const body = String(req.body?.body || '').trim();
  if (!Number.isInteger(receiverId) || receiverId < 1 || receiverId === req.user.id) return res.status(400).json({ error: 'Некорректный получатель' });
  if (!body || body.length > 4000) return res.status(400).json({ error: 'Сообщение должно содержать 1–4000 символов' });
  try {
    const result = await pool.query(
      'INSERT INTO messages(sender_id, receiver_id, body) VALUES($1,$2,$3) RETURNING id, sender_id, receiver_id, body, created_at',
      [req.user.id, receiverId, body]
    );
    const message = result.rows[0];
    io.to(`user:${receiverId}`).emit('message:new', message);
    io.to(`user:${req.user.id}`).emit('message:new', message);
    res.status(201).json({ message });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Не удалось отправить сообщение' }); }
});

io.use((socket, next) => {
  try {
    const token = cookie.parse(socket.handshake.headers.cookie || '').wenfit_session;
    if (!token) return next(new Error('Unauthorized'));
    socket.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch { next(new Error('Unauthorized')); }
});
io.on('connection', socket => {
  socket.join(`user:${socket.user.id}`);
  socket.on('typing', ({ to, active } = {}) => {
    const target = Number(to);
    if (Number.isInteger(target) && target > 0 && target !== socket.user.id) {
      io.to(`user:${target}`).emit('typing', { from: socket.user.id, active: !!active });
    }
  });
  // WebRTC media stays peer-to-peer; Socket.IO only relays call setup/signalling.
  for (const event of ['call:offer', 'call:answer', 'call:ice', 'call:end', 'call:decline']) {
    socket.on(event, (payload = {}) => {
      const to = Number(payload.to);
      if (!Number.isInteger(to) || to < 1 || to === socket.user.id) return;
      const data = { ...payload, to: undefined, from: socket.user.id };
      if (event === 'call:offer' && typeof data.sdp?.type !== 'string') return;
      if (event === 'call:answer' && typeof data.sdp?.type !== 'string') return;
      if (event === 'call:ice' && data.candidate && JSON.stringify(data.candidate).length > 5000) return;
      io.to(`user:${to}`).emit(event, data);
    });
  }
});

app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) return next();
  res.sendFile(require('path').join(__dirname, 'public', 'index.html'));
});
app.use((err, _req, res, _next) => {
  console.error(err); res.status(500).json({ error: 'Внутренняя ошибка сервера' });
});

// The HTTP server becomes available immediately; Render health checks do not
// need to wait for PostgreSQL initialization.
server.listen(PORT, () => console.log(`WenFit Chat listening on ${PORT}; database ready: ${dbReady}`));
