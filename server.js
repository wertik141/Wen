'use strict';

require('dotenv').config();
const express = require('express');
const http = require('http');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;
const isProduction = process.env.NODE_ENV === 'production';

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error('JWT_SECRET is missing or too short. Use a random secret of at least 32 characters.');
  process.exit(1);
}
if (!DATABASE_URL) {
  console.error('DATABASE_URL is required.');
  process.exit(1);
}

app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '5mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: isProduction ? { rejectUnauthorized: false } : false,
  max: Number(process.env.PG_POOL_MAX || 10),
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
  statement_timeout: 15000
});
pool.on('error', err => console.error('[postgres idle client]', err.message));

const io = new Server(server, {
  path: '/socket.io',
  serveClient: true,
  maxHttpBufferSize: 5e6,
  pingInterval: 25000,
  pingTimeout: 20000,
  cors: { origin: true, credentials: true }
});

const asyncRoute = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const clean = (value, max = 1000) => String(value ?? '').trim().slice(0, max);
const validId = value => /^\d+$/.test(String(value || ''));
const cookieOptions = {
  httpOnly: true,
  secure: isProduction,
  sameSite: 'lax',
  path: '/',
  maxAge: 14 * 24 * 60 * 60 * 1000
};
const COOKIE_NAME = 'wenfit_session';

function makeWenId() {
  return 'WN' + String(crypto.randomInt(0, 100000000)).padStart(8, '0');
}
function publicUser(row) {
  if (!row) return null;
  return {
    id: row.id,
    username: row.username,
    displayName: row.display_name,
    avatarColor: row.avatar_color || '#7865e8',
    wenId: row.wen_id
  };
}
function tokenFor(user) {
  return jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '14d' });
}
function setSession(res, user) {
  res.cookie(COOKIE_NAME, tokenFor(user), cookieOptions);
}
function getToken(req) {
  const raw = req.headers.cookie || '';
  const match = raw.split(';').map(x => x.trim()).find(x => x.startsWith(COOKIE_NAME + '='));
  return match ? decodeURIComponent(match.slice(COOKIE_NAME.length + 1)) : null;
}
const requireAuth = asyncRoute(async (req, res, next) => {
  const token = getToken(req);
  if (!token) return res.status(401).json({ error: 'Требуется вход в аккаунт.' });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const result = await pool.query(
      'SELECT id, username, display_name, avatar_color, wen_id FROM users WHERE id=$1',
      [payload.id]
    );
    if (!result.rowCount) return res.status(401).json({ error: 'Сессия недействительна.' });
    req.user = result.rows[0];
    next();
  } catch (err) {
    if (err.name === 'JsonWebTokenError' || err.name === 'TokenExpiredError') {
      return res.status(401).json({ error: 'Сессия истекла. Войдите снова.' });
    }
    throw err;
  }
});

let dbReady = false;
let dbInitError = null;
const dbInit = (async () => {
  const statements = [
    `CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(32) NOT NULL UNIQUE,
      display_name VARCHAR(48) NOT NULL,
      password_hash TEXT NOT NULL,
      avatar_color VARCHAR(20) DEFAULT '#7865e8',
      wen_id VARCHAR(10) UNIQUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`,
    `CREATE TABLE IF NOT EXISTS messages (
      id BIGSERIAL PRIMARY KEY,
      sender_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      receiver_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      body TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`,
    `CREATE TABLE IF NOT EXISTS rooms (
      id BIGSERIAL PRIMARY KEY,
      type VARCHAR(12) NOT NULL CHECK (type IN ('group','channel')),
      title VARCHAR(80) NOT NULL,
      description VARCHAR(500) DEFAULT '',
      owner_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      password_hash TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`,
    `CREATE TABLE IF NOT EXISTS room_members (
      room_id BIGINT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      role VARCHAR(12) NOT NULL DEFAULT 'member',
      joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY(room_id,user_id)
    )`,
    `CREATE TABLE IF NOT EXISTS room_messages (
      id BIGSERIAL PRIMARY KEY,
      room_id BIGINT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
      sender_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      body TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`,
    `CREATE TABLE IF NOT EXISTS stickers (
      id BIGSERIAL PRIMARY KEY,
      owner_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title VARCHAR(60) NOT NULL,
      image_data TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`,
    `CREATE INDEX IF NOT EXISTS messages_pair_time_idx ON messages(sender_id,receiver_id,created_at DESC)`,
    `CREATE INDEX IF NOT EXISTS messages_reverse_pair_time_idx ON messages(receiver_id,sender_id,created_at DESC)`,
    `CREATE INDEX IF NOT EXISTS room_messages_time_idx ON room_messages(room_id,created_at DESC)`,
    `CREATE INDEX IF NOT EXISTS room_members_user_idx ON room_members(user_id,room_id)`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS wen_id VARCHAR(10)`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_color VARCHAR(20) DEFAULT '#7865e8'`,
    `ALTER TABLE messages ALTER COLUMN body TYPE TEXT`
  ];
  for (const sql of statements) await pool.query(sql);
  const missing = await pool.query('SELECT id FROM users WHERE wen_id IS NULL OR wen_id = $1', ['']);
  for (const row of missing.rows) {
    let id;
    for (let attempt = 0; attempt < 8; attempt++) {
      const candidate = makeWenId();
      try {
        const updated = await pool.query('UPDATE users SET wen_id=$1 WHERE id=$2 AND (wen_id IS NULL OR wen_id=$3) RETURNING wen_id', [candidate, row.id, '']);
        if (updated.rowCount) { id = candidate; break; }
      } catch (e) { if (e.code !== '23505') throw e; }
    }
    if (!id) throw new Error('Could not assign unique WenID');
  }
  dbReady = true;
  console.log('[database] ready');
})().catch(err => {
  dbInitError = err;
  console.error('[database initialization failed]', err);
  throw err;
});
// Keep the rejection handled while preserving the failed readiness state.
dbInit.catch(() => {});

app.get('/health', asyncRoute(async (_req, res) => {
  try {
    await dbInit;
    await pool.query('SELECT 1');
    res.json({ ok: true, service: 'WenFit Chat', database: 'ready' });
  } catch (err) {
    res.status(503).json({ ok: false, service: 'WenFit Chat', database: 'unavailable', error: isProduction ? 'Database unavailable' : err.message });
  }
}));

app.use('/api', (req, res, next) => {
  dbInit.then(() => next()).catch(err => {
    console.error('[api database unavailable]', err.message);
    res.status(503).json({ error: 'База данных временно недоступна. Попробуйте позже.' });
  });
});

app.post('/api/register', asyncRoute(async (req, res) => {
  const username = clean(req.body.username, 32).toLowerCase();
  const displayName = clean(req.body.displayName || username, 48);
  const password = String(req.body.password || '');
  if (!/^[a-z0-9_]{3,32}$/.test(username)) return res.status(400).json({ error: 'Логин: 3–32 символа, латиница, цифры и _.' });
  if (displayName.length < 2) return res.status(400).json({ error: 'Имя должно содержать минимум 2 символа.' });
  if (password.length < 8 || password.length > 128) return res.status(400).json({ error: 'Пароль должен содержать от 8 до 128 символов.' });
  const passwordHash = await bcrypt.hash(password, 12);
  let user;
  for (let attempt = 0; attempt < 5; attempt++) {
    const wenId = makeWenId();
    try {
      const result = await pool.query(
        `INSERT INTO users(username,display_name,password_hash,wen_id)
         VALUES($1,$2,$3,$4)
         RETURNING id,username,display_name,avatar_color,wen_id`,
        [username, displayName, passwordHash, wenId]
      );
      user = result.rows[0];
      break;
    } catch (err) {
      if (err.code === '23505' && err.constraint && err.constraint.includes('username')) return res.status(409).json({ error: 'Этот логин уже занят.' });
      if (err.code === '23505' && attempt < 4) continue;
      throw err;
    }
  }
  if (!user) return res.status(500).json({ error: 'Не удалось создать аккаунт. Попробуйте ещё раз.' });
  setSession(res, user);
  res.status(201).json({ user: publicUser(user) });
}));

app.post('/api/login', asyncRoute(async (req, res) => {
  const username = clean(req.body.username, 32).toLowerCase();
  const password = String(req.body.password || '');
  const result = await pool.query('SELECT id,username,display_name,password_hash,avatar_color,wen_id FROM users WHERE username=$1', [username]);
  if (!result.rowCount || !(await bcrypt.compare(password, result.rows[0].password_hash))) return res.status(401).json({ error: 'Неверный логин или пароль.' });
  const user = result.rows[0];
  setSession(res, user);
  res.json({ user: publicUser(user) });
}));
app.post('/api/logout', (_req, res) => {
  res.clearCookie(COOKIE_NAME, { ...cookieOptions, maxAge: undefined });
  res.json({ ok: true });
});
app.get('/api/me', requireAuth, (req, res) => res.json({ user: publicUser(req.user) }));

app.get('/api/users/search', requireAuth, asyncRoute(async (req, res) => {
  const q = clean(req.query.q, 40);
  if (q.length < 2) return res.json({ users: [] });
  const result = await pool.query(
    `SELECT id,username,display_name,avatar_color,wen_id FROM users
     WHERE id<>$1 AND (username ILIKE $2 OR display_name ILIKE $2 OR wen_id ILIKE $2)
     ORDER BY display_name LIMIT 20`, [req.user.id, `%${q}%`]
  );
  res.json({ users: result.rows.map(publicUser) });
}));
app.get('/api/users/by-wenid/:wenId', requireAuth, asyncRoute(async (req, res) => {
  const wenId = clean(req.params.wenId, 10).toUpperCase();
  const result = await pool.query('SELECT id,username,display_name,avatar_color,wen_id FROM users WHERE wen_id=$1 AND id<>$2', [wenId, req.user.id]);
  if (!result.rowCount) return res.status(404).json({ error: 'Пользователь с таким WenID не найден.' });
  res.json({ user: publicUser(result.rows[0]) });
}));
app.post('/api/verify-password', requireAuth, asyncRoute(async (req, res) => {
  const result = await pool.query('SELECT password_hash FROM users WHERE id=$1', [req.user.id]);
  const ok = await bcrypt.compare(String(req.body.password || ''), result.rows[0].password_hash);
  res.json({ ok });
}));

app.get('/api/chats', requireAuth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `WITH related AS (
       SELECT CASE WHEN sender_id=$1 THEN receiver_id ELSE sender_id END AS other_id,
              MAX(created_at) AS last_time
       FROM messages WHERE sender_id=$1 OR receiver_id=$1 GROUP BY other_id
     )
     SELECT u.id,u.username,u.display_name,u.avatar_color,u.wen_id,
            m.body AS last_message,m.created_at AS last_time,m.sender_id AS last_sender
     FROM related r JOIN users u ON u.id=r.other_id
     LEFT JOIN LATERAL (
       SELECT body,created_at,sender_id FROM messages
       WHERE (sender_id=$1 AND receiver_id=u.id) OR (sender_id=u.id AND receiver_id=$1)
       ORDER BY created_at DESC,id DESC LIMIT 1
     ) m ON TRUE ORDER BY m.created_at DESC NULLS LAST`, [req.user.id]
  );
  res.json({ chats: result.rows.map(row => ({ ...publicUser(row), lastMessage: row.last_message, lastTime: row.last_time, lastSender: row.last_sender })) });
}));
app.get('/api/messages/:userId', requireAuth, asyncRoute(async (req, res) => {
  if (!validId(req.params.userId) || Number(req.params.userId) === Number(req.user.id)) return res.status(400).json({ error: 'Некорректный пользователь.' });
  const userResult = await pool.query('SELECT id,username,display_name,avatar_color,wen_id FROM users WHERE id=$1', [req.params.userId]);
  if (!userResult.rowCount) return res.status(404).json({ error: 'Пользователь не найден.' });
  const result = await pool.query(
    `SELECT id,sender_id,receiver_id,body,created_at FROM messages
     WHERE (sender_id=$1 AND receiver_id=$2) OR (sender_id=$2 AND receiver_id=$1)
     ORDER BY created_at ASC,id ASC LIMIT 300`, [req.user.id, req.params.userId]
  );
  res.json({ user: publicUser(userResult.rows[0]), messages: result.rows });
}));
app.post('/api/messages', requireAuth, asyncRoute(async (req, res) => {
  const receiverId = req.body.receiverId;
  const body = clean(req.body.body, 4000000);
  if (!validId(receiverId) || Number(receiverId) === Number(req.user.id)) return res.status(400).json({ error: 'Некорректный получатель.' });
  if (!body || body.length > 4000000) return res.status(400).json({ error: 'Сообщение пустое или слишком длинное.' });
  const recipient = await pool.query('SELECT id FROM users WHERE id=$1', [receiverId]);
  if (!recipient.rowCount) return res.status(404).json({ error: 'Получатель не найден.' });
  const result = await pool.query(
    'INSERT INTO messages(sender_id,receiver_id,body) VALUES($1,$2,$3) RETURNING id,sender_id,receiver_id,body,created_at',
    [req.user.id, receiverId, body]
  );
  const message = result.rows[0];
  io.to(`user:${receiverId}`).emit('message:new', message);
  io.to(`user:${req.user.id}`).emit('message:new', message);
  res.status(201).json({ message });
}));

app.get('/api/rooms', requireAuth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT r.id,r.type,r.title,r.description,r.owner_id,r.created_at,rm.role,
      (SELECT body FROM room_messages x WHERE x.room_id=r.id ORDER BY x.created_at DESC,x.id DESC LIMIT 1) AS last_message,
      (SELECT created_at FROM room_messages x WHERE x.room_id=r.id ORDER BY x.created_at DESC,x.id DESC LIMIT 1) AS last_time
     FROM rooms r JOIN room_members rm ON rm.room_id=r.id WHERE rm.user_id=$1
     ORDER BY last_time DESC NULLS LAST,r.created_at DESC`, [req.user.id]
  );
  res.json({ rooms: result.rows });
}));
app.post('/api/rooms', requireAuth, asyncRoute(async (req, res) => {
  const type = req.body.type === 'channel' ? 'channel' : 'group';
  const title = clean(req.body.title, 80);
  const description = clean(req.body.description, 500);
  const password = String(req.body.password || '');
  if (title.length < 2) return res.status(400).json({ error: 'Название должно содержать минимум 2 символа.' });
  if (password && password.length < 4) return res.status(400).json({ error: 'Пароль комнаты должен быть не короче 4 символов.' });
  const passwordHash = password ? await bcrypt.hash(password, 10) : null;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const created = await client.query(
      'INSERT INTO rooms(type,title,description,owner_id,password_hash) VALUES($1,$2,$3,$4,$5) RETURNING id,type,title,description,owner_id,created_at',
      [type, title, description, req.user.id, passwordHash]
    );
    await client.query("INSERT INTO room_members(room_id,user_id,role) VALUES($1,$2,'owner')", [created.rows[0].id, req.user.id]);
    await client.query('COMMIT');
    res.status(201).json({ room: { ...created.rows[0], role: 'owner' } });
  } catch (err) { await client.query('ROLLBACK'); throw err; }
  finally { client.release(); }
}));
app.post('/api/rooms/:id/members', requireAuth, asyncRoute(async (req, res) => {
  const roomId = req.params.id;
  const wenId = clean(req.body.wenId, 10).toUpperCase();
  if (!validId(roomId) || !/^WN\d{8}$/.test(wenId)) return res.status(400).json({ error: 'Проверьте ID комнаты и WenID.' });
  const room = await pool.query('SELECT id,type,password_hash FROM rooms WHERE id=$1', [roomId]);
  if (!room.rowCount) return res.status(404).json({ error: 'Комната не найдена.' });
  const member = await pool.query('SELECT role FROM room_members WHERE room_id=$1 AND user_id=$2', [roomId, req.user.id]);
  if (!member.rowCount || !['owner','admin'].includes(member.rows[0].role)) return res.status(403).json({ error: 'Добавлять участников может владелец или администратор.' });
  const target = await pool.query('SELECT id FROM users WHERE wen_id=$1', [wenId]);
  if (!target.rowCount) return res.status(404).json({ error: 'Пользователь не найден.' });
  await pool.query('INSERT INTO room_members(room_id,user_id,role) VALUES($1,$2,\'member\') ON CONFLICT DO NOTHING', [roomId, target.rows[0].id]);
  io.to(`user:${target.rows[0].id}`).emit('room:added', { roomId: Number(roomId) });
  res.json({ ok: true });
}));
async function roomAccess(roomId, userId) {
  const result = await pool.query(
    `SELECT r.id,r.type,r.title,r.description,r.owner_id,rm.role
     FROM rooms r JOIN room_members rm ON rm.room_id=r.id
     WHERE r.id=$1 AND rm.user_id=$2`, [roomId, userId]
  );
  return result.rows[0] || null;
}
app.get('/api/rooms/:id/messages', requireAuth, asyncRoute(async (req, res) => {
  if (!validId(req.params.id)) return res.status(400).json({ error: 'Некорректная комната.' });
  const room = await roomAccess(req.params.id, req.user.id);
  if (!room) return res.status(403).json({ error: 'Нет доступа к этой комнате.' });
  const result = await pool.query(
    `SELECT m.id,m.room_id,m.sender_id,m.body,m.created_at,u.display_name
     FROM room_messages m JOIN users u ON u.id=m.sender_id
     WHERE m.room_id=$1 ORDER BY m.created_at ASC,m.id ASC LIMIT 300`, [req.params.id]
  );
  res.json({ room, messages: result.rows });
}));
app.post('/api/rooms/:id/messages', requireAuth, asyncRoute(async (req, res) => {
  if (!validId(req.params.id)) return res.status(400).json({ error: 'Некорректная комната.' });
  const body = clean(req.body.body, 4000);
  if (!body) return res.status(400).json({ error: 'Введите сообщение.' });
  const room = await roomAccess(req.params.id, req.user.id);
  if (!room) return res.status(403).json({ error: 'Нет доступа к этой комнате.' });
  const result = await pool.query(
    'INSERT INTO room_messages(room_id,sender_id,body) VALUES($1,$2,$3) RETURNING id,room_id,sender_id,body,created_at',
    [req.params.id, req.user.id, body]
  );
  const message = { ...result.rows[0], display_name: req.user.display_name };
  const members = await pool.query('SELECT user_id FROM room_members WHERE room_id=$1', [req.params.id]);
  for (const m of members.rows) io.to(`user:${m.user_id}`).emit('room:message', message);
  res.status(201).json({ message });
}));

app.get('/api/stickers', requireAuth, asyncRoute(async (_req, res) => {
  const result = await pool.query('SELECT id,title,image_data,created_at FROM stickers ORDER BY created_at DESC LIMIT 100');
  res.json({ stickers: result.rows });
}));
app.post('/api/stickers', requireAuth, asyncRoute(async (req, res) => {
  const title = clean(req.body.title || 'Стикер', 60);
  const imageData = String(req.body.imageData || '');
  const password = String(req.body.password || '');
  if (!/^data:image\/(png|jpeg|webp|gif);base64,[a-z0-9+/=]+$/i.test(imageData) || imageData.length > 3500000) return res.status(400).json({ error: 'Нужна картинка PNG, JPG, WEBP или GIF размером до 2.5 МБ.' });
  const check = await pool.query('SELECT password_hash FROM users WHERE id=$1', [req.user.id]);
  if (!(await bcrypt.compare(password, check.rows[0].password_hash))) return res.status(403).json({ error: 'Неверный пароль аккаунта.' });
  const result = await pool.query('INSERT INTO stickers(owner_id,title,image_data) VALUES($1,$2,$3) RETURNING id,title,image_data,created_at', [req.user.id, title, imageData]);
  res.status(201).json({ sticker: result.rows[0] });
}));
app.post('/api/stickers/send', requireAuth, asyncRoute(async (req, res) => {
  const receiverId = req.body.receiverId;
  const stickerId = req.body.stickerId;
  if (!validId(receiverId) || !validId(stickerId) || Number(receiverId) === Number(req.user.id)) return res.status(400).json({ error: 'Некорректные данные.' });
  const sticker = await pool.query('SELECT id,title,image_data FROM stickers WHERE id=$1', [stickerId]);
  if (!sticker.rowCount) return res.status(404).json({ error: 'Стикер не найден.' });
  const recipient = await pool.query('SELECT id FROM users WHERE id=$1', [receiverId]);
  if (!recipient.rowCount) return res.status(404).json({ error: 'Получатель не найден.' });
  const body = 'STICKER:' + JSON.stringify(sticker.rows[0]);
  const result = await pool.query('INSERT INTO messages(sender_id,receiver_id,body) VALUES($1,$2,$3) RETURNING id,sender_id,receiver_id,body,created_at', [req.user.id, receiverId, body]);
  io.to(`user:${receiverId}`).emit('message:new', result.rows[0]);
  io.to(`user:${req.user.id}`).emit('message:new', result.rows[0]);
  res.status(201).json({ message: result.rows[0] });
}));

const socketAuth = async (socket, next) => {
  try {
    const raw = socket.handshake.headers.cookie || '';
    const match = raw.split(';').map(x => x.trim()).find(x => x.startsWith(COOKIE_NAME + '='));
    if (!match) return next(new Error('unauthorized'));
    const token = decodeURIComponent(match.slice(COOKIE_NAME.length + 1));
    const payload = jwt.verify(token, JWT_SECRET);
    const result = await pool.query('SELECT id FROM users WHERE id=$1', [payload.id]);
    if (!result.rowCount) return next(new Error('unauthorized'));
    socket.userId = Number(result.rows[0].id);
    next();
  } catch (_err) { next(new Error('unauthorized')); }
};
io.use(socketAuth);
io.on('connection', socket => {
  const ownRoom = `user:${socket.userId}`;
  socket.join(ownRoom);
  socket.on('typing', async data => {
    const to = data && data.to;
    if (!validId(to) || Number(to) === socket.userId) return;
    const exists = await pool.query('SELECT id FROM users WHERE id=$1', [to]).catch(() => ({ rowCount: 0 }));
    if (exists.rowCount) io.to(`user:${to}`).emit('typing', { from: socket.userId, active: Boolean(data.active) });
  });
  socket.on('room:join', async data => {
    if (!data || !validId(data.roomId)) return;
    const access = await roomAccess(data.roomId, socket.userId).catch(() => null);
    if (access) socket.join(`room:${data.roomId}`);
  });
  // WebRTC signaling is relayed only between authenticated users.
  for (const event of ['call:offer','call:answer','call:ice','call:end','call:decline']) {
    socket.on(event, data => {
      if (!data || !validId(data.to) || Number(data.to) === socket.userId) return;
      io.to(`user:${data.to}`).emit(event, { ...data, from: socket.userId });
    });
  }
});

app.use(express.static(path.join(__dirname, 'public'), { extensions: ['html'] }));
app.get('*', (_req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.use((err, _req, res, _next) => {
  console.error('[request error]', err.stack || err);
  if (res.headersSent) return;
  const status = Number(err.status || err.statusCode) || 500;
  res.status(status >= 400 && status < 600 ? status : 500).json({
    error: status >= 500 ? 'Внутренняя ошибка сервера. Попробуйте позже.' : clean(err.message, 300)
  });
});

const shutdown = async signal => {
  console.log(`[shutdown] ${signal}`);
  server.close(async () => {
    try { await pool.end(); } catch (err) { console.error(err.message); }
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10000).unref();
};
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('unhandledRejection', err => console.error('[unhandled rejection]', err));
process.on('uncaughtException', err => { console.error('[uncaught exception]', err); shutdown('uncaughtException'); });

server.listen(PORT, () => console.log(`WenFit Chat listening on ${PORT}`));
