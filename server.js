'use strict';

const express = require('express');
const http = require('http');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookie = require('cookie');
const { Pool } = require('pg');
const { Server } = require('socket.io');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 5e6 });

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
  throw new Error('JWT_SECRET environment variable is required');
}

if (!process.env.DATABASE_URL) {
  throw new Error('DATABASE_URL environment variable is required');
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production'
    ? { rejectUnauthorized: false }
    : false
});

pool.on('error', err => {
  console.error('PostgreSQL pool error:', err);
});

app.set('trust proxy', 1);
app.use(express.json({ limit: '4mb' }));
app.use(express.static(path.join(__dirname, 'public')));

let dbReady = false;
let dbError = null;

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(24) UNIQUE NOT NULL,
      display_name VARCHAR(40) NOT NULL,
      password_hash TEXT NOT NULL,
      avatar_color VARCHAR(16) NOT NULL DEFAULT '#7c6cff',
      wen_id VARCHAR(16) UNIQUE,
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

    ALTER TABLE users ADD COLUMN IF NOT EXISTS wen_id VARCHAR(16);
    ALTER TABLE messages ALTER COLUMN body TYPE TEXT;

    CREATE TABLE IF NOT EXISTS rooms (
      id BIGSERIAL PRIMARY KEY,
      type VARCHAR(10) NOT NULL CHECK (type IN ('group','channel')),
      title VARCHAR(60) NOT NULL,
      description VARCHAR(240) NOT NULL DEFAULT '',
      owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS room_members (
      room_id BIGINT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      role VARCHAR(10) NOT NULL DEFAULT 'member',
      joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY(room_id,user_id)
    );

    CREATE TABLE IF NOT EXISTS room_messages (
      id BIGSERIAL PRIMARY KEY,
      room_id BIGINT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
      sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      body VARCHAR(4000) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS room_messages_time_idx
      ON room_messages(room_id,created_at);

    CREATE TABLE IF NOT EXISTS stickers (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title VARCHAR(40) NOT NULL,
      image_data TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS stickers_user_idx
      ON stickers(user_id,created_at DESC);
  `);

  const oldUsers = await pool.query(
    'SELECT id FROM users WHERE wen_id IS NULL'
  );

  for (const row of oldUsers.rows) {
    await pool.query(
      'UPDATE users SET wen_id=$1 WHERE id=$2',
      [`WN${String(row.id).padStart(8, '0')}`, row.id]
    );
  }

  await pool.query(
    'CREATE UNIQUE INDEX IF NOT EXISTS users_wen_id_idx ON users(wen_id)'
  );
}

const dbInit = initDb()
  .then(() => {
    dbReady = true;
    console.log('PostgreSQL database initialized successfully');
    return true;
  })
  .catch(err => {
    dbError = err;
    console.error('Database initialization failed:', err);
    return false;
  });

app.use('/api', async (_req, res, next) => {
  const ready = await dbInit;

  if (!ready || !dbReady) {
    return res.status(503).json({
      error: 'Не удалось подключиться к базе данных. Проверь настройки PostgreSQL в Render.'
    });
  }

  next();
});

function tokenFor(user) {
  return jwt.sign(
    { id: user.id, username: user.username },
    JWT_SECRET,
    { expiresIn: '14d' }
  );
}

function setAuthCookie(res, token) {
  res.setHeader('Set-Cookie', cookie.serialize('wenfit_session', token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: 14 * 24 * 60 * 60,
    path: '/'
  }));
}

function getToken(req) {
  return req.cookies?.wenfit_session ||
    cookie.parse(req.headers.cookie || '').wenfit_session;
}

function auth(req, res, next) {
  try {
    const token = getToken(req);

    if (!token) {
      return res.status(401).json({ error: 'Войдите в аккаунт' });
    }

    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({
      error: 'Сессия истекла. Войдите снова.'
    });
  }
}

function publicUser(row) {
  return {
    id: row.id,
    username: row.username,
    displayName: row.display_name,
    avatarColor: row.avatar_color,
    wenId: row.wen_id || null
  };
}

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false
});

app.get('/health', (_req, res) => {
  res.json({
    ok: true,
    service: 'WenFit Chat',
    database: dbReady ? 'ready' : 'unavailable'
  });
});

async function makeWenId() {
  for (let i = 0; i < 12; i++) {
    const id = 'WN' + Array.from(
      { length: 8 },
      () => Math.floor(Math.random() * 10)
    ).join('');

    const found = await pool.query(
      'SELECT 1 FROM users WHERE wen_id=$1',
      [id]
    );

    if (!found.rowCount) return id;
  }

  throw new Error('Не удалось создать WenID');
}

app.post('/api/register', authLimiter, async (req, res) => {
  try {
    let { username, displayName, password } = req.body || {};

    username = String(username || '').trim().toLowerCase();
    displayName = String(displayName || '').trim();
    password = String(password || '');

    if (!/^[a-z0-9_]{3,24}$/.test(username)) {
      return res.status(400).json({
        error: 'Username: 3–24 символа, латиница, цифры и _'
      });
    }

    if (displayName.length < 2 || displayName.length > 40) {
      return res.status(400).json({
        error: 'Имя должно содержать 2–40 символов'
      });
    }

    if (password.length < 8 || password.length > 72) {
      return res.status(400).json({
        error: 'Пароль должен содержать 8–72 символа'
      });
    }

    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users(username, display_name, password_hash, wen_id)
       VALUES($1,$2,$3,$4) RETURNING *`,
      [username, displayName, hash, await makeWenId()]
    );

    const user = publicUser(result.rows[0]);

    setAuthCookie(res, tokenFor(user));
    res.status(201).json({ user });
  } catch (e) {
    if (e.code === '23505') {
      return res.status(409).json({
        error: 'Этот username уже занят'
      });
    }

    console.error(e);
    res.status(500).json({
      error: 'Не удалось создать аккаунт'
    });
  }
});

app.post('/api/login', authLimiter, async (req, res) => {
  try {
    const username = String(req.body?.username || '')
      .trim()
      .toLowerCase();

    const password = String(req.body?.password || '');

    const result = await pool.query(
      'SELECT * FROM users WHERE username=$1',
      [username]
    );

    const row = result.rows[0];

    if (!row || !(await bcrypt.compare(password, row.password_hash))) {
      return res.status(401).json({
        error: 'Неверный username или пароль'
      });
    }

    const user = publicUser(row);

    setAuthCookie(res, tokenFor(user));
    res.json({ user });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Ошибка входа' });
  }
});

app.post('/api/logout', (_req, res) => {
  res.setHeader('Set-Cookie', cookie.serialize('wenfit_session', '', {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: 0,
    path: '/'
  }));

  res.json({ ok: true });
});

app.get('/api/me', auth, async (req, res) => {
  const result = await pool.query(
    'SELECT * FROM users WHERE id=$1',
    [req.user.id]
  );

  if (!result.rows[0]) {
    return res.status(401).json({
      error: 'Аккаунт не найден'
    });
  }

  res.json({ user: publicUser(result.rows[0]) });
});

app.get('/api/users/search', auth, async (req, res) => {
  const q = String(req.query.q || '')
    .trim()
    .replace(/^@/, '')
    .toLowerCase();

  if (q.length < 2) {
    return res.json({ users: [] });
  }

  const result = await pool.query(
    `SELECT id, username, display_name, avatar_color, wen_id
     FROM users
     WHERE id <> $1
       AND (username ILIKE $2 OR display_name ILIKE $3 OR wen_id ILIKE $4)
     ORDER BY username
     LIMIT 20`,
    [req.user.id, `%${q}%`, `%${q}%`, `%${q.toUpperCase()}%`]
  );

  res.json({ users: result.rows.map(publicUser) });
});

app.get('/api/users/by-wenid/:wenId', auth, async (req, res) => {
  const wenId = String(req.params.wenId || '')
    .replace(/\s/g, '')
    .toUpperCase();

  if (!/^WN\d{8}$/.test(wenId)) {
    return res.status(400).json({
      error: 'Проверь WenID: формат WN12345678'
    });
  }

  const result = await pool.query(
    `SELECT id,username,display_name,avatar_color,wen_id
     FROM users
     WHERE wen_id=$1 AND id<>$2`,
    [wenId, req.user.id]
  );

  if (!result.rows[0]) {
    return res.status(404).json({
      error: 'Пользователь с таким WenID не найден'
    });
  }

  res.json({ user: publicUser(result.rows[0]) });
});

app.post('/api/verify-password', auth, async (req, res) => {
  const password = String(req.body?.password || '');

  const result = await pool.query(
    'SELECT password_hash FROM users WHERE id=$1',
    [req.user.id]
  );

  if (
    !result.rows[0] ||
    !(await bcrypt.compare(password, result.rows[0].password_hash))
  ) {
    return res.status(401).json({ error: 'Неверный пароль' });
  }

  res.json({ ok: true });
});

app.get('/api/rooms', auth, async (req, res) => {
  const result = await pool.query(`
    SELECT
      r.id,r.type,r.title,r.description,r.owner_id,r.created_at,rm.role,
      (SELECT body FROM room_messages
       WHERE room_id=r.id ORDER BY created_at DESC LIMIT 1) AS last_message,
      (SELECT created_at FROM room_messages
       WHERE room_id=r.id ORDER BY created_at DESC LIMIT 1) AS last_time
    FROM rooms r
    JOIN room_members rm ON rm.room_id=r.id
    WHERE rm.user_id=$1
    ORDER BY COALESCE(
      (SELECT created_at FROM room_messages
       WHERE room_id=r.id ORDER BY created_at DESC LIMIT 1),
      r.created_at
    ) DESC
  `, [req.user.id]);

  res.json({ rooms: result.rows });
});

app.post('/api/rooms', auth, async (req, res) => {
  const type = req.body?.type === 'channel' ? 'channel' : 'group';
  const title = String(req.body?.title || '').trim();
  const description = String(req.body?.description || '').trim();
  const password = String(req.body?.password || '');

  if (title.length < 2 || title.length > 60) {
    return res.status(400).json({
      error: 'Название должно содержать 2–60 символов'
    });
  }

  if (description.length > 240) {
    return res.status(400).json({
      error: 'Описание слишком длинное'
    });
  }

  const user = await pool.query(
    'SELECT password_hash FROM users WHERE id=$1',
    [req.user.id]
  );

  if (
    !user.rows[0] ||
    !(await bcrypt.compare(password, user.rows[0].password_hash))
  ) {
    return res.status(401).json({ error: 'Неверный пароль' });
  }

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const created = await client.query(
      `INSERT INTO rooms(type,title,description,owner_id)
       VALUES($1,$2,$3,$4) RETURNING *`,
      [type, title, description, req.user.id]
    );

    await client.query(
      `INSERT INTO room_members(room_id,user_id,role)
       VALUES($1,$2,$3)`,
      [created.rows[0].id, req.user.id, 'owner']
    );

    await client.query('COMMIT');

    res.status(201).json({
      room: { ...created.rows[0], role: 'owner' }
    });
  } catch (e) {
    await client.query('ROLLBACK');
    console.error(e);

    res.status(500).json({
      error: 'Не удалось создать пространство'
    });
  } finally {
    client.release();
  }
});

app.post('/api/rooms/:id/members', auth, async (req, res) => {
  const id = Number(req.params.id);
  const wenId = String(req.body?.wenId || '')
    .replace(/\s/g, '')
    .toUpperCase();

  if (
    !Number.isSafeInteger(id) ||
    id < 1 ||
    !/^WN\d{8}$/.test(wenId)
  ) {
    return res.status(400).json({
      error: 'Укажи корректный WenID'
    });
  }

  const access = await pool.query(
    'SELECT role FROM room_members WHERE room_id=$1 AND user_id=$2',
    [id, req.user.id]
  );

  if (
    !access.rowCount ||
    !['owner', 'admin'].includes(access.rows[0].role)
  ) {
    return res.status(403).json({
      error: 'Добавлять участников может только владелец или администратор'
    });
  }

  const target = await pool.query(
    'SELECT id FROM users WHERE wen_id=$1',
    [wenId]
  );

  if (!target.rowCount) {
    return res.status(404).json({
      error: 'Пользователь с таким WenID не найден'
    });
  }

  await pool.query(
    `INSERT INTO room_members(room_id,user_id,role)
     VALUES($1,$2,'member') ON CONFLICT DO NOTHING`,
    [id, target.rows[0].id]
  );

  res.json({ ok: true });
});

app.get('/api/rooms/:id/messages', auth, async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isSafeInteger(id) || id < 1) {
    return res.status(400).json({
      error: 'Некорректная группа'
    });
  }

  const member = await pool.query(
    'SELECT 1 FROM room_members WHERE room_id=$1 AND user_id=$2',
    [id, req.user.id]
  );

  if (!member.rowCount) {
    return res.status(403).json({
      error: 'Нет доступа к этому пространству'
    });
  }

  const room = await pool.query(
    'SELECT * FROM rooms WHERE id=$1',
    [id]
  );

  const messages = await pool.query(
    `SELECT m.id,m.room_id,m.sender_id,m.body,m.created_at,u.display_name
     FROM room_messages m
     JOIN users u ON u.id=m.sender_id
     WHERE m.room_id=$1
     ORDER BY m.created_at ASC
     LIMIT 300`,
    [id]
  );

  res.json({
    room: room.rows[0],
    messages: messages.rows
  });
});

app.post('/api/rooms/:id/messages', auth, async (req, res) => {
  const id = Number(req.params.id);
  const body = String(req.body?.body || '').trim();

  if (!Number.isSafeInteger(id) || id < 1) {
    return res.status(400).json({
      error: 'Некорректная группа'
    });
  }

  if (!body || body.length > 4000) {
    return res.status(400).json({
      error: 'Сообщение должно содержать 1–4000 символов'
    });
  }

  const member = await pool.query(
    'SELECT role FROM room_members WHERE room_id=$1 AND user_id=$2',
    [id, req.user.id]
  );

  if (!member.rowCount) {
    return res.status(403).json({
      error: 'Нет доступа к этому пространству'
    });
  }

  const room = await pool.query(
    'SELECT type FROM rooms WHERE id=$1',
    [id]
  );

  if (
    room.rows[0]?.type === 'channel' &&
    !['owner', 'admin'].includes(member.rows[0].role)
  ) {
    return res.status(403).json({
      error: 'В этом канале писать могут только администраторы'
    });
  }

  const result = await pool.query(
    `INSERT INTO room_messages(room_id,sender_id,body)
     VALUES($1,$2,$3)
     RETURNING id,room_id,sender_id,body,created_at`,
    [id, req.user.id, body]
  );

  const userResult = await pool.query(
    'SELECT display_name FROM users WHERE id=$1',
    [req.user.id]
  );

  const message = {
    ...result.rows[0],
    display_name: userResult.rows[0].display_name
  };

  const members = await pool.query(
    'SELECT user_id FROM room_members WHERE room_id=$1',
    [id]
  );

  for (const member of members.rows) {
    io.to(`user:${member.user_id}`).emit('room:message', message);
  }

  res.status(201).json({ message });
});

app.get('/api/stickers', auth, async (req, res) => {
  const result = await pool.query(
    `SELECT id,title,image_data,created_at
     FROM stickers
     WHERE user_id=$1
     ORDER BY created_at DESC`,
    [req.user.id]
  );

  res.json({ stickers: result.rows });
});

app.post('/api/stickers', auth, async (req, res) => {
  const title = String(req.body?.title || '').trim();
  const imageData = String(req.body?.imageData || '');
  const password = String(req.body?.password || '');

  if (title.length < 1 || title.length > 40) {
    return res.status(400).json({
      error: 'Название стикера: 1–40 символов'
    });
  }

  if (
    !/^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(imageData) ||
    imageData.length > 3500000
  ) {
    return res.status(400).json({
      error: 'Загрузи PNG, JPG, WEBP или GIF до 2.5 МБ'
    });
  }

  const user = await pool.query(
    'SELECT password_hash FROM users WHERE id=$1',
    [req.user.id]
  );

  if (
    !user.rows[0] ||
    !(await bcrypt.compare(password, user.rows[0].password_hash))
  ) {
    return res.status(401).json({ error: 'Неверный пароль' });
  }

  const result = await pool.query(
    `INSERT INTO stickers(user_id,title,image_data)
     VALUES($1,$2,$3)
     RETURNING id,title,image_data,created_at`,
    [req.user.id, title, imageData]
  );

  res.status(201).json({ sticker: result.rows[0] });
});

app.post('/api/stickers/send', auth, async (req, res) => {
  const receiverId = Number(req.body?.receiverId);
  const stickerId = Number(req.body?.stickerId);

  if (
    !Number.isInteger(receiverId) ||
    receiverId < 1 ||
    receiverId === req.user.id ||
    !Number.isInteger(stickerId) ||
    stickerId < 1
  ) {
    return res.status(400).json({
      error: 'Некорректный получатель или стикер'
    });
  }

  const sticker = await pool.query(
    'SELECT image_data FROM stickers WHERE id=$1 AND user_id=$2',
    [stickerId, req.user.id]
  );

  if (!sticker.rows[0]) {
    return res.status(404).json({ error: 'Стикер не найден' });
  }

  const peer = await pool.query(
    'SELECT id FROM users WHERE id=$1',
    [receiverId]
  );

  if (!peer.rowCount) {
    return res.status(404).json({ error: 'Собеседник не найден' });
  }

  const body = 'STICKER:' + sticker.rows[0].image_data;

  const saved = await pool.query(
    `INSERT INTO messages(sender_id,receiver_id,body)
     VALUES($1,$2,$3)
     RETURNING id,sender_id,receiver_id,body,created_at`,
    [req.user.id, receiverId, body]
  );

  const message = saved.rows[0];

  io.to(`user:${receiverId}`).emit('message:new', message);
  io.to(`user:${req.user.id}`).emit('message:new', message);

  res.status(201).json({ message });
});

app.get('/api/chats', auth, async (req, res) => {
  const result = await pool.query(`
    SELECT
      u.id,u.username,u.display_name,u.avatar_color,u.wen_id,
      m.body AS last_message,
      m.created_at AS last_time,
      m.sender_id AS last_sender
    FROM users u
    JOIN LATERAL (
      SELECT body,created_at,sender_id
      FROM messages
      WHERE (sender_id=$1 AND receiver_id=u.id)
         OR (sender_id=u.id AND receiver_id=$1)
      ORDER BY created_at DESC
      LIMIT 1
    ) m ON true
    WHERE u.id <> $1
    ORDER BY m.created_at DESC
  `, [req.user.id]);

  res.json({
    chats: result.rows.map(r => ({
      ...publicUser(r),
      lastMessage: r.last_message,
      lastTime: r.last_time,
      lastSender: r.last_sender
    }))
  });
});

app.get('/api/messages/:userId', auth, async (req, res) => {
  const otherId = Number(req.params.userId);

  if (
    !Number.isInteger(otherId) ||
    otherId < 1 ||
    otherId === req.user.id
  ) {
    return res.status(400).json({
      error: 'Некорректный собеседник'
    });
  }

  const exists = await pool.query(
    `SELECT id,username,display_name,avatar_color,wen_id
     FROM users WHERE id=$1`,
    [otherId]
  );

  if (!exists.rows[0]) {
    return res.status(404).json({
      error: 'Пользователь не найден'
    });
  }

  const result = await pool.query(
    `SELECT id,sender_id,receiver_id,body,created_at
     FROM messages
     WHERE (sender_id=$1 AND receiver_id=$2)
        OR (sender_id=$2 AND receiver_id=$1)
     ORDER BY created_at ASC
     LIMIT 300`,
    [req.user.id, otherId]
  );

  res.json({
    user: publicUser(exists.rows[0]),
    messages: result.rows
  });
});

app.post('/api/messages', auth, async (req, res) => {
  const receiverId = Number(req.body?.receiverId);
  const body = String(req.body?.body || '').trim();

  if (
    !Number.isInteger(receiverId) ||
    receiverId < 1 ||
    receiverId === req.user.id
  ) {
    return res.status(400).json({
      error: 'Некорректный получатель'
    });
  }

  const isSticker =
    body.startsWith('STICKER:') &&
    /^STICKER:data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(body) &&
    body.length <= 3500000;

  if ((!body || body.length > 4000) && !isSticker) {
    return res.status(400).json({
      error: 'Сообщение должно содержать 1–4000 символов или один стикер'
    });
  }

  try {
    const result = await pool.query(
      `INSERT INTO messages(sender_id,receiver_id,body)
       VALUES($1,$2,$3)
       RETURNING id,sender_id,receiver_id,body,created_at`,
      [req.user.id, receiverId, body]
    );

    const message = result.rows[0];

    io.to(`user:${receiverId}`).emit('message:new', message);
    io.to(`user:${req.user.id}`).emit('message:new', message);

    res.status(201).json({ message });
  } catch (e) {
    console.error(e);
    res.status(500).json({
      error: 'Не удалось отправить сообщение'
    });
  }
});

io.use((socket, next) => {
  try {
    const token = cookie.parse(
      socket.handshake.headers.cookie || ''
    ).wenfit_session;

    if (!token) {
      return next(new Error('Unauthorized'));
    }

    socket.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    next(new Error('Unauthorized'));
  }
});

io.on('connection', socket => {
  socket.join(`user:${socket.user.id}`);

  socket.on('typing', ({ to, active } = {}) => {
    const target = Number(to);

    if (
      Number.isInteger(target) &&
      target > 0 &&
      target !== socket.user.id
    ) {
      io.to(`user:${target}`).emit('typing', {
        from: socket.user.id,
        active: !!active
      });
    }
  });

  for (const event of [
    'call:offer',
    'call:answer',
    'call:ice',
    'call:end',
    'call:decline'
  ]) {
    socket.on(event, (payload = {}) => {
      const to = Number(payload.to);

      if (
        !Number.isInteger(to) ||
        to < 1 ||
        to === socket.user.id
      ) {
        return;
      }

      const data = {
        ...payload,
        to: undefined,
        from: socket.user.id
      };

      if (
        event === 'call:offer' &&
        typeof data.sdp?.type !== 'string'
      ) return;

      if (
        event === 'call:answer' &&
        typeof data.sdp?.type !== 'string'
      ) return;

      if (
        event === 'call:ice' &&
        data.candidate &&
        JSON.stringify(data.candidate).length > 5000
      ) return;

      io.to(`user:${to}`).emit(event, data);
    });
  }
});

app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) {
    return next();
  }

  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.use((err, _req, res, _next) => {
  console.error(err);

  if (res.headersSent) return;

  res.status(500).json({
    error: 'Внутренняя ошибка сервера'
  });
});

server.listen(PORT, () => {
  console.log(`WenFit Chat listening on ${PORT}`);
});

process.on('SIGTERM', async () => {
  console.log('SIGTERM received. Closing server...');

  server.close(async () => {
    await pool.end();
    process.exit(0);
  });
});
