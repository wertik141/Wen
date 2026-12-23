
'use strict';

require('express-async-errors');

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

const io = new Server(server, {
  maxHttpBufferSize: 5e6,
  pingInterval: 25000,
  pingTimeout: 20000
});

const PORT = Number(process.env.PORT) || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;
const IS_PRODUCTION = process.env.NODE_ENV === 'production';

app.set('trust proxy', 1);

app.disable('x-powered-by');

app.use(express.json({
  limit: '4mb'
}));

app.use(express.static(path.join(__dirname, 'public'), {
  maxAge: IS_PRODUCTION ? '1h' : 0,
  etag: true
}));

// ========================================
// DATABASE
// ========================================

const pool = new Pool({
  connectionString: DATABASE_URL || undefined,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
  query_timeout: 20000,
  statement_timeout: 15000,
  keepAlive: true,
  ssl: IS_PRODUCTION
    ? { rejectUnauthorized: false }
    : false
});

pool.on('error', err => {
  console.error('[DATABASE] Pool error:', err);
});

let dbReady = false;
let dbError = null;

async function initDb() {
  if (!DATABASE_URL) {
    throw new Error('DATABASE_URL is missing');
  }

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
      sender_id INTEGER NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,
      receiver_id INTEGER NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,
      body TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      CHECK (sender_id <> receiver_id)
    );

    ALTER TABLE users
      ADD COLUMN IF NOT EXISTS wen_id VARCHAR(16);

    ALTER TABLE messages
      ALTER COLUMN body TYPE TEXT;

    CREATE TABLE IF NOT EXISTS rooms (
      id BIGSERIAL PRIMARY KEY,
      type VARCHAR(10) NOT NULL
        CHECK (type IN ('group','channel')),
      title VARCHAR(60) NOT NULL,
      description VARCHAR(240) NOT NULL DEFAULT '',
      owner_id INTEGER NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS room_members (
      room_id BIGINT NOT NULL
        REFERENCES rooms(id) ON DELETE CASCADE,
      user_id INTEGER NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,
      role VARCHAR(10) NOT NULL DEFAULT 'member',
      joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY(room_id,user_id)
    );

    CREATE TABLE IF NOT EXISTS room_messages (
      id BIGSERIAL PRIMARY KEY,
      room_id BIGINT NOT NULL
        REFERENCES rooms(id) ON DELETE CASCADE,
      sender_id INTEGER NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,
      body TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS stickers (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,
      title VARCHAR(40) NOT NULL,
      image_data TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  // Generate WenID for old accounts.

  const oldUsers = await pool.query(
    'SELECT id FROM users WHERE wen_id IS NULL ORDER BY id'
  );

  for (const row of oldUsers.rows) {
    const wenId = `WN${String(row.id).padStart(8, '0')}`;

    await pool.query(
      'UPDATE users SET wen_id=$1 WHERE id=$2 AND wen_id IS NULL',
      [wenId, row.id]
    );
  }

  // Performance indexes.

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS users_wen_id_idx
      ON users(wen_id);

    CREATE INDEX IF NOT EXISTS messages_pair_time_idx
      ON messages(sender_id,receiver_id,created_at DESC);

    CREATE INDEX IF NOT EXISTS messages_reverse_pair_idx
      ON messages(receiver_id,sender_id,created_at DESC);

    CREATE INDEX IF NOT EXISTS room_messages_latest_idx
      ON room_messages(room_id,created_at DESC);

    CREATE INDEX IF NOT EXISTS room_members_user_idx
      ON room_members(user_id,room_id);

    CREATE INDEX IF NOT EXISTS stickers_user_idx
      ON stickers(user_id,created_at DESC);
  `);

  return true;
}

async function initializeDatabase() {
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      await initDb();

      dbReady = true;
      dbError = null;

      console.log('[DATABASE] PostgreSQL initialized');

      return true;
    } catch (err) {
      dbError = err;
      dbReady = false;

      console.error(
        `[DATABASE] Initialization attempt ${attempt}/3 failed:`,
        err.message
      );

      if (attempt < 3) {
        await new Promise(resolve =>
          setTimeout(resolve, attempt * 3000)
        );
      }
    }
  }

  return false;
}

const dbInit = initializeDatabase();

// ========================================
// API MIDDLEWARE
// ========================================

app.use('/api', async (_req, res, next) => {
  const ready = await dbInit;

  if (!ready || !dbReady) {
    return res.status(503).json({
      error: 'База данных временно недоступна. Проверь DATABASE_URL в Render.'
    });
  }

  if (!JWT_SECRET) {
    return res.status(503).json({
      error: 'На сервере не настроен JWT_SECRET.'
    });
  }

  next();
});

// ========================================
// AUTHENTICATION
// ========================================

function tokenFor(user) {
  return jwt.sign(
    {
      id: user.id,
      username: user.username
    },
    JWT_SECRET,
    {
      expiresIn: '14d'
    }
  );
}

function setAuthCookie(res, token) {
  res.setHeader(
    'Set-Cookie',
    cookie.serialize('wenfit_session', token, {
      httpOnly: true,
      secure: IS_PRODUCTION,
      sameSite: 'lax',
      maxAge: 14 * 24 * 60 * 60,
      path: '/'
    })
  );
}

function getToken(req) {
  return cookie.parse(
    req.headers.cookie || ''
  ).wenfit_session;
}

function auth(req, res, next) {
  try {
    const token = getToken(req);

    if (!token) {
      return res.status(401).json({
        error: 'Войдите в аккаунт'
      });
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
  legacyHeaders: false,
  message: {
    error: 'Слишком много попыток. Попробуй позже.'
  }
});

// ========================================
// HEALTH
// ========================================

app.get('/health', async (_req, res) => {
  let database = 'unavailable';

  if (dbReady) {
    try {
      await pool.query('SELECT 1');
      database = 'ready';
    } catch {
      database = 'error';
    }
  }

  res.json({
    ok: true,
    service: 'WenFit Chat',
    database,
    uptime: Math.floor(process.uptime())
  });
});

// ========================================
// REGISTER
// ========================================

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

    if (!found.rowCount) {
      return id;
    }
  }

  throw new Error('Не удалось создать WenID');
}

app.post('/api/register', authLimiter, async (req, res) => {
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
  const wenId = await makeWenId();

  try {
    const result = await pool.query(
      `INSERT INTO users(
        username,display_name,password_hash,wen_id
      )
      VALUES($1,$2,$3,$4)
      RETURNING *`,
      [username, displayName, hash, wenId]
    );

    const user = publicUser(result.rows[0]);

    setAuthCookie(res, tokenFor(user));

    res.status(201).json({ user });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({
        error: 'Этот username или WenID уже занят'
      });
    }

    throw err;
  }
});

// ========================================
// LOGIN
// ========================================

app.post('/api/login', authLimiter, async (req, res) => {
  const username = String(req.body?.username || '')
    .trim()
    .toLowerCase();

  const password = String(req.body?.password || '');

  const result = await pool.query(
    'SELECT * FROM users WHERE username=$1',
    [username]
  );

  const row = result.rows[0];

  if (
    !row ||
    !(await bcrypt.compare(password, row.password_hash))
  ) {
    return res.status(401).json({
      error: 'Неверный username или пароль'
    });
  }

  const user = publicUser(row);

  setAuthCookie(res, tokenFor(user));

  res.json({ user });
});

// ========================================
// LOGOUT
// ========================================

app.post('/api/logout', (_req, res) => {
  res.setHeader(
    'Set-Cookie',
    cookie.serialize('wenfit_session', '', {
      httpOnly: true,
      secure: IS_PRODUCTION,
      sameSite: 'lax',
      maxAge: 0,
      path: '/'
    })
  );

  res.json({ ok: true });
});

// ========================================
// CURRENT USER
// ========================================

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

  res.json({
    user: publicUser(result.rows[0])
  });
});

// ========================================
// USER SEARCH
// ========================================

app.get('/api/users/search', auth, async (req, res) => {
  const q = String(req.query.q || '')
    .trim()
    .replace(/^@/, '')
    .toLowerCase();

  if (q.length < 2) {
    return res.json({ users: [] });
  }

  const result = await pool.query(
    `SELECT id,username,display_name,avatar_color,wen_id
     FROM users
     WHERE id <> $1
       AND (
         username ILIKE $2
         OR display_name ILIKE $3
         OR wen_id ILIKE $4
       )
     ORDER BY username
     LIMIT 20`,
    [
      req.user.id,
      `%${q}%`,
      `%${q}%`,
      `%${q.toUpperCase()}%`
    ]
  );

  res.json({
    users: result.rows.map(publicUser)
  });
});

// ========================================
// FIND USER BY WENID
// ========================================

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

  res.json({
    user: publicUser(result.rows[0])
  });
});

// ========================================
// VERIFY PASSWORD
// ========================================

app.post('/api/verify-password', auth, async (req, res) => {
  const password = String(req.body?.password || '');

  const result = await pool.query(
    'SELECT password_hash FROM users WHERE id=$1',
    [req.user.id]
  );

  if (
    !result.rows[0] ||
    !(await bcrypt.compare(
      password,
      result.rows[0].password_hash
    ))
  ) {
    return res.status(401).json({
      error: 'Неверный пароль'
    });
  }

  res.json({ ok: true });
});

// ========================================
// ROOMS LIST
// ========================================

app.get('/api/rooms', auth, async (req, res) => {
  const result = await pool.query(
    `SELECT
       r.id,
       r.type,
       r.title,
       r.description,
       r.owner_id,
       r.created_at,
       rm.role,
       last.body AS last_message,
       last.created_at AS last_time
     FROM rooms r
     JOIN room_members rm
       ON rm.room_id=r.id
     LEFT JOIN LATERAL (
       SELECT body,created_at
       FROM room_messages
       WHERE room_id=r.id
       ORDER BY created_at DESC
       LIMIT 1
     ) last ON true
     WHERE rm.user_id=$1
     ORDER BY COALESCE(last.created_at,r.created_at) DESC`,
    [req.user.id]
  );

  res.json({
    rooms: result.rows
  });
});

// ========================================
// CREATE ROOM
// ========================================

app.post('/api/rooms', auth, async (req, res) => {
  const type = req.body?.type === 'channel'
    ? 'channel'
    : 'group';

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
    !(await bcrypt.compare(
      password,
      user.rows[0].password_hash
    ))
  ) {
    return res.status(401).json({
      error: 'Неверный пароль'
    });
  }

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const created = await client.query(
      `INSERT INTO rooms(type,title,description,owner_id)
       VALUES($1,$2,$3,$4)
       RETURNING *`,
      [type, title, description, req.user.id]
    );

    await client.query(
      `INSERT INTO room_members(room_id,user_id,role)
       VALUES($1,$2,'owner')`,
      [created.rows[0].id, req.user.id]
    );

    await client.query('COMMIT');

    res.status(201).json({
      room: {
        ...created.rows[0],
        role: 'owner'
      }
    });
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
});

// ========================================
// ADD ROOM MEMBER
// ========================================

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
    `SELECT role
     FROM room_members
     WHERE room_id=$1 AND user_id=$2`,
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
     VALUES($1,$2,'member')
     ON CONFLICT DO NOTHING`,
    [id, target.rows[0].id]
  );

  res.json({ ok: true });
});

// ========================================
// ROOM MESSAGES
// ========================================

app.get('/api/rooms/:id/messages', auth, async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isSafeInteger(id) || id < 1) {
    return res.status(400).json({
      error: 'Некорректная группа'
    });
  }

  const member = await pool.query(
    `SELECT 1
     FROM room_members
     WHERE room_id=$1 AND user_id=$2`,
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

  if (!room.rows[0]) {
    return res.status(404).json({
      error: 'Пространство не найдено'
    });
  }

  const messages = await pool.query(
    `SELECT *
     FROM (
       SELECT
         m.id,
         m.room_id,
         m.sender_id,
         m.body,
         m.created_at,
         u.display_name
       FROM room_messages m
       JOIN users u ON u.id=m.sender_id
       WHERE m.room_id=$1
       ORDER BY m.created_at DESC
       LIMIT 300
     ) recent
     ORDER BY created_at ASC`,
    [id]
  );

  res.json({
    room: room.rows[0],
    messages: messages.rows
  });
});

// ========================================
// SEND ROOM MESSAGE
// ========================================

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
    `SELECT role
     FROM room_members
     WHERE room_id=$1 AND user_id=$2`,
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

  if (!room.rows[0]) {
    return res.status(404).json({
      error: 'Пространство не найдено'
    });
  }

  if (
    room.rows[0].type === 'channel' &&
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

  io.to(`room:${id}`).emit('room:message', message);

  const members = await pool.query(
    'SELECT user_id FROM room_members WHERE room_id=$1',
    [id]
  );

  for (const item of members.rows) {
    io.to(`user:${item.user_id}`).emit('room:message', message);
  }

  res.status(201).json({ message });
});

// ========================================
// STICKERS
// ========================================

app.get('/api/stickers', auth, async (req, res) => {
  const result = await pool.query(
    `SELECT id,title,image_data,created_at
     FROM stickers
     WHERE user_id=$1
     ORDER BY created_at DESC`,
    [req.user.id]
  );

  res.json({
    stickers: result.rows
  });
});

// ========================================
// CREATE STICKER
// ========================================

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
    !(await bcrypt.compare(
      password,
      user.rows[0].password_hash
    ))
  ) {
    return res.status(401).json({
      error: 'Неверный пароль'
    });
  }

  const result = await pool.query(
    `INSERT INTO stickers(user_id,title,image_data)
     VALUES($1,$2,$3)
     RETURNING id,title,image_data,created_at`,
    [req.user.id, title, imageData]
  );

  res.status(201).json({
    sticker: result.rows[0]
  });
});

// ========================================
// SEND STICKER
// ========================================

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
    `SELECT image_data
     FROM stickers
     WHERE id=$1 AND user_id=$2`,
    [stickerId, req.user.id]
  );

  if (!sticker.rows[0]) {
    return res.status(404).json({
      error: 'Стикер не найден'
    });
  }

  const peer = await pool.query(
    'SELECT id FROM users WHERE id=$1',
    [receiverId]
  );

  if (!peer.rowCount) {
    return res.status(404).json({
      error: 'Собеседник не найден'
    });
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

// ========================================
// CHATS
// ========================================

app.get('/api/chats', auth, async (req, res) => {
  const result = await pool.query(
    `SELECT
       u.id,
       u.username,
       u.display_name,
       u.avatar_color,
       u.wen_id,
       m.body AS last_message,
       m.created_at AS last_time,
       m.sender_id AS last_sender
     FROM users u
     JOIN LATERAL (
       SELECT body,created_at,sender_id
       FROM messages
       WHERE
         (sender_id=$1 AND receiver_id=u.id)
         OR
         (sender_id=u.id AND receiver_id=$1)
       ORDER BY created_at DESC
       LIMIT 1
     ) m ON true
     WHERE u.id <> $1
     ORDER BY m.created_at DESC
     LIMIT 100`,
    [req.user.id]
  );

  res.json({
    chats: result.rows.map(row => ({
      ...publicUser(row),
      lastMessage: row.last_message,
      lastTime: row.last_time,
      lastSender: row.last_sender
    }))
  });
});

// ========================================
// PRIVATE MESSAGES
// ========================================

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
     FROM users
     WHERE id=$1`,
    [otherId]
  );

  if (!exists.rows[0]) {
    return res.status(404).json({
      error: 'Пользователь не найден'
    });
  }

  const result = await pool.query(
    `SELECT *
     FROM (
       SELECT
         id,
         sender_id,
         receiver_id,
         body,
         created_at
       FROM messages
       WHERE
         (sender_id=$1 AND receiver_id=$2)
         OR
         (sender_id=$2 AND receiver_id=$1)
       ORDER BY created_at DESC
       LIMIT 300
     ) recent
     ORDER BY created_at ASC`,
    [req.user.id, otherId]
  );

  res.json({
    user: publicUser(exists.rows[0]),
    messages: result.rows
  });
});

// ========================================
// SEND PRIVATE MESSAGE
// ========================================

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

  const peer = await pool.query(
    'SELECT id FROM users WHERE id=$1',
    [receiverId]
  );

  if (!peer.rowCount) {
    return res.status(404).json({
      error: 'Собеседник не найден'
    });
  }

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
});

// ========================================
// SOCKET.IO AUTHENTICATION
// ========================================

io.use((socket, next) => {
  try {
    if (!JWT_SECRET) {
      return next(new Error('Server configuration error'));
    }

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

// ========================================
// SOCKET.IO EVENTS
// ========================================

io.on('connection', socket => {
  const userId = socket.user.id;

  socket.join(`user:${userId}`);

  console.log(`[SOCKET] User ${userId} connected`);

  // Room subscriptions.

  socket.on('room:join', async payload => {
    try {
      const roomId = Number(payload?.roomId);

      if (!Number.isSafeInteger(roomId) || roomId < 1) {
        return;
      }

      const member = await pool.query(
        `SELECT 1
         FROM room_members
         WHERE room_id=$1 AND user_id=$2`,
        [roomId, userId]
      );

      if (member.rowCount) {
        socket.join(`room:${roomId}`);
      }
    } catch (err) {
      console.error('[SOCKET] Room join error:', err.message);
    }
  });

  socket.on('room:leave', payload => {
    const roomId = Number(payload?.roomId);

    if (Number.isSafeInteger(roomId) && roomId > 0) {
      socket.leave(`room:${roomId}`);
    }
  });

  // Typing indicator.

  socket.on('typing', payload => {
    if (!payload || typeof payload !== 'object') {
      return;
    }

    const target = Number(payload.to);

    if (
      Number.isInteger(target) &&
      target > 0 &&
      target !== userId
    ) {
      io.to(`user:${target}`).emit('typing', {
        from: userId,
        active: !!payload.active
      });
    }
  });

  // Calls signaling.

  const callEvents = [
    'call:offer',
    'call:answer',
    'call:ice',
    'call:end',
    'call:decline'
  ];

  for (const event of callEvents) {
    socket.on(event, payload => {
      if (!payload || typeof payload !== 'object') {
        return;
      }

      const target = Number(payload.to);

      if (
        !Number.isInteger(target) ||
        target < 1 ||
        target === userId
      ) {
        return;
      }

      const { to, ...data } = payload;

      if (
        event === 'call:offer' ||
        event === 'call:answer'
      ) {
        if (
          !data.sdp ||
          typeof data.sdp.type !== 'string'
        ) {
          return;
        }
      }

      if (
        event === 'call:ice' &&
        data.candidate &&
        JSON.stringify(data.candidate).length > 5000
      ) {
        return;
      }

      io.to(`user:${target}`).emit(event, {
        ...data,
        from: userId
      });
    });
  }

  socket.on('disconnect', reason => {
    console.log(
      `[SOCKET] User ${userId} disconnected: ${reason}`
    );
  });
});

// ========================================
// API 404
// ========================================

app.use('/api', (_req, res) => {
  res.status(404).json({
    error: 'API endpoint not found'
  });
});

// ========================================
// FRONTEND FALLBACK
// ========================================

app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) {
    return next();
  }

  res.sendFile(
    path.join(__dirname, 'public', 'index.html'),
    err => {
      if (err) next(err);
    }
  );
});

// ========================================
// GLOBAL ERROR HANDLER
// ========================================

app.use((err, _req, res, _next) => {
  console.error('[SERVER ERROR]', err);

  if (res.headersSent) {
    return;
  }

  if (err.type === 'entity.too.large') {
    return res.status(413).json({
      error: 'Файл или запрос слишком большой'
    });
  }

  if (err instanceof SyntaxError && err.status === 400) {
    return res.status(400).json({
      error: 'Некорректный JSON'
    });
  }

  res.status(500).json({
    error: 'Внутренняя ошибка сервера'
  });
});

// ========================================
// START SERVER
// ========================================

server.listen(PORT, '0.0.0.0', () => {
  console.log('================================');
  console.log('WenFit Chat started');
  console.log(`Port: ${PORT}`);
  console.log(`Environment: ${process.env.NODE_ENV || 'development'}`);
  console.log(`Database configured: ${!!DATABASE_URL}`);
  console.log(`JWT configured: ${!!JWT_SECRET}`);
  console.log('================================');
});

// ========================================
// GRACEFUL SHUTDOWN
// ========================================

let shuttingDown = false;

async function shutdown(signal) {
  if (shuttingDown) return;

  shuttingDown = true;

  console.log(`[SERVER] ${signal} received. Shutting down...`);

  const forceExit = setTimeout(() => {
    console.error('[SERVER] Forced shutdown');
    process.exit(1);
  }, 10000);

  forceExit.unref();

  io.close();

  server.close(async () => {
    try {
      await pool.end();

      console.log('[SERVER] Database pool closed');

      clearTimeout(forceExit);

      process.exit(0);
    } catch (err) {
      console.error('[SERVER] Shutdown error:', err);

      clearTimeout(forceExit);

      process.exit(1);
    }
  });
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
