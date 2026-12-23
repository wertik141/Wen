
const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const bcrypt = require("bcryptjs");
const { Pool } = require("pg");
const cookieParser = require("cookie-parser");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "change-this-secret";

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL
    ? { rejectUnauthorized: false }
    : false
});

app.use(express.json({ limit: "10mb" }));
app.use(cookieParser());
app.use(express.static("public"));

async function db(query, params = []) {
  return pool.query(query, params);
}

async function initDb() {
  await db(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(32) UNIQUE NOT NULL,
      display_name VARCHAR(64) NOT NULL,
      password_hash TEXT NOT NULL,
      wen_id VARCHAR(16) UNIQUE,
      created_at TIMESTAMP DEFAULT NOW()
    )
  `);

  await db(`
    CREATE TABLE IF NOT EXISTS rooms (
      id SERIAL PRIMARY KEY,
      title VARCHAR(80) NOT NULL,
      description TEXT DEFAULT '',
      type VARCHAR(10) NOT NULL CHECK(type IN ('group','channel')),
      owner_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMP DEFAULT NOW()
    )
  `);

  await db(`
    CREATE TABLE IF NOT EXISTS room_members (
      room_id INTEGER REFERENCES rooms(id) ON DELETE CASCADE,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      role VARCHAR(16) DEFAULT 'member',
      PRIMARY KEY(room_id,user_id)
    )
  `);

  await db(`
    CREATE TABLE IF NOT EXISTS room_messages (
      id SERIAL PRIMARY KEY,
      room_id INTEGER REFERENCES rooms(id) ON DELETE CASCADE,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      content TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    )
  `);

  await db(`
    CREATE TABLE IF NOT EXISTS stickers (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      emoji VARCHAR(16) NOT NULL,
      title VARCHAR(40) NOT NULL
    )
  `);

  await db(`
    CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      sender_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      receiver_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      content TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    )
  `);

  await db(`
    UPDATE users
    SET wen_id = 'WN' || LPAD(id::text, 8, '0')
    WHERE wen_id IS NULL
  `);
}

function generateWenId() {
  return "WN" + crypto.randomBytes(4).toString("hex").toUpperCase();
}

function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    displayName: user.display_name,
    wenId: user.wen_id
  };
}

function auth(req, res, next) {
  const token = req.cookies.token;
  if (!token) return res.status(401).json({ error: "Не авторизован" });

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Сессия истекла" });
  }
}

async function verifyPassword(userId, password) {
  const result = await db(
    "SELECT password_hash FROM users WHERE id=$1",
    [userId]
  );

  if (!result.rows.length) return false;

  return bcrypt.compare(password, result.rows[0].password_hash);
}

// РЕГИСТРАЦИЯ
app.post("/api/register", async (req, res) => {
  try {
    const { username, displayName, password } = req.body;

    if (!username || !displayName || !password || password.length < 8) {
      return res.status(400).json({
        error: "Заполните поля. Пароль должен быть не короче 8 символов."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    let user;

    for (let i = 0; i < 5; i++) {
      try {
        const result = await db(
          `INSERT INTO users
           (username, display_name, password_hash, wen_id)
           VALUES ($1,$2,$3,$4)
           RETURNING *`,
          [username.toLowerCase(), displayName, passwordHash, generateWenId()]
        );

        user = result.rows[0];
        break;
      } catch (error) {
        if (error.code !== "23505") throw error;
        if (error.constraint?.includes("username")) {
          return res.status(409).json({ error: "Имя пользователя занято" });
        }
      }
    }

    if (!user) throw new Error("Не удалось создать WenID");

    const token = jwt.sign({ id: user.id }, JWT_SECRET, {
      expiresIn: "30d"
    });

    res.cookie("token", token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      maxAge: 30 * 24 * 60 * 60 * 1000
    });

    res.json({ user: publicUser(user) });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Ошибка регистрации" });
  }
});

// ВХОД
app.post("/api/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    const result = await db(
      "SELECT * FROM users WHERE username=$1",
      [String(username || "").toLowerCase()]
    );

    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password || "", user.password_hash))) {
      return res.status(401).json({ error: "Неверный логин или пароль" });
    }

    const token = jwt.sign({ id: user.id }, JWT_SECRET, {
      expiresIn: "30d"
    });

    res.cookie("token", token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      maxAge: 30 * 24 * 60 * 60 * 1000
    });

    res.json({ user: publicUser(user) });
  } catch (error) {
    res.status(500).json({ error: "Ошибка входа" });
  }
});

// ТЕКУЩИЙ ПОЛЬЗОВАТЕЛЬ
app.get("/api/me", auth, async (req, res) => {
  const result = await db("SELECT * FROM users WHERE id=$1", [req.user.id]);

  if (!result.rows.length) {
    return res.status(404).json({ error: "Пользователь не найден" });
  }

  res.json({ user: publicUser(result.rows[0]) });
});

// ВЫХОД
app.post("/api/logout", (req, res) => {
  res.clearCookie("token");
  res.json({ success: true });
});

// ПОИСК ПО WENID
app.get("/api/users/by-wenid/:wenId", auth, async (req, res) => {
  const wenId = req.params.wenId.toUpperCase();

  const result = await db(
    "SELECT * FROM users WHERE wen_id=$1 AND id<>$2",
    [wenId, req.user.id]
  );

  if (!result.rows.length) {
    return res.status(404).json({ error: "Пользователь не найден" });
  }

  res.json({ user: publicUser(result.rows[0]) });
});

// ПОИСК ПОЛЬЗОВАТЕЛЕЙ
app.get("/api/users/search", auth, async (req, res) => {
  const q = `%${String(req.query.q || "").slice(0, 40)}%`;

  const result = await db(
    `SELECT * FROM users
     WHERE id<>$1 AND (username ILIKE $2 OR display_name ILIKE $2)
     LIMIT 20`,
    [req.user.id, q]
  );

  res.json({ users: result.rows.map(publicUser) });
});

// ПОДТВЕРЖДЕНИЕ ПАРОЛЯ
app.post("/api/verify-password", auth, async (req, res) => {
  const valid = await verifyPassword(req.user.id, req.body.password || "");

  if (!valid) {
    return res.status(403).json({ error: "Неверный пароль" });
  }

  res.json({ success: true });
});

// СОЗДАНИЕ ГРУППЫ ИЛИ КАНАЛА
app.post("/api/rooms", auth, async (req, res) => {
  try {
    const { title, description, type, password } = req.body;

    if (!title || !["group", "channel"].includes(type)) {
      return res.status(400).json({ error: "Неверные данные" });
    }

    if (title.length > 80) {
      return res.status(400).json({ error: "Слишком длинное название" });
    }

    if (!(await verifyPassword(req.user.id, password || ""))) {
      return res.status(403).json({ error: "Неверный пароль" });
    }

    const result = await db(
      `INSERT INTO rooms (title,description,type,owner_id)
       VALUES ($1,$2,$3,$4) RETURNING *`,
      [title, description || "", type, req.user.id]
    );

    const room = result.rows[0];

    await db(
      `INSERT INTO room_members(room_id,user_id,role)
       VALUES($1,$2,'owner')`,
      [room.id, req.user.id]
    );

    res.json({ room });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Не удалось создать комнату" });
  }
});

// СПИСОК ГРУПП И КАНАЛОВ
app.get("/api/rooms", auth, async (req, res) => {
  const result = await db(
    `SELECT r.*, rm.role
     FROM rooms r
     JOIN room_members rm ON rm.room_id=r.id
     WHERE rm.user_id=$1
     ORDER BY r.created_at DESC`,
    [req.user.id]
  );

  res.json({ rooms: result.rows });
});

// ВСТУПИТЬ В ГРУППУ
app.post("/api/rooms/:id/join", auth, async (req, res) => {
  const room = await db(
    "SELECT id FROM rooms WHERE id=$1",
    [req.params.id]
  );

  if (!room.rows.length) {
    return res.status(404).json({ error: "Комната не найдена" });
  }

  await db(
    `INSERT INTO room_members(room_id,user_id)
     VALUES($1,$2) ON CONFLICT DO NOTHING`,
    [req.params.id, req.user.id]
  );

  res.json({ success: true });
});

// СООБЩЕНИЯ КОМНАТЫ
app.get("/api/rooms/:id/messages", auth, async (req, res) => {
  const member = await db(
    "SELECT 1 FROM room_members WHERE room_id=$1 AND user_id=$2",
    [req.params.id, req.user.id]
  );

  if (!member.rows.length) {
    return res.status(403).json({ error: "Сначала вступите в комнату" });
  }

  const result = await db(
    `SELECT m.*, u.username, u.display_name
     FROM room_messages m
     JOIN users u ON u.id=m.user_id
     WHERE m.room_id=$1
     ORDER BY m.created_at DESC LIMIT 100`,
    [req.params.id]
  );

  res.json({ messages: result.rows.reverse() });
});

// ОТПРАВИТЬ СООБЩЕНИЕ В КОМНАТУ
app.post("/api/rooms/:id/messages", auth, async (req, res) => {
  const { content } = req.body;

  if (!content || content.length > 5000) {
    return res.status(400).json({ error: "Некорректное сообщение" });
  }

  const member = await db(
    "SELECT role FROM room_members WHERE room_id=$1 AND user_id=$2",
    [req.params.id, req.user.id]
  );

  if (!member.rows.length) {
    return res.status(403).json({ error: "Вы не участник комнаты" });
  }

  const room = await db("SELECT type FROM rooms WHERE id=$1", [req.params.id]);

  if (
    room.rows[0].type === "channel" &&
    !["owner", "admin"].includes(member.rows[0].role)
  ) {
    return res.status(403).json({ error: "Писать в канал могут только администраторы" });
  }

  const result = await db(
    `INSERT INTO room_messages(room_id,user_id,content)
     VALUES($1,$2,$3) RETURNING *`,
    [req.params.id, req.user.id, content]
  );

  io.to(`room:${req.params.id}`).emit("room:message", result.rows[0]);

  res.json({ message: result.rows[0] });
});

// СОЗДАТЬ СТИКЕР
app.post("/api/stickers", auth, async (req, res) => {
  const { emoji, title, password } = req.body;

  if (!emoji || !title || title.length > 40) {
    return res.status(400).json({ error: "Некорректный стикер" });
  }

  if (!(await verifyPassword(req.user.id, password || ""))) {
    return res.status(403).json({ error: "Неверный пароль" });
  }

  const result = await db(
    `INSERT INTO stickers(user_id,emoji,title)
     VALUES($1,$2,$3) RETURNING *`,
    [req.user.id, emoji, title]
  );

  res.json({ sticker: result.rows[0] });
});

// МОИ СТИКЕРЫ
app.get("/api/stickers", auth, async (req, res) => {
  const result = await db(
    "SELECT * FROM stickers WHERE user_id=$1 ORDER BY id DESC",
    [req.user.id]
  );

  res.json({ stickers: result.rows });
});

// ЛИЧНЫЕ СООБЩЕНИЯ
app.get("/api/messages/:userId", auth, async (req, res) => {
  const result = await db(
    `SELECT * FROM messages
     WHERE (sender_id=$1 AND receiver_id=$2)
        OR (sender_id=$2 AND receiver_id=$1)
     ORDER BY created_at ASC LIMIT 200`,
    [req.user.id, req.params.userId]
  );

  res.json({ messages: result.rows });
});

app.post("/api/messages", auth, async (req, res) => {
  const { receiverId, content } = req.body;

  if (!content || content.length > 5000) {
    return res.status(400).json({ error: "Некорректное сообщение" });
  }

  const result = await db(
    `INSERT INTO messages(sender_id,receiver_id,content)
     VALUES($1,$2,$3) RETURNING *`,
    [req.user.id, receiverId, content]
  );

  io.to(`user:${receiverId}`).emit("message", result.rows[0]);

  res.json({ message: result.rows[0] });
});

// SOCKET.IO
io.use(async (socket, next) => {
  try {
    const cookies = require("cookie").parse(
      socket.handshake.headers.cookie || ""
    );

    const token = cookies.token;
    if (!token) return next(new Error("Unauthorized"));

    socket.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    next(new Error("Unauthorized"));
  }
});

io.on("connection", async socket => {
  const userId = socket.user.id;

  socket.join(`user:${userId}`);

  const rooms = await db(
    "SELECT room_id FROM room_members WHERE user_id=$1",
    [userId]
  );

  rooms.rows.forEach(room => socket.join(`room:${room.room_id}`));

  socket.on("disconnect", () => {});
});

app.get("/health", (req, res) => {
  res.json({ status: "ok", app: "WenFit Chat" });
});

async function start() {
  await initDb();

  server.listen(PORT, "0.0.0.0", () => {
    console.log(`WenFit Chat running on ${PORT}`);
  });
}

start().catch(error => {
  console.error("Startup error:", error);
  process.exit(1);
});
