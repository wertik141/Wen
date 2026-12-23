WenFit Chat — исправленная сборка

Файлы:
- server.js — backend Express + PostgreSQL + Socket.IO
- public/index.html — интерфейс мессенджера
- package.json — зависимости и команды запуска

Локальный запуск:
1. Установите Node.js 20 или новее.
2. Выполните npm install.
3. Создайте .env рядом с server.js:
   PORT=3000
   NODE_ENV=development
   DATABASE_URL=postgresql://USER:PASSWORD@HOST:5432/DATABASE
   JWT_SECRET=ВСТАВЬТЕ_СЛУЧАЙНУЮ_СТРОКУ_МИНИМУМ_32_СИМВОЛА
4. Выполните npm start.
5. Откройте http://localhost:3000

Render:
- Root Directory: пусто (если файлы лежат в корне репозитория)
- Build Command: npm install
- Start Command: npm start
- Environment: NODE_ENV=production
- Добавьте DATABASE_URL из PostgreSQL Render и JWT_SECRET (длинная случайная строка).
- PORT задавать вручную не нужно: Render передаёт его автоматически.

Важно:
- Не публикуйте .env и JWT_SECRET.
- Существующую базу не удаляйте: сервер использует CREATE TABLE IF NOT EXISTS и добавляет недостающие поля.
- Перед заменой файлов сделайте резервную копию текущего проекта.
- Проверка node --check server.js и разбор package.json выполнены. Реальное подключение к вашей БД и работу Render нужно проверить после деплоя через /health.
