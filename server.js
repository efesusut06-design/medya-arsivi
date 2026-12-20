const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;

const dataDir = process.env.DB_DIR
  ? path.resolve(process.env.DB_DIR)
  : path.join(__dirname, 'data');

fs.mkdirSync(dataDir, { recursive: true });
const dbPath = path.join(dataDir, 'arsiv.db');
const db = new sqlite3.Database(dbPath);

const publicDir = path.join(__dirname, 'public');

app.use(express.json());
app.use(express.static(publicDir));

db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      salt TEXT NOT NULL
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      status TEXT DEFAULT 'İzlenecek',
      note TEXT DEFAULT '',
      FOREIGN KEY (user_id) REFERENCES users(id)
    )
  `);
});

const sessions = new Map();

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function authMiddleware(req, res, next) {
  const token = req.headers['authorization'];
  if (!token || !sessions.has(token)) {
    return res.status(401).json({ error: 'Giriş yapmalısın.' });
  }
  req.userId = sessions.get(token);
  next();
}

app.post('/api/register', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password || password.length < 4) {
    return res.status(400).json({ error: 'Geçerli e-posta ve en az 4 karakter şifre gir.' });
  }

  const salt = crypto.randomBytes(16).toString('hex');
  const passwordHash = hashPassword(password, salt);

  db.run(
    'INSERT INTO users (email, password_hash, salt) VALUES (?, ?, ?)',
    [email.trim().toLowerCase(), passwordHash, salt],
    function (err) {
      if (err) {
        return res.status(400).json({ error: 'Bu e-posta zaten kayıtlı.' });
      }
      const token = crypto.randomBytes(24).toString('hex');
      sessions.set(token, this.lastID);
      res.json({ token, email: email.trim().toLowerCase() });
    }
  );
});

app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  db.get(
    'SELECT * FROM users WHERE email = ?',
    [(email || '').trim().toLowerCase()],
    (err, user) => {
      if (!user) {
        return res.status(401).json({ error: 'E-posta veya şifre hatalı.' });
      }
      const attemptHash = hashPassword(password || '', user.salt);
      if (attemptHash !== user.password_hash) {
        return res.status(401).json({ error: 'E-posta veya şifre hatalı.' });
      }
      const token = crypto.randomBytes(24).toString('hex');
      sessions.set(token, user.id);
      res.json({ token, email: user.email });
    }
  );
});

app.get('/api/items', authMiddleware, (req, res) => {
  db.all(
    'SELECT * FROM items WHERE user_id = ? ORDER BY id DESC',
    [req.userId],
    (err, rows) => {
      if (err) return res.status(500).json({ error: 'Veriler alınamadı.' });
      res.json(rows);
    }
  );
});

app.post('/api/items', authMiddleware, (req, res) => {
  const { title, category, status, note } = req.body;
  if (!title || !category) {
    return res.status(400).json({ error: 'Başlık ve kategori zorunlu.' });
  }

  db.run(
    'INSERT INTO items (user_id, title, category, status, note) VALUES (?, ?, ?, ?, ?)',
    [req.userId, title.trim(), category, status || 'İzlenecek', (note || '').trim()],
    function (err) {
      if (err) return res.status(500).json({ error: 'Kayıt eklenemedi.' });
      res.json({
        id: this.lastID,
        user_id: req.userId,
        title: title.trim(),
        category,
        status: status || 'İzlenecek',
        note: (note || '').trim()
      });
    }
  );
});

app.put('/api/items/:id', authMiddleware, (req, res) => {
  const { status, note } = req.body;
  db.run(
    'UPDATE items SET status = COALESCE(?, status), note = COALESCE(?, note) WHERE id = ? AND user_id = ?',
    [status ?? null, note ?? null, req.params.id, req.userId],
    function (err) {
      if (err) return res.status(500).json({ error: 'Güncellenemedi.' });
      res.json({ ok: true });
    }
  );
});

app.delete('/api/items/:id', authMiddleware, (req, res) => {
  db.run(
    'DELETE FROM items WHERE id = ? AND user_id = ?',
    [req.params.id, req.userId],
    function (err) {
      if (err) return res.status(500).json({ error: 'Silinemedi.' });
      res.json({ ok: true });
    }
  );
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Sunucu çalışıyor: http://localhost:${PORT} | DB: ${dbPath}`);
});