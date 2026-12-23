const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const MAX_APK_MB = Math.max(1, Number(process.env.MAX_APK_MB || 150));
const ROOT = __dirname;
fs.mkdirSync(path.join(ROOT, "data"), { recursive: true });
fs.mkdirSync(path.join(ROOT, "uploads"), { recursive: true });

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "30kb" }));
app.use(express.urlencoded({ extended: false, limit: "30kb" }));
app.use(express.static(path.join(ROOT, "public")));
app.use("/api/", rateLimit({ windowMs: 60_000, limit: 100 }));

const db = new Database(path.join(ROOT, "data", "sdapps.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'developer',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS apps (
 id INTEGER PRIMARY KEY AUTOINCREMENT, developer_id INTEGER NOT NULL,
 name TEXT NOT NULL, package_name TEXT NOT NULL, version TEXT NOT NULL,
 description TEXT NOT NULL, file_name TEXT NOT NULL, file_size INTEGER NOT NULL,
 sha256 TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(developer_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS sessions (
 token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
`);

const adminEmail = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const adminPassword = process.env.ADMIN_PASSWORD || "";
if (adminEmail && adminPassword && !db.prepare("SELECT id FROM users WHERE email=?").get(adminEmail)) {
  db.prepare("INSERT INTO users(email,password_hash,role) VALUES(?,?, 'admin')")
    .run(adminEmail, bcrypt.hashSync(adminPassword, 12));
  console.log("Initial admin account created. Change its password after first login.");
}

const upload = multer({
  storage: multer.diskStorage({
    destination: path.join(ROOT, "uploads"),
    filename: (_req, file, cb) => cb(null, crypto.randomUUID() + ".apk")
  }),
  limits: { fileSize: MAX_APK_MB * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => {
    const extOk = path.extname(file.originalname).toLowerCase() === ".apk";
    const mimeOk = ["application/vnd.android.package-archive", "application/octet-stream"].includes(file.mimetype);
    cb(extOk && mimeOk ? null : new Error("Only APK files are accepted."), extOk && mimeOk);
  }
});

function createSession(userId) {
  const token = crypto.randomBytes(32).toString("hex");
  db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)")
    .run(crypto.createHash("sha256").update(token).digest("hex"), userId, Date.now() + 7*24*60*60*1000);
  return token;
}
function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer /, "");
  if (!token) return res.status(401).json({ error: "Please log in." });
  const hash = crypto.createHash("sha256").update(token).digest("hex");
  const row = db.prepare(`SELECT users.id, users.email, users.role FROM sessions
    JOIN users ON users.id=sessions.user_id WHERE token_hash=? AND expires_at>?`).get(hash, Date.now());
  if (!row) return res.status(401).json({ error: "Session expired. Please log in again." });
  req.user = row; req.tokenHash = hash; next();
}
function adminOnly(req, res, next) {
  if (req.user.role !== "admin") return res.status(403).json({ error: "Admin approval required." });
  next();
}
function safeApp(row) {
  return { id: row.id, name: row.name, packageName: row.package_name, version: row.version,
    description: row.description, size: row.file_size, sha256: row.sha256, createdAt: row.created_at };
}

app.post("/api/register", rateLimit({ windowMs: 15*60_000, limit: 8 }), async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || password.length < 12)
    return res.status(400).json({ error: "Use a valid email and a password of at least 12 characters." });
  try {
    const result = db.prepare("INSERT INTO users(email,password_hash,role) VALUES(?,?, 'developer')")
      .run(email, await bcrypt.hash(password, 12));
    const token = createSession(result.lastInsertRowid);
    res.json({ token, user: { email, role: "developer" } });
  } catch { res.status(409).json({ error: "That email is already registered." }); }
});

app.post("/api/login", rateLimit({ windowMs: 15*60_000, limit: 10 }), async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const user = db.prepare("SELECT * FROM users WHERE email=?").get(email);
  if (!user || !(await bcrypt.compare(String(req.body.password || ""), user.password_hash)))
    return res.status(401).json({ error: "Email or password is incorrect." });
  res.json({ token: createSession(user.id), user: { email: user.email, role: user.role } });
});

app.post("/api/logout", auth, (req, res) => {
  db.prepare("DELETE FROM sessions WHERE token_hash=?").run(req.tokenHash);
  res.json({ ok: true });
});

app.post("/api/apps", auth, upload.single("apk"), (req, res) => {
  if (!req.file) return res.status(400).json({ error: "Choose an APK file." });
  const { name, packageName, version, description } = req.body;
  if (![name, packageName, version, description].every(v => typeof v === "string" && v.trim())) {
    fs.unlinkSync(req.file.path);
    return res.status(400).json({ error: "Complete all app details." });
  }
  if (!/^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*){1,}$/.test(packageName.trim())) {
    fs.unlinkSync(req.file.path);
    return res.status(400).json({ error: "Enter a valid Android package name." });
  }
  const hash = crypto.createHash("sha256").update(fs.readFileSync(req.file.path)).digest("hex");
  const result = db.prepare(`INSERT INTO apps(developer_id,name,package_name,version,description,file_name,file_size,sha256)
    VALUES(?,?,?,?,?,?,?,?)`).run(req.user.id, name.trim().slice(0,80), packageName.trim(),
      version.trim().slice(0,30), description.trim().slice(0,2000), req.file.filename, req.file.size, hash);
  res.status(201).json({ ok: true, id: result.lastInsertRowid, status: "pending",
    message: "Submitted for admin review. It will not be public until approved." });
});

app.get("/api/apps", (_req, res) => {
  const rows = db.prepare("SELECT * FROM apps WHERE status='approved' ORDER BY id DESC").all();
  res.json(rows.map(safeApp));
});
app.get("/api/apps/:id", (req, res) => {
  const row = db.prepare("SELECT * FROM apps WHERE id=? AND status='approved'").get(Number(req.params.id));
  if (!row) return res.status(404).json({ error: "App not found." });
  res.json(safeApp(row));
});
app.get("/api/apps/:id/download", (req, res) => {
  const row = db.prepare("SELECT * FROM apps WHERE id=? AND status='approved'").get(Number(req.params.id));
  if (!row) return res.status(404).send("APK not found or not approved.");
  const filePath = path.join(ROOT, "uploads", path.basename(row.file_name));
  if (!fs.existsSync(filePath)) return res.status(404).send("APK file is unavailable.");
  res.download(filePath, `${row.package_name}-${row.version}.apk`);
});

app.get("/api/developer/apps", auth, (req, res) => {
  const rows = db.prepare("SELECT * FROM apps WHERE developer_id=? ORDER BY id DESC").all(req.user.id);
  res.json(rows.map(r => ({ ...safeApp(r), status: r.status })));
});
app.get("/api/admin/pending", auth, adminOnly, (_req, res) => {
  const rows = db.prepare(`SELECT apps.*, users.email AS developer_email FROM apps
    JOIN users ON users.id=apps.developer_id WHERE status='pending' ORDER BY apps.id`).all();
  res.json(rows.map(r => ({ ...safeApp(r), status: r.status, developerEmail: r.developer_email })));
});
app.post("/api/admin/apps/:id/decision", auth, adminOnly, (req, res) => {
  const decision = req.body.decision;
  if (!["approved", "rejected"].includes(decision)) return res.status(400).json({ error: "Invalid decision." });
  const row = db.prepare("SELECT * FROM apps WHERE id=? AND status='pending'").get(Number(req.params.id));
  if (!row) return res.status(404).json({ error: "Pending app not found." });
  db.prepare("UPDATE apps SET status=? WHERE id=?").run(decision, row.id);
  if (decision === "rejected") {
    const p = path.join(ROOT, "uploads", path.basename(row.file_name));
    if (fs.existsSync(p)) fs.unlinkSync(p);
  }
  res.json({ ok: true, status: decision });
});

app.get("/robots.txt", (_req, res) => res.type("text").send("User-agent: *\nAllow: /\nSitemap: " + (process.env.PUBLIC_BASE_URL || "https://sdapps.com") + "/sitemap.xml\n"));
app.get("/sitemap.xml", (_req, res) => {
  const base = (process.env.PUBLIC_BASE_URL || "https://sdapps.com").replace(/\/$/, "");
  const rows = db.prepare("SELECT id FROM apps WHERE status='approved'").all();
  res.type("application/xml").send(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${base}/</loc></url>${rows.map(r=>`<url><loc>${base}/app.html?id=${r.id}</loc></url>`).join("")}</urlset>`);
});

app.use((err, _req, res, _next) => {
  const status = err instanceof multer.MulterError ? 400 : 400;
  res.status(status).json({ error: err.message || "Request failed." });
});
app.listen(PORT, () => console.log(`SD APPS running on http://localhost:${PORT}`));
