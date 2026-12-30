const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const Database = require("better-sqlite3");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
require("dotenv").config();

const app = express();
if (process.env.NODE_ENV === "production") {
  if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
    throw new Error("Production requires SESSION_SECRET with at least 32 characters.");
  }
  if (!process.env.ADMIN_USER || !process.env.ADMIN_PASSWORD) {
    throw new Error("Production requires ADMIN_USER and ADMIN_PASSWORD.");
  }
}

const BKASH_RECEIVER = "01729562141";

const db = new Database(process.env.DB_FILE || "amstore.sqlite");
db.pragma("journal_mode = WAL");

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "25mb" }));
app.use(express.urlencoded({ extended: true, limit: "25mb" }));
app.use(express.static(path.join(__dirname, "public")));

if (process.env.NODE_ENV === "production") app.set("trust proxy", 1);
app.use(session({
  name: "amstore.sid",
  secret: process.env.SESSION_SECRET || "local-development-only-change-before-deploy-123456",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));

app.use("/api/", rateLimit({ windowMs: 15 * 60 * 1000, limit: 150 }));

db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS customers(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  phone TEXT UNIQUE NOT NULL,
  email TEXT,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS otp_verifications(
  id INTEGER PRIMARY KEY,
  target TEXT NOT NULL,
  channel TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS products(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  price INTEGER NOT NULL,
  compare_price INTEGER NOT NULL DEFAULT 0,
  stock INTEGER NOT NULL DEFAULT 50,
  supplier TEXT NOT NULL DEFAULT 'ShopBase BD',
  supplier_sku TEXT DEFAULT '',
  description TEXT DEFAULT '',
  images_json TEXT NOT NULL DEFAULT '[]',
  variants_json TEXT NOT NULL DEFAULT '[]',
  active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY,
  customer_id INTEGER,
  customer_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  address TEXT NOT NULL,
  delivery_zone TEXT NOT NULL DEFAULT 'inside',
  shipping INTEGER NOT NULL DEFAULT 70,
  payment_method TEXT NOT NULL,
  payment_status TEXT NOT NULL DEFAULT 'cod_due',
  bkash_receiver TEXT DEFAULT '01729562141',
  bkash_sender TEXT DEFAULT '',
  bkash_trx_id TEXT DEFAULT '',
  advance_paid INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'new',
  total INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS order_items(
  id INTEGER PRIMARY KEY,
  order_id INTEGER NOT NULL,
  product_id INTEGER NOT NULL,
  product_name TEXT NOT NULL,
  variant TEXT DEFAULT '',
  qty INTEGER NOT NULL,
  unit_price INTEGER NOT NULL,
  FOREIGN KEY(order_id) REFERENCES orders(id)
);
`);

function safeJson(raw, fallback) {
  try {
    const parsed = JSON.parse(raw || "");
    return Array.isArray(fallback) ? (Array.isArray(parsed) ? parsed : fallback) : parsed;
  } catch {
    return fallback;
  }
}

function ensureColumn(table, col, def) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
  if (!cols.includes(col)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${def}`);
  }
}

ensureColumn("products", "compare_price", "INTEGER NOT NULL DEFAULT 0");
ensureColumn("products", "stock", "INTEGER NOT NULL DEFAULT 50");
ensureColumn("products", "images_json", "TEXT NOT NULL DEFAULT '[]'");
ensureColumn("products", "variants_json", "TEXT NOT NULL DEFAULT '[]'");
ensureColumn("orders", "customer_id", "INTEGER");
ensureColumn("orders", "delivery_zone", "TEXT NOT NULL DEFAULT 'inside'");
ensureColumn("orders", "shipping", "INTEGER NOT NULL DEFAULT 70");
ensureColumn("orders", "bkash_receiver", "TEXT DEFAULT '01729562141'");
ensureColumn("orders", "bkash_sender", "TEXT DEFAULT ''");
ensureColumn("orders", "bkash_trx_id", "TEXT DEFAULT ''");
ensureColumn("orders", "advance_paid", "INTEGER NOT NULL DEFAULT 0");
ensureColumn("order_items", "variant", "TEXT DEFAULT ''");

function normalizeStringArray(val) {
  if (Array.isArray(val)) {
    return val.map(v => String(v || "").trim()).filter(Boolean).slice(0, 25);
  }
  if (typeof val === "string") {
    return val.split(/[\n,]+/).map(v => v.trim()).filter(Boolean).slice(0, 25);
  }
  return [];
}

function hashOtp(code) {
  return crypto.createHash("sha256").update(String(code)).digest("hex");
}

function normalizePhone(raw) {
  return String(raw || "").trim().replace(/\s+/g, "");
}

function normalizeEmail(raw) {
  return String(raw || "").trim().toLowerCase();
}

const adminUser = process.env.ADMIN_USER || "admin";
const adminPass = process.env.ADMIN_PASSWORD;
if (adminUser && adminPass) {
  const existingAdmin = db.prepare("SELECT id FROM users WHERE username=?").get(adminUser);
  const hash = bcrypt.hashSync(adminPass, 12);
  if (!existingAdmin) {
    db.prepare("INSERT INTO users(username,password_hash) VALUES(?,?)").run(adminUser, hash);
  } else if (process.env.SYNC_ADMIN_PASSWORD === "true") {
    db.prepare("UPDATE users SET password_hash=? WHERE id=?").run(hash, existingAdmin.id);
  }
}

const auth = (req, res, next) =>
  req.session.user ? next() : res.status(401).json({ error: "Admin login required" });

const customerAuth = (req, res, next) =>
  req.session.customer ? next() : res.status(401).json({ error: "Order দিতে আগে Login বা Register করো।" });

// Customer Auth Routes (OTP Register + Email/Phone Login)
app.post("/api/auth/request-otp", async (req, res) => {
  const name = String(req.body?.name || "").trim();
  const phone = normalizePhone(req.body?.phone);
  const email = normalizeEmail(req.body?.email);
  const password = String(req.body?.password || "");
  const channel = email ? "email" : "phone";
  const target = email || phone;

  if (!name || !target || password.length < 6) {
    return res.status(400).json({ error: "Name, Mobile/Email এবং অন্তত ৬ অক্ষরের password দাও।" });
  }

  const existing = db.prepare(
    `SELECT id FROM customers
     WHERE phone = ?
     OR (email IS NOT NULL AND email != '' AND lower(email) = ?)`
  ).get(phone || "__NONE__", email || "__NONE__");

  if (existing) {
    return res.status(409).json({ error: "এই ফোন নম্বর বা ইমেইল দিয়ে আগেই অ্যাকাউন্ট আছে।" });
  }

  const code = String(crypto.randomInt(100000, 999999));
  const expiresAt = Date.now() + 5 * 60 * 1000;
  const payload = JSON.stringify({
    name: name.slice(0, 100),
    phone: phone || target,
    email: email || null,
    passwordHash: await bcrypt.hash(password, 10)
  });

  db.prepare(
    "INSERT INTO otp_verifications(target,channel,code_hash,payload_json,expires_at) VALUES(?,?,?,?,?)"
  ).run(target.toLowerCase(), channel, hashOtp(code), payload, expiresAt);

  let mailSent = false;
  if (channel === "email" && process.env.RESEND_API_KEY) {
    try {
      const r = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${process.env.RESEND_API_KEY}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          from: process.env.MAIL_FROM || "AMSTOREBD <onboarding@resend.dev>",
          to: [email],
          subject: "AMSTOREBD Verification Code",
          html: `<p>আপনার ৬ ডিজিটের OTP কোড: <b>${code}</b></p><p>এটি ৫ মিনিট পর্যন্ত কার্যকর থাকবে।</p>`
        })
      });
      mailSent = r.ok;
    } catch (err) {
      console.error("OTP mail error:", err.message);
    }
  }

  const response = {
    ok: true,
    message: mailSent
      ? `${target}-এ ৬ ডিজিটের verification code পাঠানো হয়েছে।`
      : `${target}-এর জন্য OTP তৈরি হয়েছে (mail gateway কনফিগার না থাকলে inbox-এ যাবে না)।`
  };
  if (process.env.NODE_ENV !== "production" || !mailSent) {
    response.dev_otp = code;
  }
  res.json(response);
});

app.post("/api/auth/register", (req, res) => {
  const code = String(req.body?.code || "").trim();
  const rawTarget = req.body?.target || req.body?.email || req.body?.phone || "";
  const target = String(rawTarget).trim().toLowerCase();

  if (!target || !code) {
    return res.status(400).json({ error: "Verification code দাও।" });
  }

  const row = db.prepare(
    "SELECT * FROM otp_verifications WHERE target=? AND verified=0 ORDER BY id DESC LIMIT 1"
  ).get(target);

  if (!row || Date.now() > row.expires_at || row.code_hash !== hashOtp(code)) {
    return res.status(400).json({ error: "Verification code ভুল বা মেয়াদ শেষ হয়ে গেছে।" });
  }

  const data = JSON.parse(row.payload_json);
  const existing = db.prepare(
    `SELECT id FROM customers
     WHERE phone = ?
     OR (email IS NOT NULL AND email != '' AND lower(email) = ?)`
  ).get(data.phone || "__NONE__", data.email || "__NONE__");

  if (existing) {
    return res.status(409).json({ error: "এই ফোন নম্বর বা ইমেইল দিয়ে আগেই অ্যাকাউন্ট আছে।" });
  }

  const info = db.prepare(
    "INSERT INTO customers(name,phone,email,password_hash) VALUES(?,?,?,?)"
  ).run(data.name, data.phone, data.email, data.passwordHash);

  db.prepare("UPDATE otp_verifications SET verified=1 WHERE id=?").run(row.id);

  const customer = { id: info.lastInsertRowid, name: data.name, phone: data.phone, email: data.email };
  req.session.customer = customer;
  res.status(201).json({ ok: true, user: customer });
});

app.post("/api/auth/login", async (req, res) => {
  const identifier = String(
    req.body?.identifier || req.body?.phone || req.body?.email || ""
  ).trim().toLowerCase();
  const password = String(req.body?.password || "");

  if (!identifier || !password) {
    return res.status(400).json({ error: "ইমেইল/ফোন নম্বর এবং পাসওয়ার্ড দাও।" });
  }

  const row = db.prepare(
    "SELECT id,name,phone,email,password_hash FROM customers WHERE lower(phone)=? OR lower(email)=?"
  ).get(identifier, identifier);

  if (!row || !await bcrypt.compare(password, row.password_hash)) {
    return res.status(401).json({ error: "ইমেইল/ফোন নম্বর বা পাসওয়ার্ড সঠিক নয়।" });
  }

  const customer = { id: row.id, name: row.name, phone: row.phone, email: row.email };
  req.session.customer = customer;
