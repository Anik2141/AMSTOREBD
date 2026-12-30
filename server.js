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

app.set("trust proxy", 1);
app.use(session({
  name: "amstore.sid",
  secret: process.env.SESSION_SECRET || "local-development-only-change-before-deploy-123456",
  resave: false,
  saveUninitialized: false,
  proxy: true,
  cookie: {
    path: "/",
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
  req.session.save(err => {
    if (err) return res.status(500).json({ error: "Session save failed" });
    res.status(201).json({ ok: true, user: customer });
  });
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
  req.session.save(err => {
    if (err) return res.status(500).json({ error: "Session save failed" });
    res.json({ ok: true, user: customer });
  });
});

app.post("/api/auth/logout", (req, res) => {
  req.session.customer = null;
  req.session.save(() => res.json({ ok: true }));
});

app.get("/api/auth/me", (req, res) => {
  res.json({ user: req.session.customer || null });
});

// Public Storefront Products
app.get("/api/products", (req, res) => {
  const q = String(req.query.q || "").trim().toLowerCase();
  const category = String(req.query.category || "").trim();

  const rows = db.prepare(
    "SELECT id,name,category,price,compare_price,stock,supplier,supplier_sku,description,images_json,variants_json FROM products WHERE active=1 ORDER BY id DESC"
  ).all();

  const products = rows
    .map(p => ({
      id: p.id,
      name: p.name,
      category: p.category,
      price: p.price,
      compare_price: p.compare_price,
      stock: p.stock,
      sold_out: Number(p.stock) <= 0,
      supplier: p.supplier,
      sku: p.supplier_sku,
      supplier_sku: p.supplier_sku,
      description: p.description,
      images: safeJson(p.images_json, []),
      variants: safeJson(p.variants_json, [])
    }))
    .filter(p => {
      const catOk = !category || category === "All" || p.category === category;
      const qOk =
        !q ||
        p.name.toLowerCase().includes(q) ||
        p.description.toLowerCase().includes(q) ||
        p.sku.toLowerCase().includes(q) ||
        p.category.toLowerCase().includes(q);
      return catOk && qOk;
    });

  res.json({ products });
});

// bKash Advance Delivery Redirect Step
app.post("/api/checkout/bkash/start", customerAuth, (req, res) => {
  const zone = req.body?.delivery_zone === "outside" ? "outside" : "inside";
  const shipping = zone === "outside" ? 120 : 70;

  res.json({
    mode: "advance_redirect",
    receiver: BKASH_RECEIVER,
    delivery_zone: zone,
    advance_amount: shipping,
    redirect_url: "https://www.bkash.com/",
    note: `ঢাকার ভেতরে ৳70 / বাইরে ৳120 ডেলিভারি চার্জ ${BKASH_RECEIVER}-এ পাঠিয়ে TrxID দিন।`
  });
});

// Protected Customer Order Route
app.post("/api/orders", customerAuth, (req, res) => {
  const body = req.body || {};
  const customer = req.session.customer;
  const customerName = body.customer_name || body.name || customer.name;
  const phone = body.phone || customer.phone;
  const address = body.address;
  const zone = body.delivery_zone === "outside" ? "outside" : "inside";
  const shipping = zone === "outside" ? 120 : 70;

  let rawItems = Array.isArray(body.items) ? body.items : [];
  if (!rawItems.length && body.product_id) {
    rawItems = [{
      id: body.product_id,
      qty: body.qty || 1,
      variant: body.variant || ""
    }];
  }

  if (!customerName || !phone || !address || !rawItems.length) {
    return res.status(400).json({ error: "Please complete all order fields." });
  }

  const rawMethod = String(body.payment_method || "bkash_advance").toLowerCase();
  const paymentMethod = rawMethod === "cod" ? "COD" : "BKASH_ADVANCE";
  const bkashSender = String(body.bkash_sender || "").trim().slice(0, 30);
  const bkashTrxId = String(body.bkash_trx_id || body.trx_id || "").trim().slice(0, 40);

  if (paymentMethod === "BKASH_ADVANCE" && !bkashTrxId) {
    return res.status(400).json({
      error: `ডেলিভারি চার্জ (৳${shipping}) ${BKASH_RECEIVER}-এ পাঠিয়ে bKash TrxID দাও।`
    });
  }

  const valid = [];
  for (const item of rawItems) {
    const p = db.prepare("SELECT id,name,price,stock FROM products WHERE id=? AND active=1").get(Number(item.id));
    const qty = Number(item.qty);
    if (!p || !Number.isInteger(qty) || qty < 1 || qty > 20) {
      return res.status(400).json({ error: "Invalid product or quantity." });
    }
    if (p.stock < qty) {
      return res.status(400).json({ error: `${p.name} is sold out / out of stock.` });
    }
    const variant = String(item.variant || body.variant || "").slice(0, 80);
    valid.push({ ...p, qty, variant });
  }

  const subtotal = valid.reduce((s, p) => s + p.price * p.qty, 0);
  const total = subtotal + shipping;
  const advancePaid = paymentMethod === "BKASH_ADVANCE" ? shipping : 0;
  const codDue = Math.max(0, total - advancePaid);
  const paymentStatus = paymentMethod === "BKASH_ADVANCE" ? "advance_pending_verify" : "cod_due";

  const create = db.transaction(() => {
    const info = db.prepare(
      `INSERT INTO orders(
        customer_id,customer_name,phone,address,delivery_zone,shipping,
        payment_method,payment_status,bkash_receiver,bkash_sender,bkash_trx_id,advance_paid,total
      ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`
    ).run(
      customer.id,
      String(customerName).slice(0, 100),
      String(phone).slice(0, 30),
      String(address).slice(0, 500),
      zone,
      shipping,
      paymentMethod,
      paymentStatus,
      BKASH_RECEIVER,
      bkashSender,
      bkashTrxId,
      advancePaid,
      total
    );
    const orderId = info.lastInsertRowid;
    const add = db.prepare(
      "INSERT INTO order_items(order_id,product_id,product_name,variant,qty,unit_price) VALUES(?,?,?,?,?,?)"
    );
    const decStock = db.prepare(
      "UPDATE products SET stock = MAX(0, stock - ?) WHERE id = ?"
    );
    for (const p of valid) {
      add.run(orderId, p.id, p.name, p.variant, p.qty, p.price);
      decStock.run(p.qty, p.id);
    }
    return orderId;
  });

  const orderId = create();
  res.status(201).json({
    id: orderId,
    orderId,
    subtotal,
    shipping,
    advancePaid,
    codDue,
    total,
    bkashReceiver: BKASH_RECEIVER,
    paymentMethod,
    paymentStatus,
    message: paymentMethod === "BKASH_ADVANCE"
      ? "Order saved. Advance bKash TrxID verification pending."
      : "COD order saved."
  });
});

// Admin Routes
app.post("/api/admin/login", async (req, res) => {
  try {
    const username = String(req.body?.username || "").trim();
    const password = String(req.body?.password || "");
    if (!username || !password) {
      return res.status(400).json({ error: "Username and password required." });
    }

    const u = db.prepare("SELECT * FROM users WHERE username=?").get(username);
    if (!u || !(await bcrypt.compare(password, u.password_hash))) {
      return res.status(401).json({ error: "Invalid login." });
    }

    req.session.user = { id: u.id, username: u.username };
    req.session.save(saveErr => {
      if (saveErr) return res.status(500).json({ error: "Session save failed" });
      res.json({ ok: true, username: u.username });
    });
  } catch (e) {
    console.error("Admin login error:", e);
    res.status(500).json({ error: "Server login error" });
  }
});

app.post("/api/admin/logout", (req, res) => {
  req.session.user = null;
  req.session.save(() => res.json({ ok: true }));
});

app.get("/api/admin/me", auth, (req, res) => res.json(req.session.user));

app.get("/api/admin/orders", auth, (req, res) => {
  const orders = db.prepare("SELECT * FROM orders ORDER BY id DESC LIMIT 200").all();
  const get = db.prepare("SELECT product_name,variant,qty,unit_price FROM order_items WHERE order_id=?");
  res.json(orders.map(o => {
    const items = get.all(o.id);
    const variantSummary = items.map(i => i.variant).filter(Boolean).join(", ");
    return { ...o, items, variant: variantSummary };
  }));
});

app.get("/api/admin/supplier-export.csv", auth, (req, res) => {
  const rows = db.prepare(`
    SELECT o.id,o.customer_name,o.phone,o.address,oi.product_name,oi.variant,oi.qty
    FROM orders o JOIN order_items oi ON oi.order_id=o.id
    WHERE o.status IN ('new','Pending','Confirmed','Packed','supplier_ordered') ORDER BY o.id ASC
  `).all();
  const cell = v => '"' + String(v ?? '').replace(/"/g, '""') + '"';
  const lines = [['Store Order ID', 'Customer Name', 'Phone', 'Delivery Address', 'Product', 'Variant', 'Quantity'].map(cell).join(',')];
  for (const r of rows) {
    lines.push([r.id, r.customer_name, r.phone, r.address, r.product_name, r.variant, r.qty].map(cell).join(','));
  }
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="am-store-shopbase-bd-orders.csv"');
  res.send('\uFEFF' + lines.join('\r\n'));
});

app.patch("/api/admin/orders/:id", auth, (req, res) => {
  const allowed = ["new", "Pending", "Confirmed", "Packed", "Shipped", "Delivered", "Cancelled", "supplier_ordered", "shipped", "delivered", "cancelled"];
  const status = req.body.status;
  if (!allowed.includes(status)) return res.status(400).json({ error: "Invalid status" });
  const info = db.prepare("UPDATE orders SET status=? WHERE id=?").run(status, Number(req.params.id));
  res.json({ ok: info.changes > 0 });
});

// Admin: Full Product Upload History (active + sold_out + archived)
app.get("/api/admin/products", auth, (req, res) => {
  const rows = db.prepare(`
    SELECT id,name,category,price,compare_price,stock,supplier,supplier_sku,description,images_json,variants_json,active
    FROM products
    ORDER BY id DESC
  `).all();

  const products = rows.map(p => ({
    id: p.id,
    name: p.name,
    category: p.category,
    price: p.price,
    compare_price: p.compare_price,
    stock: p.stock,
    sold_out: Number(p.stock) <= 0,
    supplier: p.supplier,
    sku: p.supplier_sku,
    supplier_sku: p.supplier_sku,
    description: p.description,
    images: safeJson(p.images_json, []),
    variants: safeJson(p.variants_json, []),
    active: p.active,
    status: p.active === 1 && p.stock > 0 ? "active" : (p.active === 1 ? "sold_out" : "archived")
  }));

  res.json({ products });
});

app.post("/api/admin/products", auth, (req, res) => {
  const body = req.body || {};
  const name = String(body.name || "").trim();
  const category = String(body.category || "Fashion").trim();
  const price = Number(body.price);
  const comparePrice = Math.max(0, Number(body.compare_price || 0) || 0);
  const stock = Math.max(0, Number(body.stock ?? 50) || 0);
  const supplier = String(body.supplier || "ShopBase BD").trim();
  const sku = String(body.sku || body.supplierSku || body.supplier_sku || "").trim();
  const description = String(body.description || "").trim();

  const images = normalizeStringArray(body.images);
  const variants = normalizeStringArray(body.variants);

  if (!name || !category || !Number.isFinite(price) || price < 1) {
    return res.status(400).json({ error: "Name, category and valid price required" });
  }

  const r = db.prepare(
    `INSERT INTO products(name,category,price,compare_price,stock,supplier,supplier_sku,description,images_json,variants_json)
     VALUES(?,?,?,?,?,?,?,?,?,?)`
  ).run(
    name,
    category,
    Math.round(price),
    Math.round(comparePrice),
    Math.round(stock),
    supplier,
    sku,
    description,
    JSON.stringify(images),
    JSON.stringify(variants)
  );
  res.status(201).json({ id: r.lastInsertRowid });
});

// Admin: Edit / Sell Off (stock=0) / Restock / Archive
app.patch("/api/admin/products/:id", auth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: "Invalid product id" });

  const existing = db.prepare("SELECT * FROM products WHERE id=?").get(id);
  if (!existing) return res.status(404).json({ error: "Product not found" });

  const body = req.body || {};
  const name = body.name !== undefined ? String(body.name).trim() || existing.name : existing.name;
  const category = body.category !== undefined ? String(body.category).trim() || existing.category : existing.category;
  const price = body.price !== undefined && Number.isFinite(Number(body.price))
    ? Math.max(1, Math.round(Number(body.price)))
    : existing.price;
  const comparePrice = body.compare_price !== undefined && Number.isFinite(Number(body.compare_price))
    ? Math.max(0, Math.round(Number(body.compare_price)))
    : existing.compare_price;
  const stock = body.stock !== undefined && Number.isFinite(Number(body.stock))
    ? Math.max(0, Math.round(Number(body.stock)))
    : existing.stock;
  const description = body.description !== undefined ? String(body.description).trim() : existing.description;
  const active = body.active !== undefined ? (Number(body.active) ? 1 : 0) : existing.active;
  const variants = body.variants !== undefined
    ? JSON.stringify(normalizeStringArray(body.variants))
    : existing.variants_json;

  db.prepare(`
    UPDATE products
    SET name=?, category=?, price=?, compare_price=?, stock=?, description=?, variants_json=?, active=?
    WHERE id=?
  `).run(name, category, price, comparePrice, stock, description, variants, active, id);

  res.json({ ok: true, id, stock, active });
});

app.delete("/api/admin/products/:id", auth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: "Invalid product id" });
  db.prepare("UPDATE products SET active=0 WHERE id=?").run(id);
  res.json({ ok: true });
});

app.get("/api/health", (req, res) => res.json({ ok: true, service: "AM STORE API" }));

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`AM STORE running on http://localhost:${port}`));
