const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const { Pool } = require("pg");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");
require("dotenv").config();

const app = express();
if (process.env.NODE_ENV === "production") {
  if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
    throw new Error("Production requires SESSION_SECRET with at least 32 characters.");
  }
  if (!process.env.ADMIN_USER || !process.env.ADMIN_PASSWORD) {
    throw new Error("Production requires ADMIN_USER and ADMIN_PASSWORD.");
  }
  if (!process.env.DATABASE_URL) {
    throw new Error("Production requires DATABASE_URL (Neon PostgreSQL connection string).");
  }
}

const BKASH_RECEIVER = "01729562141";
const PUBLIC_DIR = path.join(__dirname, "public");

const db = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes("localhost")
    ? { rejectUnauthorized: false }
    : false
});

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "25mb" }));
app.use(express.urlencoded({ extended: true, limit: "25mb" }));
app.use(express.static(PUBLIC_DIR, { extensions: ["html"] }));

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

app.use("/api/", rateLimit({ windowMs: 15 * 60 * 1000, limit: 200 }));

const DEFAULT_GROUPS = [
  ["mens_winter", "সলিড হুডি", 1],
  ["mens_winter", "কনট্রাস্ট হুডি", 2],
  ["mens_winter", "প্যাডিং জ্যাকেট", 3],
  ["mens_winter", "ভার্সিটি জ্যাকেট", 4],
  ["mens_winter", "ভেস্ট জ্যাকেট", 5],
  ["mens_winter", "জেন্টস সুইটশার্ট", 6],
  ["mens_winter", "জেন্টস সুয়েটার", 7],
  ["mens_winter", "ফুল স্লিভ টিশার্ট", 8],
  ["mens_winter", "ডেনিম শার্ট", 9],
  ["mens_winter", "ডেনিম জ্যাকেট", 10],
  ["mens_winter", "জেন্টস শ্যাকেট", 11],
  ["mens_winter", "হুডি সেট", 12],
  ["mens_winter", "ফুল স্লিভ সেট", 13],
  ["mens_winter", "ডেনিম প্যান্ট", 14],
  ["mens_winter", "জগার্স", 15],
  ["mens_winter", "প্যান্ট+ট্রাউজার", 16],
  ["womens_winter", "লেডিস হুডি", 1],
  ["womens_winter", "ভার্সিটি জ্যাকেট", 2],
  ["womens_winter", "লেডিস জ্যাকেট", 3],
  ["womens_winter", "ডেনিম জ্যাকেট", 4],
  ["womens_winter", "লেডিস ওভারকোট", 5],
  ["womens_winter", "লেডিস সুয়েটার", 6],
  ["womens_winter", "সুয়েটশার্ট", 7],
  ["womens_winter", "লেডিস শাল", 8]
];

async function initDb() {
  await db.query(`
    CREATE TABLE IF NOT EXISTS users(
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS customers(
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      phone TEXT UNIQUE NOT NULL,
      email TEXT,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS otp_verifications(
      id SERIAL PRIMARY KEY,
      target TEXT NOT NULL,
      channel TEXT NOT NULL,
      code_hash TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      expires_at BIGINT NOT NULL,
      verified INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS category_groups(
      id SERIAL PRIMARY KEY,
      section_key TEXT NOT NULL,
      name TEXT NOT NULL,
      sort_order INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE UNIQUE INDEX IF NOT EXISTS uq_category_groups_section_name
    ON category_groups (section_key, LOWER(name));
    CREATE TABLE IF NOT EXISTS products(
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      category TEXT NOT NULL,
      sub_category TEXT DEFAULT '',
      cost_price INTEGER NOT NULL DEFAULT 0,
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
    ALTER TABLE products ADD COLUMN IF NOT EXISTS sub_category TEXT DEFAULT '';
    ALTER TABLE products ADD COLUMN IF NOT EXISTS cost_price INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE IF NOT EXISTS orders(
      id SERIAL PRIMARY KEY,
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
      stock_restored INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'new',
      total INTEGER NOT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    ALTER TABLE orders ADD COLUMN IF NOT EXISTS stock_restored INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE IF NOT EXISTS order_items(
      id SERIAL PRIMARY KEY,
      order_id INTEGER NOT NULL REFERENCES orders(id),
      product_id INTEGER NOT NULL,
      product_name TEXT NOT NULL,
      variant TEXT DEFAULT '',
      qty INTEGER NOT NULL,
      unit_price INTEGER NOT NULL
    );
  `);

  for (const [sectionKey, name, sortOrder] of DEFAULT_GROUPS) {
    await db.query(
      `INSERT INTO category_groups (section_key, name, sort_order)
       VALUES ($1, $2, $3)
       ON CONFLICT (section_key, LOWER(name)) DO NOTHING`,
      [sectionKey, name, sortOrder]
    );
  }

  const adminUser = process.env.ADMIN_USER || "admin";
  const adminPass = process.env.ADMIN_PASSWORD;
  if (adminUser && adminPass) {
    const existingRes = await db.query("SELECT id FROM users WHERE username=$1", [adminUser]);
    const existingAdmin = existingRes.rows[0];
    const hash = bcrypt.hashSync(adminPass, 12);
    if (!existingAdmin) {
      await db.query("INSERT INTO users(username,password_hash) VALUES($1,$2)", [adminUser, hash]);
    } else if (process.env.SYNC_ADMIN_PASSWORD === "true") {
      await db.query("UPDATE users SET password_hash=$1 WHERE id=$2", [hash, existingAdmin.id]);
    }
  }
}

function safeJson(raw, fallback) {
  try {
    const parsed = JSON.parse(raw || "");
    return Array.isArray(fallback) ? (Array.isArray(parsed) ? parsed : fallback) : parsed;
  } catch {
    return fallback;
  }
}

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

const auth = (req, res, next) =>
  req.session.user ? next() : res.status(401).json({ error: "Admin login required" });

const customerAuth = (req, res, next) =>
  req.session.customer ? next() : res.status(401).json({ error: "Order দিতে আগে Login বা Register করো।" });

// Customer Auth Routes (OTP Register + Email/Phone Login)
app.post("/api/auth/request-otp", async (req, res) => {
  try {
    const name = String(req.body?.name || "").trim();
    const phone = normalizePhone(req.body?.phone);
    const email = normalizeEmail(req.body?.email);
    const password = String(req.body?.password || "");
    const channel = email ? "email" : "phone";
    const target = email || phone;

    if (!name || !target || password.length < 6) {
      return res.status(400).json({ error: "Name, Mobile/Email এবং অন্তত ৬ অক্ষরের password দাও।" });
    }

    const existingRes = await db.query(
      `SELECT id FROM customers
       WHERE phone = $1
       OR (email IS NOT NULL AND email != '' AND lower(email) = $2)`,
      [phone || "__NONE__", email || "__NONE__"]
    );
    if (existingRes.rows[0]) {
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

    await db.query("DELETE FROM otp_verifications WHERE target=$1 AND verified=0", [target.toLowerCase()]);
    await db.query(
      "INSERT INTO otp_verifications(target,channel,code_hash,payload_json,expires_at) VALUES($1,$2,$3,$4,$5)",
      [target.toLowerCase(), channel, hashOtp(code), payload, expiresAt]
    );

          let mailSent = false;
    let mailError = "";
    if (channel === "email" && process.env.RESEND_API_KEY) {
      try {
        const r = await fetch("https://api.resend.com/emails", {
          method: "POST",
          headers: {
            "Authorization": `Bearer ${process.env.RESEND_API_KEY}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            from: process.env.MAIL_FROM || "onboarding@resend.dev",
            to: [email],
            subject: "AMSTOREBD Verification Code",
            html: `<p>আপনার ৬ ডিজিটের OTP কোড: <b>${code}</b></p><p>এটি ৫ মিনিট পর্যন্ত কার্যকর থাকবে।</p>`
          })
        });
        const rawBody = await r.text();
        mailSent = r.ok;
        if (!r.ok) {
          mailError = rawBody;
          console.error("Resend API failed:", r.status, rawBody);
        }
      } catch (err) {
        mailError = err.message;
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
      if (mailError) response.mail_error = mailError;
    }

    if (process.env.NODE_ENV !== "production" || !mailSent) {
      response.dev_otp = code;
    }
    res.json(response);
  } catch (e) {
    console.error("request-otp error:", e);
    res.status(500).json({ error: "Server error" });
  }
});

app.post("/api/auth/register", async (req, res) => {
  try {
    const code = String(req.body?.code || "").trim();
    const rawTarget = req.body?.target || req.body?.email || req.body?.phone || "";
    const target = String(rawTarget).trim().toLowerCase();

    if (!target || !code) {
      return res.status(400).json({ error: "Verification code দাও।" });
    }

    const rowRes = await db.query(
      "SELECT * FROM otp_verifications WHERE target=$1 AND verified=0 ORDER BY id DESC LIMIT 1",
      [target]
    );
    const row = rowRes.rows[0];

    if (!row || Date.now() > Number(row.expires_at) || row.code_hash !== hashOtp(code)) {
      return res.status(400).json({ error: "Verification code ভুল বা মেয়াদ শেষ হয়ে গেছে।" });
    }

    const data = JSON.parse(row.payload_json);
    const existingRes = await db.query(
      `SELECT id FROM customers
       WHERE phone = $1
       OR (email IS NOT NULL AND email != '' AND lower(email) = $2)`,
      [data.phone || "__NONE__", data.email || "__NONE__"]
    );
    if (existingRes.rows[0]) {
      return res.status(409).json({ error: "এই ফোন নম্বর বা ইমেইল দিয়ে আগেই অ্যাকাউন্ট আছে।" });
    }

    const infoRes = await db.query(
      "INSERT INTO customers(name,phone,email,password_hash) VALUES($1,$2,$3,$4) RETURNING id",
      [data.name, data.phone, data.email, data.passwordHash]
    );

    await db.query("UPDATE otp_verifications SET verified=1 WHERE id=$1", [row.id]);

    const customer = { id: infoRes.rows[0].id, name: data.name, phone: data.phone, email: data.email };
    req.session.customer = customer;
    req.session.save(err => {
      if (err) return res.status(500).json({ error: "Session save failed" });
      res.status(201).json({ ok: true, user: customer });
    });
  } catch (e) {
    console.error("register error:", e);
    res.status(500).json({ error: "Server error" });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const identifier = String(
      req.body?.identifier || req.body?.phone || req.body?.email || ""
    ).trim().toLowerCase();
    const password = String(req.body?.password || "");

    if (!identifier || !password) {
      return res.status(400).json({ error: "ইমেইল/ফোন নম্বর এবং পাসওয়ার্ড দাও।" });
    }

    const rowRes = await db.query(
      "SELECT id,name,phone,email,password_hash FROM customers WHERE lower(phone)=$1 OR lower(email)=$1",
      [identifier]
    );
    const row = rowRes.rows[0];

    if (!row || !(await bcrypt.compare(password, row.password_hash))) {
      return res.status(401).json({ error: "ইমেইল/ফোন নম্বর বা পাসওয়ার্ড সঠিক নয়।" });
    }

    const customer = { id: row.id, name: row.name, phone: row.phone, email: row.email };
    req.session.customer = customer;
    req.session.save(err => {
      if (err) return res.status(500).json({ error: "Session save failed" });
      res.json({ ok: true, user: customer });
    });
  } catch (e) {
    console.error("auth login error:", e);
    res.status(500).json({ error: "Server error" });
  }
});

app.post("/api/auth/logout", (req, res) => {
  req.session.customer = null;
  req.session.save(() => res.json({ ok: true }));
});

app.get("/api/auth/me", (req, res) => {
  res.json({ user: req.session.customer || null });
});

// Public Storefront Groups (Add/Rename/Delete via /api/admin/groups)
app.get("/api/groups", async (req, res) => {
  try {
    const section = String(req.query.section || "").trim();
    const rowsRes = section
      ? await db.query(
          `SELECT id, section_key, name, sort_order
           FROM category_groups
           WHERE section_key = $1
           ORDER BY sort_order ASC, id ASC`,
          [section]
        )
      : await db.query(
          `SELECT id, section_key, name, sort_order
           FROM category_groups
           ORDER BY section_key ASC, sort_order ASC, id ASC`
        );
    res.json({ groups: rowsRes.rows });
  } catch (e) {
    console.error("GET /api/groups error:", e);
    res.status(500).json({ error: "Failed to load groups" });
  }
});

// Public Storefront Products
app.get("/api/products", async (req, res) => {
  try {
    const q = String(req.query.q || "").trim().toLowerCase();
    const category = String(req.query.category || "").trim();
    const subCategory = String(req.query.sub_category || "").trim().toLowerCase();

    const rowsRes = await db.query(
      "SELECT id,name,category,sub_category,price,compare_price,stock,supplier,supplier_sku,description,images_json,variants_json FROM products WHERE active=1 ORDER BY id DESC"
    );

    const products = rowsRes.rows
      .map(p => ({
        id: p.id,
        name: p.name,
        category: p.category,
        sub_category: p.sub_category || "",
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
        const subOk = !subCategory || String(p.sub_category || "").toLowerCase() === subCategory;
        const qOk =
          !q ||
          p.name.toLowerCase().includes(q) ||
          p.description.toLowerCase().includes(q) ||
          p.sku.toLowerCase().includes(q) ||
          p.category.toLowerCase().includes(q) ||
          String(p.sub_category || "").toLowerCase().includes(q);
        return catOk && subOk && qOk;
      });

    res.json({ products });
  } catch (e) {
    console.error("GET /api/products error:", e);
    res.status(500).json({ error: "Failed to load products" });
  }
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
app.post("/api/orders", customerAuth, async (req, res) => {
  const client = await db.connect();
  try {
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
      const pRes = await client.query("SELECT id,name,price,stock FROM products WHERE id=$1 AND active=1", [Number(item.id)]);
      const p = pRes.rows[0];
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

    await client.query("BEGIN");
    const infoRes = await client.query(
      `INSERT INTO orders(
        customer_id,customer_name,phone,address,delivery_zone,shipping,
        payment_method,payment_status,bkash_receiver,bkash_sender,bkash_trx_id,advance_paid,total
      ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
      [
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
      ]
    );
    const orderId = infoRes.rows[0].id;

    for (const p of valid) {
      await client.query(
        "INSERT INTO order_items(order_id,product_id,product_name,variant,qty,unit_price) VALUES($1,$2,$3,$4,$5,$6)",
        [orderId, p.id, p.name, p.variant, p.qty, p.price]
      );
      await client.query(
        "UPDATE products SET stock = GREATEST(0, stock - $1) WHERE id = $2",
        [p.qty, p.id]
      );
    }
    await client.query("COMMIT");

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
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("POST /api/orders error:", e);
    res.status(500).json({ error: "Failed to save order" });
  } finally {
    client.release();
  }
});

// Admin Routes
app.post("/api/admin/login", async (req, res) => {
  try {
    const username = String(req.body?.username || "").trim();
    const password = String(req.body?.password || "");
    if (!username || !password) {
      return res.status(400).json({ error: "Username and password required." });
    }

    const uRes = await db.query("SELECT * FROM users WHERE username=$1", [username]);
    const u = uRes.rows[0];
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

// Homepage Admin Session Indicator (no 401 when logged out)
app.get("/api/admin/session", (req, res) => {
  const user = req.session && req.session.user ? req.session.user : null;
  res.json({
    authenticated: Boolean(user),
    user
  });
});

// Admin Group Management (Add / Rename / Delete)
app.post("/api/admin/groups", auth, async (req, res) => {
  try {
    const sectionKey = String(req.body?.section_key || "").trim();
    const name = String(req.body?.name || "").trim();
    const sortOrder = Number.isFinite(Number(req.body?.sort_order))
      ? Math.round(Number(req.body.sort_order))
      : 999;

    if (!sectionKey || !name) {
      return res.status(400).json({ error: "section_key and name are required" });
    }

    const { rows } = await db.query(
      `INSERT INTO category_groups (section_key, name, sort_order)
       VALUES ($1, $2, $3)
       ON CONFLICT (section_key, LOWER(name))
       DO UPDATE SET sort_order = EXCLUDED.sort_order
       RETURNING id, section_key, name, sort_order`,
      [sectionKey, name, sortOrder]
    );
    res.status(201).json({ group: rows[0] });
  } catch (e) {
    console.error("POST /api/admin/groups error:", e);
    res.status(500).json({ error: "Failed to add group" });
  }
});

app.patch("/api/admin/groups/:id", auth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const name = req.body?.name !== undefined ? String(req.body.name).trim() : null;
    const sortOrder =
      req.body?.sort_order !== undefined && Number.isFinite(Number(req.body.sort_order))
        ? Math.round(Number(req.body.sort_order))
        : null;

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).json({ error: "Invalid group id" });
    }
    if (name !== null && !name) {
      return res.status(400).json({ error: "Group name cannot be empty" });
    }

    const { rows } = await db.query(
      `UPDATE category_groups
       SET name = COALESCE($1, name),
           sort_order = COALESCE($2, sort_order)
       WHERE id = $3
       RETURNING id, section_key, name, sort_order`,
      [name, sortOrder, id]
    );
    if (!rows.length) {
      return res.status(404).json({ error: "Group not found" });
    }
    res.json({ group: rows[0] });
  } catch (e) {
    if (e?.code === "23505") {
      return res.status(409).json({ error: "Group name already exists in this section" });
    }
    console.error("PATCH /api/admin/groups error:", e);
    res.status(500).json({ error: "Failed to update group" });
  }
});

app.delete("/api/admin/groups/:id", auth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).json({ error: "Invalid group id" });
    }

    const { rowCount } = await db.query(
      "DELETE FROM category_groups WHERE id = $1",
      [id]
    );
    if (!rowCount) {
      return res.status(404).json({ error: "Group not found" });
    }
    res.json({ ok: true, deletedId: id });
  } catch (e) {
    console.error("DELETE /api/admin/groups error:", e);
    res.status(500).json({ error: "Failed to delete group" });
  }
});

app.get("/api/admin/orders", auth, async (req, res) => {
  try {
    const ordersRes = await db.query("SELECT * FROM orders ORDER BY id DESC LIMIT 200");
    const result = [];
    for (const o of ordersRes.rows) {
      const itemsRes = await db.query(
        `SELECT oi.product_id,oi.product_name,oi.variant,oi.qty,oi.unit_price,COALESCE(p.cost_price,0) AS cost_price
         FROM order_items oi
         LEFT JOIN products p ON p.id = oi.product_id
         WHERE oi.order_id=$1`,
        [o.id]
      );
      const items = itemsRes.rows;
      const variantSummary = items.map(i => i.variant).filter(Boolean).join(", ");
      const costTotal = items.reduce((s, i) => s + Number(i.cost_price || 0) * Number(i.qty || 0), 0);
      const subtotal = items.reduce((s, i) => s + Number(i.unit_price || 0) * Number(i.qty || 0), 0);
      const profit = subtotal - costTotal;
      result.push({ ...o, items, variant: variantSummary, cost_total: costTotal, profit });
    }
    res.json(result);
  } catch (e) {
    console.error("GET /api/admin/orders error:", e);
    res.status(500).json({ error: "Failed to load orders" });
  }
});

app.get("/api/admin/summary", auth, async (req, res) => {
  try {
    const ordersRes = await db.query("SELECT id,status,shipping,total FROM orders");
    const itemsRes = await db.query(
      `SELECT oi.order_id,oi.qty,oi.unit_price,COALESCE(p.cost_price,0) AS cost_price
       FROM order_items oi
       LEFT JOIN products p ON p.id = oi.product_id`
    );
    const itemsByOrder = new Map();
    for (const it of itemsRes.rows) {
      const arr = itemsByOrder.get(it.order_id) || [];
      arr.push(it);
      itemsByOrder.set(it.order_id, arr);
    }

    let totalOrders = ordersRes.rows.length;
    let activeOrders = 0;
    let grossSales = 0;
    let shippingTotal = 0;
    let costTotal = 0;
    let netProfit = 0;

    for (const o of ordersRes.rows) {
      const st = String(o.status || "").toLowerCase();
      const isCancelled = st === "cancelled";
      if (!["delivered", "cancelled"].includes(st)) activeOrders += 1;
      if (!isCancelled) {
        grossSales += Number(o.total || 0);
        shippingTotal += Number(o.shipping || 0);
        const its = itemsByOrder.get(o.id) || [];
        const sub = its.reduce((s, i) => s + Number(i.unit_price || 0) * Number(i.qty || 0), 0);
        const cst = its.reduce((s, i) => s + Number(i.cost_price || 0) * Number(i.qty || 0), 0);
        costTotal += cst;
        netProfit += (sub - cst);
      }
    }

    res.json({ totalOrders, activeOrders, grossSales, shippingTotal, costTotal, netProfit });
  } catch (e) {
    console.error("GET /api/admin/summary error:", e);
    res.status(500).json({ error: "Failed to load summary" });
  }
});

app.get("/api/admin/supplier-export.csv", auth, async (req, res) => {
  try {
    const rowsRes = await db.query(`
      SELECT o.id,o.customer_name,o.phone,o.address,oi.product_name,oi.variant,oi.qty
      FROM orders o JOIN order_items oi ON oi.order_id=o.id
      WHERE o.status IN ('new','Pending','Confirmed','Packed','supplier_ordered') ORDER BY o.id ASC
    `);
    const cell = v => '"' + String(v ?? '').replace(/"/g, '""') + '"';
    const lines = [['Store Order ID', 'Customer Name', 'Phone', 'Delivery Address', 'Product', 'Variant', 'Quantity'].map(cell).join(',')];
    for (const r of rowsRes.rows) {
      lines.push([r.id, r.customer_name, r.phone, r.address, r.product_name, r.variant, r.qty].map(cell).join(','));
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="am-store-shopbase-bd-orders.csv"');
    res.send('\uFEFF' + lines.join('\r\n'));
  } catch (e) {
    console.error("CSV export error:", e);
    res.status(500).json({ error: "CSV export failed" });
  }
});

app.patch("/api/admin/orders/:id", auth, async (req, res) => {
  const client = await db.connect();
  try {
    const id = Number(req.params.id);
    const allowed = ["new", "Pending", "Confirmed", "Packed", "Shipped", "Delivered", "Cancelled", "supplier_ordered", "shipped", "delivered", "cancelled"];
    const status = req.body.status;
    if (!Number.isInteger(id) || id < 1 || !allowed.includes(status)) {
      return res.status(400).json({ error: "Invalid status" });
    }

    await client.query("BEGIN");
    const ordRes = await client.query("SELECT id,status,stock_restored FROM orders WHERE id=$1", [id]);
    const ord = ordRes.rows[0];
    if (!ord) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "Order not found" });
    }

    await client.query("UPDATE orders SET status=$1 WHERE id=$2", [status, id]);

    if (String(status).toLowerCase() === "cancelled" && Number(ord.stock_restored) === 0) {
      const itemsRes = await client.query("SELECT product_id,qty FROM order_items WHERE order_id=$1", [id]);
      for (const it of itemsRes.rows) {
        await client.query("UPDATE products SET stock = stock + $1 WHERE id=$2", [Number(it.qty || 0), Number(it.product_id)]);
      }
      await client.query("UPDATE orders SET stock_restored=1 WHERE id=$1", [id]);
    }
    await client.query("COMMIT");
    res.json({ ok: true });
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("PATCH /api/admin/orders error:", e);
    res.status(500).json({ error: "Update failed" });
  } finally {
    client.release();
  }
});

// Admin: Full Product Upload History (active + sold_out + archived)
app.get("/api/admin/products", auth, async (req, res) => {
  try {
    const rowsRes = await db.query(`
      SELECT id,name,category,sub_category,cost_price,price,compare_price,stock,supplier,supplier_sku,description,images_json,variants_json,active
      FROM products
      ORDER BY id DESC
    `);

    const products = rowsRes.rows.map(p => ({
      id: p.id,
      name: p.name,
      category: p.category,
      sub_category: p.sub_category || "",
      cost_price: Number(p.cost_price || 0),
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
  } catch (e) {
    console.error("GET /api/admin/products error:", e);
    res.status(500).json({ error: "Failed to load products" });
  }
});

app.post("/api/admin/products", auth, async (req, res) => {
  try {
    const body = req.body || {};
    const name = String(body.name || "").trim();
    const category = String(body.category || "Fashion").trim();
    const subCategory = String(body.sub_category || "").trim();
    const costPrice = Math.max(0, Number(body.cost_price || 0) || 0);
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

    const rRes = await db.query(
      `INSERT INTO products(name,category,sub_category,cost_price,price,compare_price,stock,supplier,supplier_sku,description,images_json,variants_json)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
      [
        name,
        category,
        subCategory,
        Math.round(costPrice),
        Math.round(price),
        Math.round(comparePrice),
        Math.round(stock),
        supplier,
        sku,
        description,
        JSON.stringify(images),
        JSON.stringify(variants)
      ]
    );
    res.status(201).json({ id: rRes.rows[0].id });
  } catch (e) {
    console.error("POST /api/admin/products error:", e);
    res.status(500).json({ error: "Failed to save product" });
  }
});

// Admin: Edit / Sell Off (stock=0) / Restock / Archive
app.patch("/api/admin/products/:id", auth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: "Invalid product id" });

    const existingRes = await db.query("SELECT * FROM products WHERE id=$1", [id]);
    const existing = existingRes.rows[0];
    if (!existing) return res.status(404).json({ error: "Product not found" });

    const body = req.body || {};
    const name = body.name !== undefined ? String(body.name).trim() || existing.name : existing.name;
    const category = body.category !== undefined ? String(body.category).trim() || existing.category : existing.category;
    const subCategory = body.sub_category !== undefined ? String(body.sub_category).trim() : (existing.sub_category || "");
    const costPrice = body.cost_price !== undefined && Number.isFinite(Number(body.cost_price))
      ? Math.max(0, Math.round(Number(body.cost_price)))
      : Number(existing.cost_price || 0);
    const price = body.price !== undefined && Number.isFinite(Number(body.price))
      ? Math.max(1, Math.round(Number(body.price)))
      : existing.price;
    const comparePrice = body.compare_price !== undefined && Number.isFinite(Number(body.compare_price))
      ? Math.max(0, Math.round(Number(body.compare_price)))
      : existing.compare_price;
    const stock = body.stock !== undefined && Number.isFinite(Number(body.stock))
      ? Math.max(0, Math.round(Number(body.stock)))
      : existing.stock;
    const supplier = body.supplier !== undefined ? String(body.supplier).trim() || existing.supplier : existing.supplier;
    const supplierSku = body.sku !== undefined
      ? String(body.sku).trim()
      : (body.supplier_sku !== undefined ? String(body.supplier_sku).trim() : existing.supplier_sku);
    const description = body.description !== undefined ? String(body.description).trim() : existing.description;
    const images = body.images !== undefined
      ? JSON.stringify(normalizeStringArray(body.images))
      : existing.images_json;
    const active = body.active !== undefined ? (Number(body.active) ? 1 : 0) : existing.active;
    const variants = body.variants !== undefined
      ? JSON.stringify(normalizeStringArray(body.variants))
      : existing.variants_json;

    await db.query(`
      UPDATE products
      SET name=$1, category=$2, sub_category=$3, cost_price=$4, price=$5, compare_price=$6, stock=$7, supplier=$8, supplier_sku=$9, description=$10, images_json=$11, variants_json=$12, active=$13
      WHERE id=$14
    `, [name, category, subCategory, costPrice, price, comparePrice, stock, supplier, supplierSku, description, images, variants, active, id]);

    res.json({ ok: true, id, stock, active, sub_category: subCategory, cost_price: costPrice });
  } catch (e) {
    console.error("PATCH /api/admin/products error:", e);
    res.status(500).json({ error: "Update failed" });
  }
});

app.delete("/api/admin/products/:id", auth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: "Invalid product id" });
    await db.query("UPDATE products SET active=0 WHERE id=$1", [id]);
    res.json({ ok: true });
  } catch (e) {
    console.error("DELETE /api/admin/products error:", e);
    res.status(500).json({ error: "Delete failed" });
  }
});

app.get("/api/health", (req, res) => res.json({ ok: true, service: "AM STORE API" }));

app.use("/api/*", (req, res) => res.status(404).json({ error: "API route not found" }));

app.use((req, res) => {
  const indexFile = path.join(PUBLIC_DIR, "index.html");
  if (fs.existsSync(indexFile)) return res.sendFile(indexFile);
  res.status(404).send("Not found");
});

const PORT = Number(process.env.PORT || 3000);
initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`AMSTOREBD server running on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Failed to initialize database:", err);
    process.exit(1);
  });
