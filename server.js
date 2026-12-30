const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const crypto = require("crypto");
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
const db = new Database(process.env.DB_FILE || "amstore.sqlite");
db.pragma("journal_mode = WAL");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "100kb" }));
app.use(express.static(path.join(__dirname, "public")));
if (process.env.NODE_ENV === "production") app.set("trust proxy", 1);
app.use(session({
  name: "amstore.sid",
  secret: process.env.SESSION_SECRET || "local-development-only-change-before-deploy-123456",
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 8*60*60*1000 }
}));
app.use("/api/", rateLimit({windowMs: 15*60*1000, limit: 150}));

db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL, price INTEGER NOT NULL, supplier TEXT NOT NULL DEFAULT 'Manual fulfillment', supplier_sku TEXT DEFAULT '', description TEXT DEFAULT '', active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, customer_name TEXT NOT NULL, phone TEXT NOT NULL, address TEXT NOT NULL, payment_method TEXT NOT NULL, payment_status TEXT NOT NULL DEFAULT 'pending', status TEXT NOT NULL DEFAULT 'new', total INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS order_items(id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL, product_id INTEGER NOT NULL, product_name TEXT NOT NULL, qty INTEGER NOT NULL, unit_price INTEGER NOT NULL, FOREIGN KEY(order_id) REFERENCES orders(id));
`);
if (db.prepare("SELECT COUNT(*) n FROM products").get().n === 0) {
  const ins = db.prepare("INSERT INTO products(name,category,price,supplier,description) VALUES(?,?,?,?,?)");
  [
    ["Classic Everyday Sneakers","Fashion",1890,"ShopBase BD","Sample listing — verify supplier stock and wholesale price."],
    ["Minimalist Wrist Watch","Fashion",1450,"ShopBase BD","Sample listing — replace with verified product details."],
    ["Wireless Headphones","Gadgets",2190,"Supplier to confirm","Sample listing — verify stock and specifications."],
    ["Portable Bluetooth Speaker","Gadgets",1690,"Supplier to confirm","Sample listing — verify stock and specifications."],
    ["Everyday Backpack","Lifestyle",1290,"Supplier to confirm","Sample listing — verify product photos and terms."],
    ["Desk Organizer Set","Lifestyle",790,"Supplier to confirm","Sample listing — verify availability."]
  ].forEach(x=>ins.run(...x));
}
const adminUser = process.env.ADMIN_USER || "admin";
const adminPass = process.env.ADMIN_PASSWORD;
if (adminPass && !db.prepare("SELECT id FROM users WHERE username=?").get(adminUser)) {
  db.prepare("INSERT INTO users(username,password_hash) VALUES(?,?)").run(adminUser,bcrypt.hashSync(adminPass,12));
}
const auth=(req,res,next)=>req.session.user?next():res.status(401).json({error:"Admin login required"});
app.get("/api/products",(req,res)=>res.json(db.prepare("SELECT id,name,category,price,description FROM products WHERE active=1 ORDER BY id DESC").all()));
app.post("/api/orders",(req,res)=>{
  const {name,phone,address,paymentMethod,items}=req.body||{};
  if(!name||!phone||!address||!Array.isArray(items)||!items.length) return res.status(400).json({error:"Please complete all order fields."});
  if(!["COD","ONLINE"].includes(paymentMethod)) return res.status(400).json({error:"Invalid payment method."});
  const valid=[];
  for(const item of items){
    const p=db.prepare("SELECT id,name,price FROM products WHERE id=? AND active=1").get(Number(item.id));
    const qty=Number(item.qty);
    if(!p||!Number.isInteger(qty)||qty<1||qty>20) return res.status(400).json({error:"Invalid product or quantity."});
    valid.push({...p,qty});
  }
  const total=valid.reduce((s,p)=>s+p.price*p.qty,0);
  const create=db.transaction(()=>{
    const info=db.prepare("INSERT INTO orders(customer_name,phone,address,payment_method,payment_status,total) VALUES(?,?,?,?,?,?)")
      .run(String(name).slice(0,100),String(phone).slice(0,30),String(address).slice(0,500),paymentMethod,paymentMethod==="COD"?"cod_due":"pending",total);
    const orderId=info.lastInsertRowid;
    const add=db.prepare("INSERT INTO order_items(order_id,product_id,product_name,qty,unit_price) VALUES(?,?,?,?,?)");
    valid.forEach(p=>add.run(orderId,p.id,p.name,p.qty,p.price));
    return orderId;
  });
  const orderId=create();
  // ONLINE checkout is intentionally not marked paid. Configure a real gateway and verify callbacks server-side.
  res.status(201).json({orderId,total,paymentMethod,paymentStatus:paymentMethod==="COD"?"cod_due":"pending",
    message:paymentMethod==="ONLINE"?"Order saved. Online payment is not enabled until a gateway is configured.":"COD order saved."});
});
app.post("/api/admin/login",async(req,res)=>{
  const {username,password}=req.body||{};
  const u=db.prepare("SELECT * FROM users WHERE username=?").get(username);
  if(!u||!await bcrypt.compare(password||"",u.password_hash)) return res.status(401).json({error:"Invalid login."});
  req.session.regenerate(err=>{if(err)return res.status(500).json({error:"Login error"});req.session.user={id:u.id,username:u.username};res.json({ok:true,username:u.username});});
});
app.post("/api/admin/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/admin/me",auth,(req,res)=>res.json(req.session.user));
app.get("/api/admin/orders",auth,(req,res)=>{
  const orders=db.prepare("SELECT * FROM orders ORDER BY id DESC LIMIT 200").all();
  const get=db.prepare("SELECT product_name,qty,unit_price FROM order_items WHERE order_id=?");
  res.json(orders.map(o=>({...o,items:get.all(o.id)})));
});

// Supplier handoff CSV: admin-only export for manual submission to ShopBase BD.
// This is not an API integration; it avoids pretending an undocumented endpoint exists.
app.get("/api/admin/supplier-export.csv",auth,(req,res)=>{
  const rows=db.prepare(`SELECT o.id,o.customer_name,o.phone,o.address,oi.product_name,oi.qty
    FROM orders o JOIN order_items oi ON oi.order_id=o.id
    WHERE o.status IN ('new','supplier_ordered') ORDER BY o.id ASC`).all();
  const cell=v=>'"'+String(v??'').replace(/"/g,'""')+'"';
  const lines=[['Store Order ID','Customer Name','Phone','Delivery Address','Product','Quantity'].map(cell).join(',')];
  for(const r of rows) lines.push([r.id,r.customer_name,r.phone,r.address,r.product_name,r.qty].map(cell).join(','));
  res.setHeader('Content-Type','text/csv; charset=utf-8');
  res.setHeader('Content-Disposition','attachment; filename="am-store-shopbase-bd-orders.csv"');
  res.send('\uFEFF'+lines.join('\r\n'));
});
app.patch("/api/admin/orders/:id",auth,(req,res)=>{
  const allowed=["new","supplier_ordered","shipped","delivered","cancelled"];
  const status=req.body.status;
  if(!allowed.includes(status))return res.status(400).json({error:"Invalid status"});
  const info=db.prepare("UPDATE orders SET status=? WHERE id=?").run(status,Number(req.params.id));
  res.json({ok:info.changes>0});
});
app.post("/api/admin/products",auth,(req,res)=>{
  const {name,category,price,supplier,supplierSku,description}=req.body||{};
  if(!name||!category||!Number.isInteger(Number(price))||Number(price)<1)return res.status(400).json({error:"Name, category and valid price required"});
  const r=db.prepare("INSERT INTO products(name,category,price,supplier,supplier_sku,description) VALUES(?,?,?,?,?,?)")
    .run(name,category,Number(price),supplier||"Manual fulfillment",supplierSku||"",description||"");
  res.status(201).json({id:r.lastInsertRowid});
});
app.delete("/api/admin/products/:id",auth,(req,res)=>{
  db.prepare("UPDATE products SET active=0 WHERE id=?").run(Number(req.params.id));res.json({ok:true});
});
app.get("/api/health",(req,res)=>res.json({ok:true,service:"AM STORE API"}));
const port=process.env.PORT||3000;
app.listen(port,()=>console.log(`AM STORE running on http://localhost:${port}`));
