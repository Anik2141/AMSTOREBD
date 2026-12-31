const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { normalizeIdentifier, generateOtp, hashOtp, sendOtp } = require("./authService");

const router = express.Router();
const users = new Map();
const registerOtps = new Map();
const resetOtps = new Map();
const OTP_TTL = 5 * 60 * 1000;

const signToken = (u) =>
  jwt.sign({ sub: u.id, email: u.email, phone: u.phone }, process.env.JWT_SECRET || "dev_secret", { expiresIn: "7d" });

// 1. Register: Send OTP
router.post("/register/send-otp", async (req, res) => {
  const norm = normalizeIdentifier(req.body.identifier);
  if (norm.type === "invalid") return res.status(400).json({ message: "Valid email/mobile din." });
  if (users.has(norm.value)) return res.status(409).json({ message: "Already account ache." });

  const otp = generateOtp();
  registerOtps.set(norm.value, { otpHash: hashOtp(otp), expiresAt: Date.now() + OTP_TTL, attempts: 0 });

  if (norm.type === "phone" && !process.env.SMS_API_URL) {
    return res.json({ message: "SMS gateway set nai. Demo OTP (dev only): " + otp });
  }
  await sendOtp({ type: norm.type, value: norm.value, otp });
  res.json({ message: "5 min-er OTP pathano hoyeche." });
});

// 2. Register: Verify OTP + Create Account
router.post("/register/verify", async (req, res) => {
  const { identifier, otp, password } = req.body;
  const norm = normalizeIdentifier(identifier);
  const rec = registerOtps.get(norm.value);
  if (!rec || Date.now() > rec.expiresAt) return res.status(400).json({ message: "OTP expire/nai." });
  if (rec.attempts >= 5) return res.status(429).json({ message: "Too many wrong attempts." });
  if (hashOtp(String(otp).trim()) !== rec.otpHash) {
    rec.attempts += 1;
    return res.status(400).json({ message: "OTP bhul." });
  }
  registerOtps.delete(norm.value);

  const user = {
    id: "usr_" + Date.now(),
    email: norm.type === "email" ? norm.value : null,
    phone: norm.type === "phone" ? norm.value : null,
    passwordHash: await bcrypt.hash(password, 10),
  };
  users.set(norm.value, user);
  res.status(201).json({ token: signToken(user), user: { id: user.id, email: user.email, phone: user.phone } });
});

// 3. Login (No OTP)
router.post("/login", async (req, res) => {
  const norm = normalizeIdentifier(req.body.identifier);
  const user = users.get(norm.value);
  if (!user || !(await bcrypt.compare(req.body.password || "", user.passwordHash))) {
    return res.status(401).json({ message: "Credentials bhul." });
  }
  res.json({ token: signToken(user), user: { id: user.id, email: user.email, phone: user.phone } });
});

// 4. Forgot Password: Send OTP
router.post("/forgot/send-otp", async (req, res) => {
  const norm = normalizeIdentifier(req.body.identifier);
  const user = users.get(norm.value);
  if (!user) return res.status(404).json({ message: "Account pawa jayni." });

  const otp = generateOtp();
  resetOtps.set(norm.value, { otpHash: hashOtp(otp), expiresAt: Date.now() + OTP_TTL, attempts: 0 });

  if (norm.type === "phone" && !process.env.SMS_API_URL) {
    return res.json({ message: "SMS gateway set nai. Reset Demo OTP (dev only): " + otp });
  }
  await sendOtp({ type: norm.type, value: norm.value, otp });
  res.json({ message: "Password reset OTP pathano hoyeche." });
});

// 5. Forgot Password: Verify OTP + Set New Password
router.post("/forgot/reset", async (req, res) => {
  const { identifier, otp, newPassword } = req.body;
  const norm = normalizeIdentifier(identifier);
  const user = users.get(norm.value);
  const rec = resetOtps.get(norm.value);
  if (!user || !rec || Date.now() > rec.expiresAt) return res.status(400).json({ message: "Invalid/expired OTP." });
  if (rec.attempts >= 5) return res.status(429).json({ message: "Too many wrong attempts." });
  if (hashOtp(String(otp).trim()) !== rec.otpHash) {
    rec.attempts += 1;
    return res.status(400).json({ message: "OTP bhul." });
  }
  resetOtps.delete(norm.value);
  user.passwordHash = await bcrypt.hash(newPassword, 10);
  res.json({ message: "Password reset hoyeche. Ekhon login korun." });
});

module.exports = router;
