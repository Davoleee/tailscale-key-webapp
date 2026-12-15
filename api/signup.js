const { redisGetJSON, redisSetJSON, isAllowed, hashPassword, genOtp, OTP_TTL_SECONDS, sendOtpEmail, isValidEmail, bodyOf } = require("./_lib");

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") return res.status(405).json({ error: "Use POST" });

  const body = bodyOf(req);
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");

  if (!isValidEmail(email)) return res.status(400).json({ error: "Enter a valid email address" });
  if (password.length < 8) return res.status(400).json({ error: "Password must be at least 8 characters" });
  if (!isAllowed(email)) return res.status(403).json({ error: "This email is not authorized. Contact the site owner." });

  try {
    const existing = await redisGetJSON("user:" + email);
    if (existing) return res.status(409).json({ error: "An account already exists for this email. Log in instead." });

    const passwordHash = await hashPassword(password);
    const otp = genOtp();
    await redisSetJSON("pending:" + email, { passwordHash, otp, attempts: 0 }, OTP_TTL_SECONDS);
    await sendOtpEmail(email, otp);

    return res.status(200).json({ ok: true });
  } catch (e) {
    return res.status(500).json({ error: e.message });
  }
};
