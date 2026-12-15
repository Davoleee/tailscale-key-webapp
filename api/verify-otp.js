const { redisGetJSON, redisSetJSON, redisDel, signSession, isValidEmail, bodyOf, OTP_TTL_SECONDS } = require("./_lib");

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") return res.status(405).json({ error: "Use POST" });

  const body = bodyOf(req);
  const email = String(body.email || "").trim().toLowerCase();
  const otp = String(body.otp || "").trim();

  if (!isValidEmail(email)) return res.status(400).json({ error: "Enter a valid email address" });

  try {
    const pending = await redisGetJSON("pending:" + email);
    if (!pending) {
      return res.status(400).json({ error: "No pending signup for this email, or it expired. Sign up again." });
    }

    if (pending.attempts >= 5) {
      await redisDel("pending:" + email);
      return res.status(429).json({ error: "Too many wrong codes. Sign up again." });
    }

    if (otp !== pending.otp) {
      pending.attempts += 1;
      await redisSetJSON("pending:" + email, pending, OTP_TTL_SECONDS);
      return res.status(400).json({ error: "Wrong code. " + (5 - pending.attempts) + " attempt(s) left." });
    }

    await redisSetJSON("user:" + email, { passwordHash: pending.passwordHash, createdAt: Date.now() });
    await redisDel("pending:" + email);

    const token = signSession({ email, exp: Date.now() + 12 * 3600 * 1000 });
    res.setHeader("Set-Cookie", "session=" + token + "; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=" + 12 * 3600);
    return res.status(200).json({ ok: true, email });
  } catch (e) {
    return res.status(500).json({ error: e.message });
  }
};
