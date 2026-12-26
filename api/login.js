const { redisGetJSON, redisCmd, verifyPassword, signPurposeToken, isValidEmail, bodyOf } = require("./_lib");

const LOCK_THRESHOLD = 10;
const LOCK_WINDOW_SECONDS = 15 * 60;

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") return res.status(405).json({ error: "Use POST" });

  const body = bodyOf(req);
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");

  if (!isValidEmail(email)) return res.status(400).json({ error: "Enter a valid email address" });

  try {
    const lockKey = "lock:" + email;
    const fails = Number((await redisCmd(["GET", lockKey])) || 0);
    if (fails >= LOCK_THRESHOLD) {
      return res.status(429).json({ error: "Too many failed attempts. Try again in 15 minutes." });
    }

    const user = await redisGetJSON("user:" + email);
    const ok = user ? await verifyPassword(password, user.passwordHash) : false;

    if (!ok) {
      await redisCmd(["INCR", lockKey]);
      await redisCmd(["EXPIRE", lockKey, String(LOCK_WINDOW_SECONDS)]);
      await new Promise((r) => setTimeout(r, 800));
      return res.status(401).json({ error: "Invalid email or password" });
    }

    await redisCmd(["DEL", lockKey]);
    // Password is correct, but no session yet: a second factor is required.
    if (user.mfa && user.mfa.secret) {
      return res.status(200).json({ mfa: true, token: signPurposeToken(email, "mfa", 10 * 60 * 1000) });
    }
    return res.status(200).json({ setup: true, token: signPurposeToken(email, "setup", 10 * 60 * 1000) });
  } catch (e) {
    return res.status(500).json({ error: e.message });
  }
};
