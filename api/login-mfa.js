// Second login step: authenticator code (6 digits) or a one-time recovery code.
const {
  redisGetJSON, redisSetJSON, verifyPurposeToken, verifyTotp, decryptSecret, hashRecovery,
  issueSession, mfaLocked, mfaFail, mfaClear, bodyOf,
} = require("./_lib");
const crypto = require("crypto");

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") return res.status(405).json({ error: "Use POST" });
  const body = bodyOf(req);
  const t = verifyPurposeToken(body.token, "mfa");
  if (!t) return res.status(401).json({ error: "Session expired. Log in again.", relogin: true });
  try {
    const email = t.email;
    if (await mfaLocked(email)) return res.status(429).json({ error: "Too many wrong codes. Try again in 15 minutes." });

    const user = await redisGetJSON("user:" + email);
    if (!user || !user.mfa || !user.mfa.secret) return res.status(401).json({ error: "Log in again.", relogin: true });

    const code = String(body.code || "").trim();
    let ok = false;
    let usedRecovery = false;

    if (/^\d{3}\s?\d{3}$/.test(code)) {
      const step = verifyTotp(decryptSecret(user.mfa.secret), code);
      // Reject replay of an already-used time step.
      if (step !== null && step > (user.mfa.lastStep || 0)) {
        user.mfa.lastStep = step;
        ok = true;
      }
    } else if (code.length >= 8) {
      const h = Buffer.from(hashRecovery(code));
      const idx = (user.mfa.recovery || []).findIndex((x) => {
        const b = Buffer.from(x);
        return b.length === h.length && crypto.timingSafeEqual(b, h);
      });
      if (idx !== -1) {
        user.mfa.recovery.splice(idx, 1);
        ok = true;
        usedRecovery = true;
      }
    }

    if (!ok) {
      await mfaFail(email);
      await new Promise((r) => setTimeout(r, 500));
      return res.status(401).json({ error: "Wrong code" });
    }

    await redisSetJSON("user:" + email, user);
    await mfaClear(email);
    issueSession(res, email);
    return res.status(200).json({ ok: true, email, recoveryLeft: usedRecovery ? user.mfa.recovery.length : undefined });
  } catch (e) {
    return res.status(500).json({ error: e.message });
  }
};
