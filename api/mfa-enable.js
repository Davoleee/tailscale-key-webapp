// Step 2 of enrolment: confirm the first code, save the secret, issue recovery codes + session.
const {
  redisGetJSON, redisSetJSON, redisDel, verifyPurposeToken, verifyTotp, decryptSecret,
  genRecoveryCodes, hashRecovery, issueSession, mfaLocked, mfaFail, mfaClear, bodyOf,
} = require("./_lib");

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") return res.status(405).json({ error: "Use POST" });
  const body = bodyOf(req);
  const t = verifyPurposeToken(body.token, "setup");
  if (!t) return res.status(401).json({ error: "Session expired. Log in again.", relogin: true });
  try {
    const email = t.email;
    if (await mfaLocked(email)) return res.status(429).json({ error: "Too many wrong codes. Try again in 15 minutes." });

    const user = await redisGetJSON("user:" + email);
    if (!user) return res.status(401).json({ error: "Account not found", relogin: true });
    if (user.mfa && user.mfa.secret) return res.status(409).json({ error: "Authenticator already set up. Log in normally.", relogin: true });

    const setup = await redisGetJSON("mfa-setup:" + email);
    if (!setup) return res.status(400).json({ error: "Setup expired. Start again.", restart: true });

    const secret = decryptSecret(setup.secret);
    const step = verifyTotp(secret, body.code);
    if (step === null) {
      await mfaFail(email);
      return res.status(400).json({ error: "Wrong code. Check your authenticator app and try again." });
    }

    const codes = genRecoveryCodes(8);
    user.mfa = {
      secret: setup.secret,
      lastStep: step,
      recovery: codes.map(hashRecovery),
      enabledAt: Date.now(),
    };
    await redisSetJSON("user:" + email, user);
    await redisDel("mfa-setup:" + email);
    await mfaClear(email);

    issueSession(res, email);
    return res.status(200).json({ ok: true, email, recoveryCodes: codes });
  } catch (e) {
    return res.status(500).json({ error: e.message });
  }
};
