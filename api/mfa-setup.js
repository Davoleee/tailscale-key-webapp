// Step 1 of enrolment: create a TOTP secret and return a QR code + manual key.
const QRCode = require("qrcode");
const { redisGetJSON, redisSetJSON, verifyPurposeToken, genTotpSecret, otpauthUri, encryptSecret, bodyOf } = require("./_lib");

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") return res.status(405).json({ error: "Use POST" });
  const t = verifyPurposeToken(bodyOf(req).token, "setup");
  if (!t) return res.status(401).json({ error: "Session expired. Log in again.", relogin: true });
  try {
    const user = await redisGetJSON("user:" + t.email);
    if (!user) return res.status(401).json({ error: "Account not found", relogin: true });
    if (user.mfa && user.mfa.secret) return res.status(409).json({ error: "Authenticator already set up. Log in normally.", relogin: true });

    const secret = genTotpSecret();
    await redisSetJSON("mfa-setup:" + t.email, { secret: encryptSecret(secret) }, 10 * 60);
    const uri = otpauthUri(t.email, secret);
    const qr = await QRCode.toDataURL(uri, { margin: 1, width: 240 });
    return res.status(200).json({ secret, uri, qr });
  } catch (e) {
    return res.status(500).json({ error: e.message });
  }
};
