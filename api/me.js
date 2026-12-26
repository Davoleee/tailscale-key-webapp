const { parseCookies, verifySession } = require("./_lib");

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const cookies = parseCookies(req.headers.cookie);
  const session = verifySession(cookies.session);
  if (!session || session.mfa !== true) return res.status(401).json({ error: "Not logged in" });
  return res.status(200).json({ email: session.email });
};
