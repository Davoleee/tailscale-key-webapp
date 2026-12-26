// Vercel serverless function: creates a fresh Tailscale auth key (valid 24h, single-use).
// Auth is now a signed session cookie from /api/login or /api/verify-otp — no shared password.
const { parseCookies, verifySession } = require("./_lib");

const TTL_SECONDS = 24 * 60 * 60;

async function getBearer() {
  if (process.env.TS_API_KEY) return process.env.TS_API_KEY;

  const id = process.env.TS_OAUTH_CLIENT_ID;
  const secret = process.env.TS_OAUTH_CLIENT_SECRET;
  if (!id || !secret) throw new Error("Tailscale credentials are not configured");

  const r = await fetch("https://api.tailscale.com/api/v2/oauth/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: id,
      client_secret: secret,
      grant_type: "client_credentials",
    }),
  });
  if (!r.ok) throw new Error("OAuth token request failed (" + r.status + ")");
  return (await r.json()).access_token;
}

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Robots-Tag", "noindex");

  if (req.method !== "POST") {
    return res.status(405).json({ error: "Use POST" });
  }

  const cookies = parseCookies(req.headers.cookie);
  const session = verifySession(cookies.session);
  if (!session || session.mfa !== true) {
    return res.status(401).json({ error: "Not logged in" });
  }

  try {
    const bearer = await getBearer();

    const create = { reusable: false, ephemeral: false, preauthorized: false };
    if (process.env.TS_TAGS) {
      create.tags = process.env.TS_TAGS.split(",").map((t) => t.trim()).filter(Boolean);
    }

    const who = session.email.replace(/[^a-z0-9]/gi, "").slice(0, 20);

    const r = await fetch("https://api.tailscale.com/api/v2/tailnet/-/keys", {
      method: "POST",
      headers: {
        Authorization: "Bearer " + bearer,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        capabilities: { devices: { create } },
        expirySeconds: TTL_SECONDS,
        description: "key-" + who + "-" + Date.now(),
      }),
    });

    const data = await r.json().catch(() => ({}));
    if (!r.ok) {
      return res.status(502).json({ error: "Tailscale API error: " + (data.message || r.status) });
    }

    return res.status(200).json({
      key: data.key,
      expiresAt: Date.now() + TTL_SECONDS * 1000,
      email: session.email,
    });
  } catch (e) {
    return res.status(500).json({ error: e.message });
  }
};
