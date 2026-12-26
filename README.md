# Tailscale Key Generator

A small, installable web app that lets approved users log in (or sign up
with email + password + a 4‑digit OTP) and generate a fresh, single‑use
Tailscale auth key — so you never have to share your Tailscale password or
go through the admin console to add a device.

Built as plain Vercel Serverless Functions + a single static HTML page.
No framework, no build step.

## Features

- Email/password signup, gated by an **allow-list** of approved emails
- 4-digit OTP email verification (valid 15 minutes) sent via Gmail SMTP
- Authenticator-app MFA (TOTP, RFC 6238) required on every login, with QR enrolment and 8 one-time recovery codes
- TOTP secrets encrypted at rest (AES-256-GCM, key derived from `SESSION_SECRET`); wrong-code lockout and replay protection
- Signed session cookies (HMAC, no external JWT library)
- Login lockout after repeated failed attempts
- Generates a real Tailscale auth key (24h expiry, single-use) via the
  Tailscale OAuth API
- Installable as a PWA (favicon, manifest, minimal service worker)

## How it's built

- `index.html` — the whole frontend (login / signup / OTP / authenticator / key screens)
- `api/*.js` — Vercel serverless functions (plain Node, CommonJS)
  - `_lib.js` — shared helpers (Redis, password hashing, OTP, sessions, email) — not a public route
  - `signup.js`, `verify-otp.js`, `login.js`, `login-mfa.js`, `mfa-setup.js`, `mfa-enable.js`, `logout.js`, `me.js` — auth
  - `key.js` — mints the Tailscale auth key for the logged-in user
- `manifest.json`, `sw.js`, `favicon.ico`, `icons/` — PWA bits
- Data store: [Upstash Redis](https://upstash.com/) (REST API, no SDK)

No secrets are hardcoded anywhere — everything sensitive comes from
environment variables (see `.env.example`).

## Setup

1. **Fork/clone this repo** and deploy it to [Vercel](https://vercel.com)
   (import the repo as a new project — framework: "Other", no build command).
2. **Add Upstash Redis**: in your Vercel project, go to Storage/Marketplace
   and add the "Upstash for Redis" integration. This auto-fills
   `KV_REST_API_URL` / `KV_REST_API_TOKEN`.
3. **Create a Tailscale OAuth client**: at
   https://login.tailscale.com/admin/settings/oauth, create a client scoped
   to **only** "Auth Keys: Write", with a tag (e.g. `tag:homelab`). Do not
   grant it broader scopes (DNS, Policy File, Users, etc.) — it only needs
   to mint keys.
4. **Set up Gmail SMTP**: enable 2-Step Verification on a Google account,
   then create an "App Password" at
   https://myaccount.google.com/apppasswords.
5. **Set environment variables** in your Vercel project (see
   `.env.example` for the full list): `TS_OAUTH_CLIENT_ID`,
   `TS_OAUTH_CLIENT_SECRET`, `TS_TAGS`, `SESSION_SECRET`, `ALLOWED_EMAILS`,
   `GMAIL_USER`, `GMAIL_APP_PASSWORD` (Upstash vars are set automatically
   by step 2).
6. Deploy. Visit your Vercel URL, sign up with an email on your allow-list,
   verify the OTP, and you'll get a fresh Tailscale key.

## MFA notes

- First login after signup (or after upgrading) walks the user through scanning a QR code and saving recovery codes.
- Changing `SESSION_SECRET` invalidates stored authenticator secrets and recovery codes, so users would have to re-enrol (delete `mfa` from their `user:<email>` record in Redis).
- MFA stops a shared password from working on its own. It can't stop someone who also shares their authenticator QR/key or codes.

## Notes / things to adapt

- The allow-list (`ALLOWED_EMAILS`) is intentionally simple — this isn't
  meant for public/open signup.
- `SESSION_SECRET` should be a long random string (e.g.
  `openssl rand -hex 32`).
- This is a small personal/homelab project, not hardened for large-scale
  production use — treat it as a starting point to adapt for your own
  tailnet.

## License

MIT — do whatever you want with it.
