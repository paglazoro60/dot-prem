/**
 * Generic License Server — Cloudflare Worker + KV
 * Educational, legitimate license-key auth for your own software.
 *
 * Endpoints:
 *   POST /activate  { key, deviceId }  -> binds key to a device, returns signed token
 *   POST /verify    { token }          -> validates a previously issued token
 *   POST /admin/create  (Bearer ADMIN_SECRET) { plan, days, seats } -> mints a key
 *   POST /admin/revoke  (Bearer ADMIN_SECRET) { key } -> disables a key
 *
 * Bindings (wrangler.toml):
 *   KV namespace:  LICENSES
 *   Secrets:       ADMIN_SECRET, TOKEN_SECRET
 */

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "access-control-allow-origin": "*" },
  });

// ---- token helpers (HMAC-signed, self-contained, no external JWT lib) ----
const enc = new TextEncoder();

function b64url(bytes) {
  let bin = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (const b of arr) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlToStr(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  return atob(s);
}

async function hmacKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function signToken(payload, secret) {
  const body = b64url(enc.encode(JSON.stringify(payload)));
  const key = await hmacKey(secret);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(body));
  return `${body}.${b64url(sig)}`;
}

async function verifyToken(token, secret) {
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const key = await hmacKey(secret);
  const sigBytes = Uint8Array.from(b64urlToStr(sig), (c) => c.charCodeAt(0));
  const ok = await crypto.subtle.verify("HMAC", key, sigBytes, enc.encode(body));
  if (!ok) return null;
  try {
    const payload = JSON.parse(b64urlToStr(body));
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

// ---- key generation: XXXX-XXXX-XXXX-XXXX ----
function newKey() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no ambiguous chars
  const rnd = crypto.getRandomValues(new Uint8Array(16));
  const chars = [...rnd].map((b) => alphabet[b % alphabet.length]);
  return [0, 4, 8, 12].map((i) => chars.slice(i, i + 4).join("")).join("-");
}

function requireAdmin(request, env) {
  const auth = request.headers.get("authorization") || "";
  return auth === `Bearer ${env.ADMIN_SECRET}`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "POST, OPTIONS",
          "access-control-allow-headers": "content-type, authorization",
        },
      });
    }
    if (request.method !== "POST") return json({ error: "method_not_allowed" }, 405);

    let payload = {};
    try {
      payload = await request.json();
    } catch {
      return json({ error: "bad_json" }, 400);
    }

    // ---------- ADMIN: create a key ----------
    if (url.pathname === "/admin/create") {
      if (!requireAdmin(request, env)) return json({ error: "unauthorized" }, 401);
      const { plan = "pro", days = 365, seats = 1 } = payload;
      const key = newKey();
      const record = {
        key,
        plan,
        seats,
        status: "active",
        createdAt: Date.now(),
        expiresAt: Date.now() + days * 86400_000,
        devices: [], // bound deviceIds
      };
      await env.LICENSES.put(`key:${key}`, JSON.stringify(record));
      return json({ ok: true, license: record });
    }

    // ---------- ADMIN: revoke a key ----------
    if (url.pathname === "/admin/revoke") {
      if (!requireAdmin(request, env)) return json({ error: "unauthorized" }, 401);
      const raw = await env.LICENSES.get(`key:${payload.key}`);
      if (!raw) return json({ error: "not_found" }, 404);
      const rec = JSON.parse(raw);
      rec.status = "revoked";
      await env.LICENSES.put(`key:${rec.key}`, JSON.stringify(rec));
      return json({ ok: true });
    }

    // ---------- CLIENT: activate (bind device, issue token) ----------
    if (url.pathname === "/activate") {
      const { key, deviceId } = payload;
      if (!key || !deviceId) return json({ error: "missing_fields" }, 400);

      const raw = await env.LICENSES.get(`key:${key}`);
      if (!raw) return json({ error: "invalid_key" }, 404);
      const rec = JSON.parse(raw);

      if (rec.status !== "active") return json({ error: "key_" + rec.status }, 403);
      if (Date.now() > rec.expiresAt) return json({ error: "expired" }, 403);

      // device binding / seat limit
      if (!rec.devices.includes(deviceId)) {
        if (rec.devices.length >= rec.seats) return json({ error: "seat_limit_reached" }, 403);
        rec.devices.push(deviceId);
        await env.LICENSES.put(`key:${key}`, JSON.stringify(rec));
      }

      // short-lived signed token (7 days) — client re-activates after expiry
      const token = await signToken(
        {
          sub: key,
          dev: deviceId,
          plan: rec.plan,
          exp: Date.now() + 7 * 86400_000,
          iat: Date.now(),
        },
        env.TOKEN_SECRET
      );
      return json({ ok: true, token, plan: rec.plan, expiresAt: rec.expiresAt });
    }

    // ---------- CLIENT: verify a token ----------
    if (url.pathname === "/verify") {
      const { token } = payload;
      const claims = token && (await verifyToken(token, env.TOKEN_SECRET));
      if (!claims) return json({ valid: false }, 401);

      // optional: confirm the key is still active/not revoked
      const raw = await env.LICENSES.get(`key:${claims.sub}`);
      if (!raw) return json({ valid: false }, 401);
      const rec = JSON.parse(raw);
      if (rec.status !== "active" || Date.now() > rec.expiresAt)
        return json({ valid: false }, 401);

      return json({ valid: true, plan: claims.plan, deviceId: claims.dev });
    }

    return json({ error: "not_found" }, 404);
  },
};
