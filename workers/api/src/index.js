/**
 * Silicon Forge API Worker (api.siliconforge.net) for Billet v4.6.7+
 *
 * Endpoints:
 *   POST /api/auth/google/token       - Exchanges Desktop PKCE code + server client_secret at Google
 *   POST /api/licenses/activate       - Verifies Google ID token, enforces 3-seat limit in D1, mints SF2 Ed25519 token
 *   POST /api/licenses/deactivate     - Releases a device seat from D1 for the signed-in user
 *   GET  /api/updates/latest?os=...   - Reads billet/{windows|linux}/latest.json from private R2 & returns presigned downloadUrl
 *
 * Required Bindings:
 *   - DB                 (Cloudflare D1 database initialized with schema.sql)
 *   - BILLET_RELEASES_R2 (Cloudflare R2 private bucket holding billet/windows/latest.json, billet/linux/latest.json & installers)
 *
 * Required Secrets (Cloudflare Dashboard -> Worker -> Settings -> Variables and Secrets):
 *   - BILLET_GOOGLE_OAUTH_CLIENT_SECRET : Desktop Google OAuth client secret
 *   - BILLET_GOOGLE_OAUTH_CLIENT_ID     : Desktop Google OAuth client ID (recommended for aud/clientId validation)
 *   - BILLET_ED25519_PRIVATE_KEY        : Ed25519 PKCS#8 PEM or single-line PKCS#8 Base64 private key
 *   - STRIPE_SECRET_KEY                 : Live Stripe restricted/secret key (read Customers, Subscriptions, Checkout Sessions)
 *   - R2_ACCOUNT_ID                     : Cloudflare 32-char Account ID
 *   - R2_ACCESS_KEY_ID                  : Cloudflare R2 API Token Access Key ID (Object Read)
 *   - R2_SECRET_ACCESS_KEY              : Cloudflare R2 API Token Secret Access Key
 *
 * Optional Plaintext Vars:
 *   - ADMIN_PRO_LIFETIME_EMAILS         : Comma-separated owner emails granted Pro Lifetime (default: klaypoppe78@gmail.com)
 *   - BILLET_ALLOWED_GOOGLE_CLIENT_IDS  : Comma-separated additional Google OAuth Client IDs (e.g. Android client ID)
 *   - R2_BUCKET_NAME                    : Private R2 bucket name (default: billet-releases)
 *   - R2_PRESIGN_TTL_SECONDS            : Presigned installer URL lifetime in seconds (default: 900)
 */

const DEFAULT_ADMIN_EMAILS = ['klaypoppe78@gmail.com'];
const DEFAULT_SEAT_LIMIT = 3;
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const GOOGLE_CERTS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
const STRIPE_API_BASE = 'https://api.stripe.com/v1';

// PKCS#8 Ed25519 ASN.1 prefix for wrapping raw 32-byte seeds if needed:
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

function normalizeProduct(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'timber' || s.startsWith('timber-') || s.startsWith('timber_')) return 'timber';
  if (s === 'suite' || s === 'siliconforge_suite' || s === 'siliconforge-suite') return 'suite';
  return 'billet';
}

// Stripe Product ID -> { product, tier } mapping (consolidation: legacy Ultimate -> pro)
const STRIPE_PRODUCT_TIER = {
  prod_VjOFEOz1qMjPHa: { product: 'billet', tier: 'plus' }, // Billet Plus
  prod_VjOF5gbyCQQUhM: { product: 'billet', tier: 'pro' },  // Billet Pro
  prod_VjOFEshPnvZxfJ: { product: 'billet', tier: 'pro' },  // Legacy Billet Ultimate -> Pro
  prod_VjOFEYGjArmeu1: { product: 'timber', tier: 'plus' }, // Timber Plus
  prod_VjOFpES6x6nrfz: { product: 'timber', tier: 'pro' },  // Timber Pro
};

// Known Stripe Price IDs -> { product, tier, term } fallback alongside dynamic price inspection
const STRIPE_PRICE_MAP = {
  // Current live Billet Plus prices
  price_1Ula1KLJnYZx1rkbDO0lkFdY: { product: 'billet', tier: 'plus', term: 'monthly' },
  price_1Ula1KLJnYZx1rkbP5X6EQZw: { product: 'billet', tier: 'plus', term: 'annual' },
  price_1Ula1LLJnYZx1rkb89ivHNG0: { product: 'billet', tier: 'plus', term: 'lifetime' },
  // Current live Billet Pro prices
  price_1UktOXLJnYZx1rkb93LCLl0U: { product: 'billet', tier: 'pro', term: 'monthly' },
  price_1UktOXLJnYZx1rkbNYStTynH: { product: 'billet', tier: 'pro', term: 'annual' },
  price_1Ula1LLJnYZx1rkbx8lJaYwq: { product: 'billet', tier: 'pro', term: 'lifetime' },
  // Previous live Billet Plus / Pro / Ultimate prices (honor existing paid customers)
  price_1UktOVLJnYZx1rkbS75YgGza: { product: 'billet', tier: 'plus', term: 'monthly' },
  price_1UktOWLJnYZx1rkbKfqKdHKq: { product: 'billet', tier: 'plus', term: 'annual' },
  price_1UktOWLJnYZx1rkbbXCeSnJe: { product: 'billet', tier: 'plus', term: 'lifetime' },
  price_1UktOYLJnYZx1rkby1tTpyXe: { product: 'billet', tier: 'pro', term: 'lifetime' },
  price_1UktOYLJnYZx1rkbLSO9m3LS: { product: 'billet', tier: 'pro', term: 'monthly' },
  price_1UktOZLJnYZx1rkbHnhZPEG9: { product: 'billet', tier: 'pro', term: 'annual' },
  price_1UktOZLJnYZx1rkbvIKJdbTe: { product: 'billet', tier: 'pro', term: 'lifetime' },
  // Current live Timber Plus prices
  price_1UmcBlLJnYZx1rkb3YySb7sE: { product: 'timber', tier: 'plus', term: 'monthly' },
  price_1UmcBlLJnYZx1rkbRItavEc2: { product: 'timber', tier: 'plus', term: 'annual' },
  price_1UmcBlLJnYZx1rkbeYB70djs: { product: 'timber', tier: 'plus', term: 'lifetime' },
  // Legacy / Pre-Order Timber Plus prices
  price_1UktOqLJnYZx1rkb7fTx0sv4: { product: 'timber', tier: 'plus', term: 'annual' },
  price_1UktOrLJnYZx1rkbuc3GcSAF: { product: 'timber', tier: 'plus', term: 'lifetime' },
  price_1UiI9FLJnYZx1rkbnvUOf8s9: { product: 'timber', tier: 'plus', term: 'annual' },
  price_1UiI9FLJnYZx1rkbj7BHE0nk: { product: 'timber', tier: 'plus', term: 'lifetime' },
  price_1UiI9DLJnYZx1rkbaZWlFj6d: { product: 'timber', tier: 'plus', term: 'annual' },
  price_1UiI9DLJnYZx1rkbTbaax5yB: { product: 'timber', tier: 'plus', term: 'lifetime' },
  // Current live Timber Pro prices
  price_1UmcBmLJnYZx1rkb1goX4n6z: { product: 'timber', tier: 'pro', term: 'monthly' },
  price_1UmcBmLJnYZx1rkb9DXRSz0b: { product: 'timber', tier: 'pro', term: 'annual' },
  price_1UmcBnLJnYZx1rkbeW40A4yN: { product: 'timber', tier: 'pro', term: 'lifetime' },
  // Legacy / Pre-Order Timber Pro prices
  price_1UktOrLJnYZx1rkbSCKNdoGj: { product: 'timber', tier: 'pro', term: 'annual' },
  price_1UktOsLJnYZx1rkbuDRZBpgM: { product: 'timber', tier: 'pro', term: 'lifetime' },
  price_1UiI9FLJnYZx1rkbdI0bUGVQ: { product: 'timber', tier: 'pro', term: 'annual' },
  price_1UiI9FLJnYZx1rkbTY87YfBf: { product: 'timber', tier: 'pro', term: 'lifetime' },
  price_1UiI9DLJnYZx1rkbFkb8p3qp: { product: 'timber', tier: 'pro', term: 'annual' },
  price_1UiI9DLJnYZx1rkbLS6ZtXnw: { product: 'timber', tier: 'pro', term: 'lifetime' },
};

const TIER_RANK = { free: 0, plus: 1, pro: 2 };
const TERM_RANK = { monthly: 1, annual: 2, lifetime: 3 };

let cachedJwks = null;
let cachedJwksExpiresAt = 0;

export default {
  async fetch(request, env, ctx) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    try {
      if (request.method === 'GET' && (path === '/' || path === '/health')) {
        return jsonResponse(200, {
          ok: true,
          service: 'siliconforge-api',
          endpoints: [
            'POST /api/auth/google/token',
            'POST /api/licenses/activate',
            'POST /api/licenses/deactivate',
            'GET /api/updates/latest?os=windows|linux|android',
            'GET /api/updates/download?os=windows|linux|android',
          ],
        });
      }

      if (request.method === 'POST' && path === '/api/auth/google/token') {
        return await handleGoogleTokenExchange(request, env);
      }

      if (request.method === 'POST' && path === '/api/licenses/activate') {
        return await handleLicenseActivate(request, env, ctx);
      }

      if (request.method === 'POST' && path === '/api/licenses/deactivate') {
        return await handleLicenseDeactivate(request, env, ctx);
      }

      if (request.method === 'GET' && path === '/api/updates/latest') {
        return await handleUpdatesLatest(url, env);
      }

      if ((request.method === 'GET' || request.method === 'HEAD') && path === '/api/updates/download') {
        return await handleUpdatesDownload(url, env);
      }

      return jsonResponse(404, {
        error: 'NOT_FOUND',
        message: `Unknown route: ${request.method} ${path}`,
      });
    } catch (err) {
      console.error(JSON.stringify({
        level: 'error',
        message: 'Unhandled worker error',
        method: request.method,
        path,
        error: err instanceof Error ? err.message : String(err),
      }));
      return jsonResponse(500, {
        error: 'INTERNAL_ERROR',
        message: err instanceof Error ? err.message : 'Unexpected server error.',
      });
    }
  },
};

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, HEAD, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, Accept',
    'Cache-Control': 'no-store',
  };
}

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...corsHeaders(),
    },
  });
}

async function readJsonBody(request) {
  const raw = await request.text();
  if (!raw || !raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

// ============================================================================
// 1. POST /api/auth/google/token
// ============================================================================

async function handleGoogleTokenExchange(request, env) {
  const body = await readJsonBody(request);
  if (!body) {
    return jsonResponse(400, { error: 'INVALID_JSON', message: 'Request body must be valid JSON.' });
  }

  const clientId = String(body.clientId || '').trim();
  const code = String(body.code || '').trim();
  const codeVerifier = String(body.codeVerifier || '').trim();
  const redirectUri = String(body.redirectUri || '').trim();

  if (!clientId || !code || !codeVerifier || !redirectUri) {
    return jsonResponse(400, {
      error: 'MISSING_FIELDS',
      message: 'Required JSON fields: clientId, code, codeVerifier, redirectUri.',
    });
  }

  // Only allow Desktop loopback OAuth redirect URIs so client_secret cannot be abused for web redirects
  if (!/^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?(\/oauth2callback)?$/i.test(redirectUri)) {
    return jsonResponse(400, {
      error: 'INVALID_REDIRECT_URI',
      message: 'redirectUri must be a local loopback callback (http://127.0.0.1:<port>/oauth2callback).',
    });
  }

  const configuredClientId = String(env.BILLET_GOOGLE_OAUTH_CLIENT_ID || '').trim();
  if (configuredClientId && clientId !== configuredClientId) {
    return jsonResponse(403, {
      error: 'CLIENT_ID_MISMATCH',
      message: 'Unrecognized Google OAuth clientId.',
    });
  }

  const clientSecret = String(env.BILLET_GOOGLE_OAUTH_CLIENT_SECRET || '').trim();
  if (!clientSecret) {
    return jsonResponse(500, {
      error: 'SERVER_MISCONFIGURED',
      message: 'BILLET_GOOGLE_OAUTH_CLIENT_SECRET is not configured on the server.',
    });
  }

  const form = new URLSearchParams({
    client_id: clientId,
    client_secret: clientSecret,
    code,
    code_verifier: codeVerifier,
    redirect_uri: redirectUri,
    grant_type: 'authorization_code',
  });

  const googleResp = await fetch(GOOGLE_TOKEN_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: form.toString(),
  });

  const text = await googleResp.text();
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return jsonResponse(502, {
      error: 'GOOGLE_BAD_RESPONSE',
      message: `Unexpected non-JSON response from Google OAuth endpoint (HTTP ${googleResp.status}).`,
    });
  }

  return jsonResponse(googleResp.status, parsed);
}

// ============================================================================
// 2. POST /api/licenses/activate & POST /api/licenses/deactivate
// ============================================================================

function getBearerToken(request) {
  const auth = request.headers.get('Authorization') || '';
  const match = auth.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : '';
}

async function handleLicenseActivate(request, env) {
  if (!env.DB) {
    return jsonResponse(500, {
      error: 'DB_NOT_BOUND',
      message: 'D1 database binding "DB" is not configured on this Worker.',
    });
  }

  const bearer = getBearerToken(request);
  if (!bearer) {
    return jsonResponse(401, {
      error: 'UNAUTHORIZED',
      message: 'Missing Authorization: Bearer <googleIdToken> header.',
    });
  }

  const body = await readJsonBody(request);
  if (!body) {
    return jsonResponse(400, { error: 'INVALID_JSON', message: 'Request body must be valid JSON.' });
  }

  const deviceId = String(body.deviceId || '').trim();
  if (!deviceId || deviceId.length > 256) {
    return jsonResponse(400, {
      error: 'INVALID_DEVICE_ID',
      message: 'Missing or invalid hardware deviceId.',
    });
  }

  let email = '';
  let googleSub = String(body.googleSub || '').trim().slice(0, 128);
  if (bearer.startsWith('SF2.') || bearer.startsWith('SF1.')) {
    const sfIdentity = await verifyOwnLicenseBearer(bearer, env);
    if (!sfIdentity.ok) {
      return jsonResponse(401, {
        error: 'INVALID_LICENSE_TOKEN',
        message: sfIdentity.message,
      });
    }
    if (!sfIdentity.deviceId || sfIdentity.deviceId.toLowerCase() !== deviceId.toLowerCase()) {
      return jsonResponse(401, {
        error: 'GOOGLE_SIGNIN_REQUIRED',
        message: 'Sign in with Google to activate a new device seat.',
      });
    }
    email = sfIdentity.email;
  } else {
    const authIdentity = await verifyGoogleIdToken(bearer, env);
    if (!authIdentity.ok) {
      return jsonResponse(401, {
        error: 'INVALID_GOOGLE_TOKEN',
        message: authIdentity.message,
      });
    }
    email = authIdentity.email;
    googleSub = authIdentity.sub || googleSub;
  }

  const hostname = String(body.hostname || 'Unknown PC').trim().slice(0, 128) || 'Unknown PC';
  const os = String(body.os || 'desktop').trim().slice(0, 64) || 'desktop';
  const appVersion = String(body.appVersion || '').trim().slice(0, 32);
  const requestedProduct = normalizeProduct(body.product || 'billet');
  const productLabel = requestedProduct === 'timber' ? 'Timber' : 'Billet';

  const entitlement = await resolveEntitlementForEmail(env, email, requestedProduct);
  if (!entitlement) {
    return jsonResponse(403, {
      error: 'NO_ACTIVE_LICENSE',
      email,
      message: `No active ${productLabel} Plus or Pro license was found for ${email}. Sign in with the email used at Stripe checkout, or purchase a license at https://siliconforge.net/#${requestedProduct}.`,
    });
  }

  const maxSeats = entitlement.seats || DEFAULT_SEAT_LIMIT;
  const nowIso = new Date().toISOString();

  // Check current device seats registered for this user
  const { results: currentSeats = [] } = await env.DB
    .prepare('SELECT email, device_id, hostname, os, app_version, last_seen FROM device_seats WHERE email = ? ORDER BY last_seen DESC')
    .bind(email)
    .all();

  const normalizedDeviceId = deviceId.toLowerCase();
  const existingSeat = currentSeats.find((row) => String(row.device_id).toLowerCase() === normalizedDeviceId);

  if (existingSeat) {
    await env.DB
      .prepare('UPDATE device_seats SET hostname = ?, os = ?, app_version = ?, google_sub = ?, last_seen = ? WHERE email = ? AND device_id = ?')
      .bind(hostname, os, appVersion, googleSub, nowIso, email, existingSeat.device_id)
      .run();
  } else if (currentSeats.length >= maxSeats) {
    return jsonResponse(409, {
      error: 'SEAT_LIMIT_REACHED',
      email,
      message: `Device seat limit reached (${currentSeats.length}/${maxSeats} active devices). Deactivate an old device to activate this device.`,
      devices: currentSeats.map((row) => ({
        deviceId: row.device_id,
        hostname: row.hostname,
        os: row.os,
        lastSeen: row.last_seen,
      })),
    });
  } else {
    await env.DB
      .prepare(
        'INSERT INTO device_seats (email, device_id, hostname, os, app_version, google_sub, activated_at, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      )
      .bind(email, deviceId, hostname, os, appVersion, googleSub, nowIso, nowIso)
      .run();
  }

  const issued = nowIso.slice(0, 10);
  const licensePayload = {
    product: entitlement.product || requestedProduct,
    tier: entitlement.tier,
    term: entitlement.term,
    seats: maxSeats,
    email,
    deviceId,
    issued,
    expires: entitlement.expires ?? null,
  };

  const token = await mintSf2Token(licensePayload, env);

  return jsonResponse(200, {
    token,
    license: licensePayload,
    source: entitlement.source,
    activeSeatsCount: existingSeat ? currentSeats.length : currentSeats.length + 1,
    maxSeats,
  });
}

async function handleLicenseDeactivate(request, env) {
  if (!env.DB) {
    return jsonResponse(500, {
      error: 'DB_NOT_BOUND',
      message: 'D1 database binding "DB" is not configured on this Worker.',
    });
  }

  const bearer = getBearerToken(request);
  if (!bearer) {
    return jsonResponse(401, {
      error: 'UNAUTHORIZED',
      message: 'Missing Authorization Bearer token.',
    });
  }

  const body = await readJsonBody(request);
  if (!body) {
    return jsonResponse(400, { error: 'INVALID_JSON', message: 'Request body must be valid JSON.' });
  }

  const deviceId = String(body.deviceId || '').trim();
  if (!deviceId) {
    return jsonResponse(400, {
      error: 'INVALID_DEVICE_ID',
      message: 'Missing deviceId to deactivate.',
    });
  }

  let verifiedEmail = '';
  if (bearer.startsWith('SF2.') || bearer.startsWith('SF1.')) {
    const sfResult = await verifyOwnLicenseBearer(bearer, env);
    if (!sfResult.ok) {
      return jsonResponse(401, { error: 'INVALID_LICENSE_TOKEN', message: sfResult.message });
    }
    verifiedEmail = sfResult.email;
  } else {
    const googleResult = await verifyGoogleIdToken(bearer, env);
    if (!googleResult.ok) {
      return jsonResponse(401, { error: 'INVALID_GOOGLE_TOKEN', message: googleResult.message });
    }
    verifiedEmail = googleResult.email;
  }

  await env.DB
    .prepare('DELETE FROM device_seats WHERE email = ? AND LOWER(device_id) = LOWER(?)')
    .bind(verifiedEmail, deviceId)
    .run();

  const { results: remaining = [] } = await env.DB
    .prepare('SELECT device_id, hostname, os, last_seen FROM device_seats WHERE email = ? ORDER BY last_seen DESC')
    .bind(verifiedEmail)
    .all();

  return jsonResponse(200, {
    ok: true,
    email: verifiedEmail,
    deactivatedDeviceId: deviceId,
    remainingSeats: remaining.length,
    devices: remaining.map((row) => ({
      deviceId: row.device_id,
      hostname: row.hostname,
      os: row.os,
      lastSeen: row.last_seen,
    })),
  });
}

// ============================================================================
// Google ID Token Verification (RS256 against Google JWKS)
// ============================================================================

async function fetchGoogleJwks(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && cachedJwks && now < cachedJwksExpiresAt) {
    return cachedJwks;
  }
  const resp = await fetch(GOOGLE_CERTS_URL, { cf: { cacheTtl: forceRefresh ? 0 : 3600 } });
  if (!resp.ok) {
    throw new Error(`Unable to fetch Google JWKS (HTTP ${resp.status}).`);
  }
  const data = await resp.json();
  if (!data || !Array.isArray(data.keys)) {
    throw new Error('Malformed Google JWKS response.');
  }
  cachedJwks = data.keys;
  cachedJwksExpiresAt = now + 3600 * 1000;
  return cachedJwks;
}

async function verifyGoogleIdToken(idToken, env) {
  const parts = idToken.split('.');
  if (parts.length !== 3) {
    return { ok: false, message: 'Malformed Google ID token.' };
  }

  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let claims;
  try {
    header = JSON.parse(new TextDecoder().decode(fromBase64Url(headerB64)));
    claims = JSON.parse(new TextDecoder().decode(fromBase64Url(payloadB64)));
  } catch {
    return { ok: false, message: 'Invalid Base64/JSON in Google ID token.' };
  }

  if (header.alg !== 'RS256' || !header.kid) {
    return { ok: false, message: 'Unsupported Google ID token signing algorithm.' };
  }

  let keys = await fetchGoogleJwks(false);
  let jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) {
    keys = await fetchGoogleJwks(true);
    jwk = keys.find((k) => k.kid === header.kid);
  }
  if (!jwk) {
    return { ok: false, message: 'Unknown Google ID token signing key.' };
  }

  const publicKey = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify']
  );

  const signedBytes = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const sigBytes = fromBase64Url(sigB64);
  const validSig = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', publicKey, sigBytes, signedBytes);
  if (!validSig) {
    return { ok: false, message: 'Google ID token signature verification failed.' };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== 'number' || claims.exp + 60 < nowSec) {
    return { ok: false, message: 'Google ID token has expired. Please sign in again.' };
  }

  if (claims.iss !== 'https://accounts.google.com' && claims.iss !== 'accounts.google.com') {
    return { ok: false, message: 'Invalid Google ID token issuer.' };
  }

  const allowedAudiences = getCsvList(
    [env.BILLET_GOOGLE_OAUTH_CLIENT_ID, env.BILLET_ALLOWED_GOOGLE_CLIENT_IDS].filter(Boolean).join(',')
  );
  if (allowedAudiences.length > 0 && !allowedAudiences.includes(String(claims.aud || '').trim())) {
    return { ok: false, message: 'Google ID token audience does not match Billet OAuth client ID.' };
  }

  const email = String(claims.email || '').trim().toLowerCase();
  const emailVerified = claims.email_verified === true || claims.email_verified === 'true';
  if (!email || !emailVerified) {
    return { ok: false, message: 'Google account email is missing or unverified.' };
  }

  return {
    ok: true,
    email,
    sub: String(claims.sub || '').trim(),
  };
}

// ============================================================================
// Entitlement Lookup (Owner Allowlist -> D1 Overrides -> Live Stripe API)
// ============================================================================

async function resolveEntitlementForEmail(env, emailLower, requestedProduct = 'billet') {
  const configuredAdmins = getCsvList(env.ADMIN_PRO_LIFETIME_EMAILS || '').map((e) => e.toLowerCase());
  const admins = new Set([...DEFAULT_ADMIN_EMAILS, ...configuredAdmins]);
  if (admins.has(emailLower)) {
    return {
      product: requestedProduct,
      tier: 'pro',
      term: 'lifetime',
      seats: DEFAULT_SEAT_LIMIT,
      expires: null,
      source: 'owner_allowlist',
    };
  }

  // Check D1 manual overrides matching requested product (or Silicon Forge Suite)
  if (env.DB) {
    const override = await env.DB
      .prepare('SELECT product, tier, term, seats, expires FROM entitlement_overrides WHERE LOWER(email) = ? LIMIT 1')
      .bind(emailLower)
      .first();
    if (override) {
      const overrideProduct = normalizeProduct(override.product || 'billet');
      const productMatches = overrideProduct === 'suite' || overrideProduct === requestedProduct;
      const todayYmd = new Date().toISOString().slice(0, 10);
      if (productMatches && (!override.expires || String(override.expires) >= todayYmd)) {
        return {
          product: overrideProduct,
          tier: normalizeTier(override.tier),
          term: String(override.term || 'lifetime'),
          seats: Number(override.seats || DEFAULT_SEAT_LIMIT),
          expires: override.expires || null,
          source: 'd1_override',
        };
      }
    }
  }

  // Check active paid Stripe subscriptions & one-time Checkout sessions
  const stripeKey = String(env.STRIPE_SECRET_KEY || '').trim();
  if (!stripeKey) {
    return null;
  }

  return await lookupStripeEntitlement(stripeKey, emailLower, requestedProduct);
}

async function stripeGet(stripeKey, pathAndQuery) {
  const resp = await fetch(`${STRIPE_API_BASE}${pathAndQuery}`, {
    headers: {
      Authorization: `Bearer ${stripeKey}`,
      Accept: 'application/json',
    },
  });
  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(`Stripe API error (${resp.status}): ${errText.slice(0, 240)}`);
  }
  return await resp.json();
}

function classifyStripePrice(priceObj) {
  if (!priceObj) return null;
  if (STRIPE_PRICE_MAP[priceObj.id]) {
    const mapped = STRIPE_PRICE_MAP[priceObj.id];
    return { product: mapped.product, tier: mapped.tier, term: mapped.term };
  }

  const productId = typeof priceObj.product === 'string' ? priceObj.product : priceObj.product?.id;
  const prodEntry = productId ? STRIPE_PRODUCT_TIER[productId] : null;
  let product = prodEntry?.product || null;
  let tier = prodEntry?.tier || null;

  const rawMetaId = String(
    priceObj.metadata?.product_id ||
    priceObj.product?.metadata?.product_id ||
    priceObj.nickname ||
    ''
  ).trim().toLowerCase();

  if (!product) {
    if (rawMetaId.includes('timber')) product = 'timber';
    else if (rawMetaId.includes('suite')) product = 'suite';
    else if (rawMetaId.includes('billet')) product = 'billet';
  }

  if (!tier) {
    const metaTier = normalizeTier(
      priceObj.metadata?.tier ||
      rawMetaId ||
      ''
    );
    if (metaTier === 'pro' || metaTier === 'plus') tier = metaTier;
  }

  if (!tier) return null;

  let term = 'lifetime';
  if (priceObj.type === 'recurring' && priceObj.recurring?.interval) {
    term = priceObj.recurring.interval === 'year' ? 'annual' : 'monthly';
  }
  return { product: product || 'billet', tier, term };
}

function pickBestEntitlement(best, candidate) {
  if (!candidate) return best;
  if (!best) return candidate;
  const bestTier = TIER_RANK[best.tier] || 0;
  const candTier = TIER_RANK[candidate.tier] || 0;
  if (candTier !== bestTier) return candTier > bestTier ? candidate : best;

  const bestTerm = TERM_RANK[best.term] || 0;
  const candTerm = TERM_RANK[candidate.term] || 0;
  if (candTerm !== bestTerm) return candTerm > bestTerm ? candidate : best;

  if (!best.expires) return best;
  if (!candidate.expires) return candidate;
  return candidate.expires > best.expires ? candidate : best;
}

async function lookupStripeEntitlement(stripeKey, emailLower, requestedProduct = 'billet') {
  let best = null;

  const matchesRequestedProduct = (classified) =>
    classified.product === 'suite' || classified.product === requestedProduct;

  // 1. Lookup Stripe Customers matching this email & check their subscriptions + invoices/charges
  const customersRes = await stripeGet(
    stripeKey,
    `/customers?email=${encodeURIComponent(emailLower)}&limit=10`
  );

  for (const cus of customersRes.data || []) {
    const subsRes = await stripeGet(
      stripeKey,
      `/subscriptions?customer=${encodeURIComponent(cus.id)}&status=all&limit=20&expand[]=data.items.data.price`
    );

    for (const sub of subsRes.data || []) {
      if (sub.status !== 'active' && sub.status !== 'trialing') continue;
      for (const item of sub.items?.data || []) {
        const classified = classifyStripePrice(item.price);
        if (!classified || !matchesRequestedProduct(classified)) continue;
        const periodEndSec = sub.current_period_end || item.current_period_end;
        const expiresYmd = periodEndSec
          ? new Date(periodEndSec * 1000).toISOString().slice(0, 10)
          : null;
        best = pickBestEntitlement(best, {
          product: classified.product === 'suite' ? 'suite' : requestedProduct,
          tier: classified.tier,
          term: classified.term,
          seats: DEFAULT_SEAT_LIMIT,
          expires: classified.term === 'lifetime' ? null : expiresYmd,
          source: 'stripe_subscription',
        });
      }
    }
  }

  // 2. Lookup paid Checkout Sessions by customer_details[email] (covers customer_creation=if_required Perpetual Payment Links)
  const sessionsRes = await stripeGet(
    stripeKey,
    `/checkout/sessions?customer_details[email]=${encodeURIComponent(emailLower)}&status=complete&limit=25&expand[]=data.line_items&expand[]=data.payment_intent.latest_charge`
  );

  for (const sess of sessionsRes.data || []) {
    if (sess.payment_status !== 'paid') continue;

    if (sess.mode === 'payment' && sess.payment_intent && typeof sess.payment_intent === 'object') {
      const pi = sess.payment_intent;
      if (pi.status !== 'succeeded') continue;
      const ch = pi.latest_charge;
      if (ch && typeof ch === 'object' && (ch.refunded || (ch.amount_refunded || 0) >= (ch.amount || 1))) {
        continue;
      }
    }

    for (const li of sess.line_items?.data || []) {
      const classified = classifyStripePrice(li.price);
      if (!classified || !matchesRequestedProduct(classified)) continue;
      if (sess.mode === 'payment' || classified.term === 'lifetime') {
        best = pickBestEntitlement(best, {
          product: classified.product === 'suite' ? 'suite' : requestedProduct,
          tier: classified.tier,
          term: 'lifetime',
          seats: DEFAULT_SEAT_LIMIT,
          expires: null,
          source: 'stripe_checkout_lifetime',
        });
      }
    }
  }

  return best;
}

function normalizeTier(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'plus' || s.includes('billet-plus') || s.includes('timber-plus')) return 'plus';
  if (s === 'pro' || s === 'ultimate' || s.includes('billet-pro') || s.includes('billet-ultimate') || s.includes('timber-pro') || s.includes('suite')) {
    return 'pro';
  }
  return 'free';
}

// ============================================================================
// Ed25519 SF2 Token Minting & Verification
// ============================================================================

function decodePrivateKeyBytes(rawSecret) {
  const trimmed = String(rawSecret || '').trim();
  if (!trimmed) {
    throw new Error('BILLET_ED25519_PRIVATE_KEY secret is not configured.');
  }

  // PEM format: -----BEGIN PRIVATE KEY----- ... -----END PRIVATE KEY-----
  if (trimmed.includes('-----BEGIN')) {
    const b64 = trimmed
      .replace(/-----BEGIN[^-]+-----/g, '')
      .replace(/-----END[^-]+-----/g, '')
      .replace(/\s+/g, '');
    return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  }

  // Hex 32-byte raw seed (64 hex chars)
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    const seed = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      seed[i] = parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
    }
    return wrapEd25519SeedToPkcs8(seed);
  }

  // Base64 or Base64Url
  const std = trimmed.replace(/-/g, '+').replace(/_/g, '/');
  const padded = std + '='.repeat((4 - (std.length % 4)) % 4);
  const bytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  if (bytes.length === 32) {
    return wrapEd25519SeedToPkcs8(bytes);
  }
  return bytes;
}

function wrapEd25519SeedToPkcs8(seed) {
  const out = new Uint8Array(ED25519_PKCS8_PREFIX.length + seed.length);
  out.set(ED25519_PKCS8_PREFIX, 0);
  out.set(seed, ED25519_PKCS8_PREFIX.length);
  return out;
}

async function importEd25519KeyPair(env) {
  const pkcs8 = decodePrivateKeyBytes(env.BILLET_ED25519_PRIVATE_KEY);
  const privateKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']);
  const jwk = await crypto.subtle.exportKey('jwk', privateKey);
  const publicJwk = { kty: jwk.kty, crv: jwk.crv, x: jwk.x };
  const publicKey = await crypto.subtle.importKey('jwk', publicJwk, { name: 'Ed25519' }, false, ['verify']);
  return { privateKey, publicKey };
}

async function mintSf2Token(payloadObj, env) {
  const { privateKey } = await importEd25519KeyPair(env);
  const compactJson = JSON.stringify(payloadObj);
  const payloadB64 = toBase64Url(new TextEncoder().encode(compactJson));
  const payloadB64Ascii = new TextEncoder().encode(payloadB64);
  const sigBuffer = await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, payloadB64Ascii);
  const sigB64 = toBase64Url(new Uint8Array(sigBuffer));
  return `SF2.${payloadB64}.${sigB64}`;
}

async function verifyOwnLicenseBearer(token, env) {
  const parts = token.split('.');
  if (parts.length !== 3 || (parts[0] !== 'SF2' && parts[0] !== 'SF1')) {
    return { ok: false, message: 'Invalid SF license token format.' };
  }

  const [, payloadB64, sigB64] = parts;
  let publicKey;
  const spkiB64 = String(env.BILLET_ED25519_PUBLIC_KEY || '').trim();
  if (spkiB64) {
    const spkiBytes = Uint8Array.from(atob(spkiB64), (c) => c.charCodeAt(0));
    publicKey = await crypto.subtle.importKey('spki', spkiBytes, { name: 'Ed25519' }, false, ['verify']);
  } else {
    ({ publicKey } = await importEd25519KeyPair(env));
  }

  const valid = await crypto.subtle.verify(
    { name: 'Ed25519' },
    publicKey,
    fromBase64Url(sigB64),
    new TextEncoder().encode(payloadB64)
  );
  if (!valid) {
    return { ok: false, message: 'Invalid SF license signature.' };
  }

  try {
    const claims = JSON.parse(new TextDecoder().decode(fromBase64Url(payloadB64)));
    const email = String(claims.email || '').trim().toLowerCase();
    const deviceId = String(claims.deviceId || '').trim();
    if (!email) return { ok: false, message: 'License token missing email.' };
    return { ok: true, email, deviceId };
  } catch {
    return { ok: false, message: 'Malformed license payload.' };
  }
}

// ============================================================================
// 3. GET /api/updates/latest & GET/HEAD /api/updates/download (Private R2)
// ============================================================================

async function resolveLatestUpdateForOs(url, env) {
  const os = String(url.searchParams.get('os') || 'windows').trim().toLowerCase();
  const rawApp = String(url.searchParams.get('app') || 'billet').trim().toLowerCase();
  const app = rawApp === 'timber' ? 'timber' : 'billet';
  if (os !== 'windows' && os !== 'linux' && os !== 'android') {
    return {
      errorResponse: jsonResponse(400, {
        error: 'INVALID_OS',
        message: 'Query parameter "os" must be "windows", "linux", or "android".',
      }),
    };
  }

  if (!env.BILLET_RELEASES_R2) {
    return {
      errorResponse: jsonResponse(500, {
        error: 'R2_NOT_BOUND',
        message: 'R2 bucket binding "BILLET_RELEASES_R2" is not configured on this Worker.',
      }),
    };
  }

  const manifestKey = `${app}/${os}/latest.json`;
  const obj = await env.BILLET_RELEASES_R2.get(manifestKey);
  if (!obj) {
    return {
      errorResponse: jsonResponse(404, {
        error: 'MANIFEST_NOT_FOUND',
        message: `No update manifest found at ${manifestKey} in private R2.`,
      }),
    };
  }

  let manifest;
  try {
    manifest = await obj.json();
  } catch {
    return {
      errorResponse: jsonResponse(500, {
        error: 'INVALID_MANIFEST_JSON',
        message: `Manifest at ${manifestKey} is not valid JSON.`,
      }),
    };
  }

  const version = String(manifest.version || manifest.latest_version || '').replace(/^v/i, '').trim();
  const sha256 = String(manifest.sha256 || '').trim().toLowerCase();
  const sizeBytes = Number(manifest.sizeBytes ?? manifest.size_bytes ?? 0);
  const changelog = String(manifest.changelog || manifest.notes || manifest.releaseNotes || '');

  let objectKey = String(
    manifest.objectKey ||
    manifest.r2Key ||
    manifest.assetKey ||
    manifest.installerKey ||
    ''
  ).replace(/^\/+/, '').trim();

  if (!objectKey && (manifest.filename || manifest.fileName)) {
    objectKey = `${app}/${os}/${String(manifest.filename || manifest.fileName).replace(/^\/+/, '')}`;
  }

  if (!version || !objectKey) {
    return {
      errorResponse: jsonResponse(500, {
        error: 'INCOMPLETE_MANIFEST',
        message: `Manifest ${manifestKey} must include "version" and "objectKey" (or "filename").`,
      }),
    };
  }

  const filename = String(
    manifest.filename ||
    manifest.fileName ||
    objectKey.split('/').pop() ||
    ''
  ).trim();

  const rawReleasedAt = manifest.releasedAt || manifest.release_date || manifest.releaseDate || '';
  const uploadedDate = obj.uploaded ? new Date(obj.uploaded).toISOString().slice(0, 10) : '';
  const releasedAt = String(rawReleasedAt || uploadedDate).trim();

  const accountId = String(env.R2_ACCOUNT_ID || '').trim();
  const accessKeyId = String(env.R2_ACCESS_KEY_ID || '').trim();
  const secretAccessKey = String(env.R2_SECRET_ACCESS_KEY || '').trim();
  const bucketName = String(env.R2_BUCKET_NAME || 'billet-releases').trim();

  if (!accountId || !accessKeyId || !secretAccessKey || !bucketName) {
    return {
      errorResponse: jsonResponse(500, {
        error: 'R2_SIGNING_MISCONFIGURED',
        message: 'R2_ACCOUNT_ID, R2_BUCKET_NAME, R2_ACCESS_KEY_ID, and R2_SECRET_ACCESS_KEY must be set to mint presigned download URLs.',
      }),
    };
  }

  const rawTtl = Number(env.R2_PRESIGN_TTL_SECONDS || 900);
  const ttlSeconds = Number.isFinite(rawTtl) ? Math.min(3600, Math.max(60, Math.floor(rawTtl))) : 900;

  const downloadUrl = await createR2PresignedGetUrl({
    accountId,
    bucketName,
    objectKey,
    accessKeyId,
    secretAccessKey,
    expiresInSeconds: ttlSeconds,
  });

  return {
    data: {
      app,
      version,
      filename,
      sha256,
      sizeBytes,
      changelog,
      releasedAt,
      downloadUrl,
      expiresInSeconds: ttlSeconds,
    },
  };
}

async function handleUpdatesLatest(url, env) {
  const result = await resolveLatestUpdateForOs(url, env);
  if (result.errorResponse) return result.errorResponse;
  return jsonResponse(200, result.data);
}

async function handleUpdatesDownload(url, env) {
  const result = await resolveLatestUpdateForOs(url, env);
  if (result.errorResponse) return result.errorResponse;
  return new Response(null, {
    status: 302,
    headers: {
      Location: result.data.downloadUrl,
      ...corsHeaders(),
    },
  });
}

// ============================================================================
// AWS SigV4 Presigned GET URL for Private Cloudflare R2
// ============================================================================

async function createR2PresignedGetUrl({
  accountId,
  bucketName,
  objectKey,
  accessKeyId,
  secretAccessKey,
  expiresInSeconds,
}) {
  const host = `${accountId}.r2.cloudflarestorage.com`;
  const region = 'auto';
  const service = 's3';

  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, ''); // YYYYMMDDTHHMMSSZ
  const dateStamp = amzDate.slice(0, 8);                             // YYYYMMDD

  const encodedPath = objectKey
    .split('/')
    .map((seg) => encodeRfc3986(seg))
    .join('/');
  const canonicalUri = `/${encodeRfc3986(bucketName)}/${encodedPath}`;
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;

  const queryParams = [
    ['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'],
    ['X-Amz-Credential', `${accessKeyId}/${credentialScope}`],
    ['X-Amz-Date', amzDate],
    ['X-Amz-Expires', String(expiresInSeconds)],
    ['X-Amz-SignedHeaders', 'host'],
  ].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

  const canonicalQuery = queryParams
    .map(([k, v]) => `${encodeRfc3986(k)}=${encodeRfc3986(v)}`)
    .join('&');

  const canonicalHeaders = `host:${host}\n`;
  const signedHeaders = 'host';
  const canonicalRequest = [
    'GET',
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    'UNSIGNED-PAYLOAD',
  ].join('\n');

  const canonicalHashHex = await sha256Hex(canonicalRequest);
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    canonicalHashHex,
  ].join('\n');

  const kDate = await hmacSha256(new TextEncoder().encode(`AWS4${secretAccessKey}`), dateStamp);
  const kRegion = await hmacSha256(kDate, region);
  const kService = await hmacSha256(kRegion, service);
  const kSigning = await hmacSha256(kService, 'aws4_request');
  const sigBytes = await hmacSha256(kSigning, stringToSign);
  const signatureHex = toHex(sigBytes);

  return `https://${host}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signatureHex}`;
}

// ============================================================================
// Encoding & Crypto Primitives
// ============================================================================

function getCsvList(val) {
  return String(val || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function encodeRfc3986(str) {
  return encodeURIComponent(str).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function toBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(b64u) {
  const b64 = b64u.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return toHex(new Uint8Array(buf));
}

async function hmacSha256(keyRaw, message) {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyRaw,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const data = typeof message === 'string' ? new TextEncoder().encode(message) : message;
  return new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, data));
}

function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}
