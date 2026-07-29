/**
 * The passport wire format, on Web Crypto.
 *
 * A passport minted here is verified by the Node, PHP, Python, Go, Ruby, Java,
 * .NET, Rust and Zig agents, and vice versa — a visitor who solves a challenge
 * at the Vercel edge and then reaches an origin running the PHP agent must not
 * be challenged again. That makes every byte of this format load-bearing:
 * `v2.` prefix, base64url with the padding stripped, the exact JSON key order
 * `{v, exp, b}`, HMAC-SHA256 over the raw payload bytes rather than over the
 * encoded string, and a 16-character binding hex.
 *
 * The edge runtimes have no `node:crypto`, so this is the same format
 * reimplemented on `crypto.subtle`. `agents/edge/test/parity.test.mjs` mints
 * with one implementation and verifies with the other, in both directions,
 * because "we wrote it the same way" is not evidence.
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Clock skew allowed against the challenge server, in seconds. */
export const PASSPORT_SKEW_SECONDS = 60;

const MIN_PASSPORT_TTL = 300;
const MAX_PASSPORT_TTL = 604800;

/** Keep a signed-but-implausible ttl inside sane bounds. */
export function clampPassportTtl(ttl) {
  const value = Number(ttl) || 86400;

  return Math.max(MIN_PASSPORT_TTL, Math.min(value, MAX_PASSPORT_TTL));
}

export function base64UrlEncode(bytes) {
  let binary = '';

  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }

  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlDecode(value) {
  const normalised = String(value).replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalised + '='.repeat((4 - (normalised.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

export async function sha256Hex(input) {
  const bytes = typeof input === 'string' ? encoder.encode(input) : input;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));

  return hex(digest);
}

async function hmacKey(secret, usages) {
  return crypto.subtle.importKey(
    'raw',
    encoder.encode(String(secret)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    usages,
  );
}

export async function hmacSha256(secret, bytes) {
  const key = await hmacKey(secret, ['sign']);

  return new Uint8Array(await crypto.subtle.sign('HMAC', key, bytes));
}

/**
 * Whether `signature` is the HMAC of `bytes`.
 *
 * `crypto.subtle.verify` rather than comparing two digests ourselves: it is
 * specified to be constant-time, and a signature check that leaks timing is a
 * signature check an attacker can walk byte by byte.
 */
export async function hmacVerify(secret, signature, bytes) {
  const key = await hmacKey(secret, ['verify']);

  return crypto.subtle.verify('HMAC', key, signature, bytes);
}

/**
 * What a passport is bound to.
 *
 * The first 16 hex characters of `sha256(licenceKey|userAgent|acceptLanguage)`.
 * Binding to the client is what stops a solved challenge being replayed from
 * somewhere else; truncating to 16 is what keeps the cookie small, and it is
 * a truncation of a keyed value rather than a public one.
 */
export async function passportBinding(licenseKey, userAgent, acceptLanguage) {
  const parts = [String(licenseKey), String(userAgent || ''), String(acceptLanguage || '')];

  return (await sha256Hex(parts.join('|'))).slice(0, 16);
}

export async function mintPassport(ttl, licenseKey, userAgent, acceptLanguage, nowSeconds) {
  const now = Number.isFinite(nowSeconds) ? nowSeconds : Math.floor(Date.now() / 1000);

  // Key order matters: the signature covers these exact bytes, and an agent
  // that serialised `{exp, v, b}` would produce a passport none of the others
  // could verify.
  const raw = encoder.encode(JSON.stringify({
    v: 2,
    exp: now + ttl,
    b: await passportBinding(licenseKey, userAgent, acceptLanguage),
  }));

  const signature = await hmacSha256(licenseKey, raw);

  return `v2.${base64UrlEncode(raw)}.${base64UrlEncode(signature)}`;
}

/**
 * Verify a passport.
 *
 * @returns {Promise<object|null>} the payload, or null when it is malformed,
 *   forged, expired, or bound to a different client.
 */
export async function verifySignedPassport(value, licenseKey, userAgent, acceptLanguage, nowSeconds) {
  if (typeof value !== 'string' || !value.startsWith('v2.')) {
    return null;
  }

  const parts = value.split('.');

  if (parts.length !== 3) {
    return null;
  }

  let raw;
  let signature;

  try {
    raw = base64UrlDecode(parts[1]);
    signature = base64UrlDecode(parts[2]);
  } catch {
    return null;
  }

  if (!raw.length || !signature.length) {
    return null;
  }

  if (!(await hmacVerify(licenseKey, signature, raw))) {
    return null;
  }

  let payload;

  try {
    payload = JSON.parse(decoder.decode(raw));
  } catch {
    return null;
  }

  if (!payload || typeof payload !== 'object') {
    return null;
  }

  const now = Number.isFinite(nowSeconds) ? nowSeconds : Math.floor(Date.now() / 1000);

  if (Number(payload.exp || 0) + PASSPORT_SKEW_SECONDS < now) {
    return null;
  }

  const expected = await passportBinding(licenseKey, userAgent, acceptLanguage);

  if (!timingSafeEqualStrings(String(payload.b || ''), expected)) {
    return null;
  }

  return payload;
}

/**
 * Signature for one ingest call.
 *
 * `body` must be the exact string that will be transmitted. Hashing an object
 * and letting the HTTP client re-serialise it produces a signature the server
 * cannot reproduce — key order and whitespace both matter.
 */
export async function signRequest(body, licenseKey, timestamp, nonce) {
  const base = `v1:${Math.trunc(timestamp)}:${nonce}:${await sha256Hex(body)}`;

  return hex(await hmacSha256(licenseKey, encoder.encode(base)));
}

/** Ready-made headers for an ingest call. Nonce is fresh per request. */
export async function signingHeaders(body, licenseKey) {
  const timestamp = Math.floor(Date.now() / 1000);
  const random = new Uint8Array(18);
  crypto.getRandomValues(random);
  const nonce = base64UrlEncode(random).slice(0, 24);

  return {
    'X-Relintio-Timestamp': String(timestamp),
    'X-Relintio-Nonce': nonce,
    'X-Relintio-Signature': `v1=${await signRequest(body, licenseKey, timestamp, nonce)}`,
  };
}

function hex(bytes) {
  let out = '';

  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }

  return out;
}

/**
 * Compare two same-purpose strings without leaking where they diverge.
 *
 * Both are hex of a fixed length, so the length check tells an attacker
 * nothing they did not already know, and the loop runs over every character
 * regardless of the first mismatch.
 */
function timingSafeEqualStrings(a, b) {
  if (a.length !== b.length) {
    return false;
  }

  let diff = 0;

  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return diff === 0;
}
