import {
  clampPassportTtl,
  mintPassport,
  signingHeaders,
  verifySignedPassport,
} from './crypto.js';
import { evaluate } from './rules.js';

export const AGENT_VERSION = '1.0.0';

/**
 * Fraction of allowed requests reported to the platform.
 *
 * Must match `UsageMeterService::ALLOW_SAMPLE_RATE` on the platform and the
 * same constant in every other SDK. The platform multiplies a reported ALLOW
 * back up by this rate to estimate real traffic, and that correction is only
 * valid if every agent samples at the same rate. It is deliberately not an
 * option: an install that set it to something else would report a number the
 * platform then corrected with the wrong constant.
 *
 * Blocks, challenges, decoys and slows are never sampled. They are the
 * security record, and losing one loses the evidence of an attack rather than
 * merely mis-billing.
 */
export const ALLOW_SAMPLE_RATE = 0.01;

/** How long a fetched ruleset is trusted before a refresh is attempted. */
export const RULES_TTL_SECONDS = 60;

/** Ceiling on how long the control plane may take before we stop waiting. */
export const CONTROL_PLANE_TIMEOUT_MS = 3_000;

const DEFAULT_API_URL = 'https://api.relintio.com/v1';
const PASSPORT_COOKIE = 'relintio_passport';

/**
 * The Relintio guard for edge runtimes.
 *
 * One implementation for Vercel Edge Middleware, Supabase Edge Functions and
 * Firebase. All three are Web-standard request handlers — `Request` in,
 * `Response` out — running in a short-lived isolate with no filesystem and no
 * `node:crypto`. That rules out the Node agent, so this is the protocol
 * reimplemented against `fetch` and `crypto.subtle`, with
 * `agents/edge/test/parity.test.mjs` proving the passport format is
 * byte-identical to the one the origin agents mint.
 *
 * Two properties follow from where it runs and are worth knowing before you
 * rely on it.
 *
 * The ruleset cache is per isolate. A platform that spins up an isolate per
 * region, or per burst, fetches the ruleset once per isolate rather than once
 * per deployment. That is a few more calls to the control plane, not a
 * correctness problem — but it means a rule you change in the dashboard takes
 * effect within `RULES_TTL_SECONDS` per isolate rather than globally at once.
 *
 * The rate-limit bucket is per isolate too, and this one is a real limitation:
 * a request spread across ten isolates gets ten buckets. Edge rate limiting is
 * therefore a coarse backstop, and the enforcing limiter is the one at your
 * origin.
 */
export class EdgeGuard {
  #licenseKey;

  #apiUrl;

  #agentKind;

  #onlyPaths;

  #exceptPaths;

  #rules = null;

  #settings = {};

  #rulesFetchedAt = 0;

  #rulesTtlMs;

  #inFlight = null;

  #usable = true;

  constructor(options = {}) {
    const licenseKey = String(options.licenseKey || '');

    // The inverse of the browser SDKs' check, and for the same reason. This
    // runs on a server and needs the HMAC key that signs passports; a
    // publishable key cannot sign one, so an install given the wrong key would
    // mint passports every origin agent rejects — every visitor challenged on
    // every request, forever, with nothing in any log saying why.
    if (!licenseKey || licenseKey.startsWith('pk_')) {
      this.#usable = false;

      // eslint-disable-next-line no-console
      console.error(
        '[Relintio] Refusing to start: this runtime needs a licence key (UP_LIVE_…), not a publishable key. A publishable key cannot sign challenge passports, so every visitor would be challenged again on every request. Get a licence key from Dashboard → Deployment.',
      );
    }

    this.#licenseKey = licenseKey;
    this.#apiUrl = String(options.apiUrl || DEFAULT_API_URL).replace(/\/+$/, '');
    this.#agentKind = String(options.agentKind || 'edge').slice(0, 32);
    this.#onlyPaths = normalisePaths(options.onlyPaths);
    this.#exceptPaths = normalisePaths(options.exceptPaths);

    // How long a fetched ruleset is trusted. Lowering it costs a call to the
    // control plane per isolate per window, not per request — the single-
    // flight refresh below still collapses a burst into one call. Zero means
    // "attempt a refresh every time", which is what the tests for cache
    // survival need and what a staging environment sometimes wants.
    const ttl = Number(options.rulesTtlSeconds);
    this.#rulesTtlMs = (Number.isFinite(ttl) && ttl >= 0 ? ttl : RULES_TTL_SECONDS) * 1000;
  }

  isUsable() {
    return this.#usable;
  }

  /**
   * Assess one request.
   *
   * @param {Request} request
   * @param {{ waitUntil?: (promise: Promise<unknown>) => void, ip?: string, country?: string }} [context]
   * @returns {Promise<Response|null>} a response to send instead of running the
   *   application, or `null` to let the request through.
   */
  async protect(request, context = {}) {
    if (!this.#usable) {
      return null;
    }

    try {
      return await this.#assess(request, context);
    } catch {
      // Fails open, on every path and without exception. A security agent that
      // stops a page because it could not do its job has turned an outage of
      // ours into an outage of the customer's, which is a worse failure than
      // the one it was guarding against.
      return null;
    }
  }

  async #assess(request, context) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (!this.#shouldProtect(path)) {
      return null;
    }

    const userAgent = request.headers.get('user-agent') || '';
    const acceptLanguage = request.headers.get('accept-language') || '';
    const ip = context.ip || clientIp(request);

    // A visitor who has just solved a challenge arrives with a token in the
    // query string. Exchange it for a passport cookie and send them to the
    // clean URL — the token is single-use by virtue of being bound and
    // short-lived, and leaving it in the address bar is a link they can share.
    const upToken = url.searchParams.get('up_token');

    if (upToken) {
      return this.#exchangeToken(upToken, request, url, userAgent, acceptLanguage);
    }

    const presented = readCookie(request.headers.get('cookie'), PASSPORT_COOKIE);

    if (presented && await verifySignedPassport(presented, this.#licenseKey, userAgent, acceptLanguage)) {
      this.#report(context, 'ALLOW', 'Verified Human', { ip, path, userAgent, request, context });

      return null;
    }

    const policy = await this.#policy();

    if (!policy) {
      // Nothing to enforce yet. The first request through a cold isolate, or a
      // control plane we could not reach.
      return null;
    }

    if (isBypassed(path, policy.settings.bypass_paths)) {
      return null;
    }

    if (Array.isArray(policy.settings.whitelist_ips) && policy.settings.whitelist_ips.includes(ip)) {
      this.#report(context, 'ALLOW', 'Whitelisted IP', { ip, path, userAgent, request, context });

      return null;
    }

    const verdict = evaluate(policy.rules, {
      ip,
      path,
      userAgent,
      headers: request.headers,
    });

    if (verdict.action === 'block') {
      this.#report(context, 'BLOCK', 'Rule match', { ip, path, userAgent, request, context, score: verdict.score });

      return blockResponse();
    }

    if (verdict.action === 'challenge') {
      // A challenge the platform cannot present is a block the customer did
      // not ask for. When challenges are off for this licence, the request is
      // allowed and recorded — the score is still evidence.
      if (policy.settings.challenge_enabled === false) {
        this.#report(context, 'ALLOW', 'Challenge unavailable', { ip, path, userAgent, request, context, score: verdict.score });

        return null;
      }

      this.#report(context, 'CHALLENGE', 'Rule match', { ip, path, userAgent, request, context, score: verdict.score });

      return challengeResponse(this.#apiUrl, url);
    }

    this.#report(context, 'ALLOW', null, { ip, path, userAgent, request, context, score: verdict.score });

    return null;
  }

  async #exchangeToken(upToken, request, url, userAgent, acceptLanguage) {
    const payload = await verifySignedPassport(upToken, this.#licenseKey, userAgent, acceptLanguage);

    if (!payload) {
      // The only way to hold a valid token is to have just passed the
      // challenge, so an invalid one is a block rather than a pass-through.
      return new Response('Invalid Token', {
        status: 403,
        headers: { 'Content-Type': 'text/plain; charset=utf-8' },
      });
    }

    const ttl = clampPassportTtl(payload.ttl);
    const cookie = await mintPassport(ttl, this.#licenseKey, userAgent, acceptLanguage);
    const secure = url.protocol === 'https:';

    const clean = new URL(url);
    clean.searchParams.delete('up_token');

    return new Response(null, {
      status: 302,
      headers: {
        Location: clean.pathname + clean.search + clean.hash,
        'Set-Cookie': `${PASSPORT_COOKIE}=${cookie}; Path=/; Max-Age=${ttl}; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`,
      },
    });
  }

  #shouldProtect(path) {
    if (this.#exceptPaths.some((prefix) => path.startsWith(prefix))) {
      return false;
    }

    if (this.#onlyPaths.length === 0) {
      return true;
    }

    return this.#onlyPaths.some((prefix) => path.startsWith(prefix));
  }

  /**
   * The cached policy, refreshed when it is older than the TTL.
   *
   * Single-flight: a cold isolate taking a burst of requests makes one call to
   * the control plane, not one per request. Without this a traffic spike
   * against a fresh deployment is a self-inflicted stampede at exactly the
   * moment the control plane is least able to absorb it.
   */
  async #policy() {
    const now = Date.now();

    if (this.#rules && now - this.#rulesFetchedAt < this.#rulesTtlMs) {
      return { rules: this.#rules, settings: this.#settings };
    }

    if (!this.#inFlight) {
      this.#inFlight = this.#refresh().finally(() => {
        this.#inFlight = null;
      });
    }

    await this.#inFlight;

    return this.#rules ? { rules: this.#rules, settings: this.#settings } : null;
  }

  async #refresh() {
    let response;

    try {
      response = await this.#call('/agent/verify', {
        license_key: this.#licenseKey,
        agent_kind: this.#agentKind,
        agent_version: AGENT_VERSION,
        protocol_version: 1,
        capabilities: ['enforce:block', 'enforce:challenge', 'telemetry:v1'],
      });
    } catch {
      // Unreachable. Whatever is cached stays cached; an outage of ours must
      // not remove the customer's protection as well.
      return;
    }

    if (!response || !response.ok) {
      return;
    }

    let data;

    try {
      data = await response.json();
    } catch {
      return;
    }

    // The guard the whole fleet was missing. An answer that does not carry a
    // rules array is not a policy — it is an error envelope, an unknown
    // status, or a proxy's idea of a 200 — and applying it would replace the
    // customer's protection with nothing. An explicitly empty array *is* a
    // policy and is applied.
    if (!data || !Array.isArray(data.rules)) {
      return;
    }

    this.#rules = data.rules;
    this.#settings = extractSettings(data);
    this.#rulesFetchedAt = Date.now();
  }

  /**
   * Report one decision.
   *
   * Never awaited on the request path. `waitUntil` keeps the isolate alive
   * until the report lands where the platform provides it; without it the
   * report is best-effort, which is the correct trade — telemetry must never
   * be the reason a page is slow.
   */
  #report(context, action, reason, facts) {
    if (!reportsAction(action)) {
      return;
    }

    const promise = this.#call('/agent/log', {
      license_key: this.#licenseKey,
      action,
      reason,
      risk_score: Math.min(Math.max(Number(facts.score) || 0, 0), 100),
      ip: facts.ip,
      path: facts.path,
      user_agent: facts.userAgent,
      host: safeHost(facts.request),
      method: facts.request?.method || 'GET',
      country: facts.context?.country || countryHeader(facts.request),
      agent_kind: this.#agentKind,
      agent_version: AGENT_VERSION,
    }).catch(() => {});

    if (typeof context.waitUntil === 'function') {
      context.waitUntil(promise);
    }
  }

  async #call(endpoint, payload) {
    const body = JSON.stringify(payload);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), CONTROL_PLANE_TIMEOUT_MS);

    try {
      return await fetch(this.#apiUrl + endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Agent-Version': AGENT_VERSION,
          ...(await signingHeaders(body, this.#licenseKey)),
        },
        body,
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  }
}

/**
 * Whether one decision is one of the ones reported.
 *
 * An allow is sampled at `ALLOW_SAMPLE_RATE`; everything else goes in full.
 */
export function reportsAction(action) {
  if (String(action).toUpperCase() !== 'ALLOW') {
    return true;
  }

  return Math.random() <= ALLOW_SAMPLE_RATE;
}

function extractSettings(data) {
  return {
    bypass_paths: data.bypass_paths,
    whitelist_ips: data.whitelist_ips,
    challenge_enabled: data.challenge_enabled,
    rules_version: data.rules_version,
  };
}

function normalisePaths(value) {
  return Array.isArray(value) ? value.map(String).filter(Boolean) : [];
}

function isBypassed(path, bypassPaths) {
  return Array.isArray(bypassPaths) && bypassPaths.some((prefix) => path.startsWith(String(prefix)));
}

/**
 * The visitor's address, from whichever header the platform in front of us
 * sets. Every runtime this guard targets sits behind its own proxy, and the
 * socket address is that proxy.
 */
function clientIp(request) {
  const headers = request.headers;

  return (
    headers.get('cf-connecting-ip')
    || headers.get('x-real-ip')
    || (headers.get('x-forwarded-for') || '').split(',')[0].trim()
    || ''
  );
}

function countryHeader(request) {
  if (!request || !request.headers) {
    return 'XX';
  }

  return (
    request.headers.get('cf-ipcountry')
    || request.headers.get('x-vercel-ip-country')
    || 'XX'
  );
}

function safeHost(request) {
  try {
    return new URL(request.url).hostname;
  } catch {
    return '';
  }
}

function readCookie(header, name) {
  if (!header) {
    return null;
  }

  for (const part of String(header).split(';')) {
    const index = part.indexOf('=');

    if (index === -1) {
      continue;
    }

    if (part.slice(0, index).trim() === name) {
      return part.slice(index + 1).trim();
    }
  }

  return null;
}

function blockResponse() {
  return new Response(BLOCK_HTML, {
    status: 403,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

function challengeResponse(apiUrl, url) {
  const challenge = new URL(apiUrl.replace(/\/v1$/, '') + '/challenge');
  challenge.searchParams.set('return_url', url.toString());

  return new Response(null, {
    status: 302,
    headers: {
      Location: challenge.toString(),
      'Cache-Control': 'no-store',
    },
  });
}

const BLOCK_HTML = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Request blocked</title><style>body{background:#0a0a0a;color:#aaa;font-family:system-ui;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}.box{text-align:center;max-width:480px}h1{font-size:1.5rem;color:#fff;margin:0 0 1rem}p{color:#666;font-size:.875rem}</style></head><body><div class="box"><h1>Request blocked</h1><p>This request was blocked by the site’s security policy.</p></div></body></html>';
