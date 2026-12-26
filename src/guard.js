import {
  clampPassportTtl,
  mintPassport,
  signingHeaders,
  verifySignedPassport,
} from './crypto.js';
import { Blocklist, isWhitelisted, REASON_ADDRESS } from './blocklist.js';
import {
  LAYERS_VERSION,
  CountryCache,
  countryFromHeaders,
  claimsCrawlerName,
  crawlerClaim,
  geoVerdict,
  honeypotVerdict,
  REASON_SEO_UNVERIFIED,
  seoVerdict,
  standAsideAdvice,
  vpnVerdict,
} from './layers.js';
import {
  BODY_LIMIT,
  CAPABILITY_BODY,
  CAPABILITY_HEADERS,
  injectIntoHtml,
  obsidianHeaders,
  obsidianInjection,
} from './obsidian.js';
import { RangeSets } from './ranges.js';
import { evaluate } from './rules.js';

export const AGENT_VERSION = '1.5.1';

/**
 * How many unsettled crawler claims one isolate carries between syncs.
 *
 * Small on purpose. A claim is worth reporting once per address, the platform
 * needs a handful to corroborate anything, and an isolate is memory-bounded by
 * its host rather than by its own judgement. Anything past this is dropped: the
 * signal loses nothing that matters and the isolate keeps its ceiling.
 */
const CRAWLER_CLAIM_CEILING = 8;

/**
 * Fraction of allowed requests reported to the platform.
 *
 * Must match the platform's allow-sample rate and the same constant in every
 * other SDK. The platform multiplies a reported ALLOW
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

/**
 * What counts as a static asset.
 *
 * Every runtime carries this same list, and the platform's metering contract
 * test holds them to it, because the answer to "what does a page view cost"
 * must not depend on which install path the customer picked.
 *
 * Copied rather than imported. This file runs in an isolate with no `node:`
 * builtins and ships as its own package, so it cannot reach the Node agent's
 * `node-utils.js`, and the contract test exists precisely because a copy is
 * the kind of thing that drifts.
 */
export const STATIC_EXTENSIONS = Object.freeze([
  'css', 'js', 'mjs', 'cjs', 'map',
  'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'bmp', 'webp', 'avif',
  'woff', 'woff2', 'ttf', 'otf', 'eot',
  'mp4', 'webm', 'ogg', 'mp3', 'wav',
  'pdf',
]);

const STATIC_EXTENSION_SET = new Set(STATIC_EXTENSIONS);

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

  /**
   * The shared threat-intelligence lists, prepared for lookup.
   *
   * Per isolate, like the ruleset cache above and for the same reason. Built
   * when a policy is applied and reused across every invocation the isolate
   * serves, which is what keeps a large list off the request path.
   */
  #blocklist = new Blocklist();

  /**
   * The published crawler and provider ranges, prepared for lookup.
   *
   * This is what lets an isolate with no DNS answer the shield and the crawler
   * check at all. Before it, both stood aside on every request unless the
   * caller happened to have a resolver of its own and passed the facts in.
   */
  #ranges = new RangeSets();

  /**
   * Crawler claims this isolate could not settle, waiting for the next sync.
   *
   * An isolate has no resolver, so a client wearing a crawler's name at an
   * address no published range covers is admitted and nothing more can be said
   * about it here. The platform has DNS and no request waiting on it, so the
   * address and the name it claimed are handed over on the next refresh and
   * checked there. Nothing is sent from the request path: this is a map write,
   * and a control plane that is down costs a claim nobody reads.
   *
   * Keyed by address, so a crawler name worn by a thousand requests from one
   * address is one claim. Bounded, because an isolate that saw a flood of them
   * must not grow a map instead of dropping the ones it cannot carry: the
   * signal is worth having and is not worth memory.
   */
  #claims = new Map();

  /**
   * The geo fence, the VPN shield, SEO Safety and Obsidian, as last refreshed.
   *
   * Null before a policy carrying them has arrived, and null means all four
   * stand aside, which is what this guard did before it could read them.
   */
  #layers = null;

  /**
   * Countries resolved for addresses this isolate has seen.
   *
   * Per isolate, like the ruleset cache and for the same reason. Filled through
   * `waitUntil` after the response has gone out, never on the request path.
   */
  #countries = new CountryCache();

  /** One line per reason, not one per request. */
  #warned = new Set();

  /**
   * A callback given every decision, before the sampling gate.
   *
   * The report to the platform samples clean traffic at one percent, which is
   * right for a meter and wrong for an operator who wants their own complete
   * log at the edge. This is the seam for that, and it is also how the
   * cross-runtime layer suite reads back which layer decided.
   */
  #onDecision = null;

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

    this.#onDecision = typeof options.onDecision === 'function' ? options.onDecision : null;
  }

  /**
   * Apply a /agent/verify body without making the call.
   *
   * The same path a refresh takes, exposed so a deployment can seed a policy
   * from a build-time artefact and so the cross-runtime layer suite can drive
   * this guard without a control plane in front of it. False for a body that is
   * not a policy, and a body that is not a policy never replaces one that is.
   */
  applyPolicy(data) {
    const body = typeof data === 'string' ? JSON.parse(data) : data;

    if (!body || !Array.isArray(body.rules)) {
      return false;
    }

    this.#rules = body.rules;
    this.#settings = extractSettings(body);
    this.#layers = body.layers && typeof body.layers === 'object' ? body.layers : null;
    this.#blocklist.apply(body);
    this.#ranges.apply(body);
    this.#rulesFetchedAt = Date.now();

    return true;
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
      // Recorded rather than silent, and under the code the rest of the fleet
      // uses. An operator who cannot see that their bypass list is what let a
      // request through cannot tell it apart from a rule that failed to match,
      // which is the difference they most often need.
      this.#report(context, 'ALLOW', 'Bypass Path', {
        ip, path, userAgent, request, context, reasonCode: 'bypass_path',
      });

      return null;
    }

    const isStatic = isStaticPath(path);
    const facts = this.#layerFacts(request, context, { ip, userAgent, path, isStatic });

    // The first layer that stood aside, and why.
    //
    // A stand-aside is not a verdict, so the pipeline carries on past it. It is
    // still the most interesting thing that happened to a request nothing else
    // decided about, so it is carried to the end and reported there. Reporting
    // nothing is what let a fence that could resolve no country at all look
    // exactly like a fence that matched nobody.
    let standAside = null;
    const note = (reason) => {
      if (standAside === null) {
        standAside = reason;
        this.#warnOnce(reason);
      }
    };

    // The trap paths, immediately after the bypass list. A client that followed
    // an invisible link nothing renders is not a visitor, and the watch list is
    // wider than the one path this licence plants because a crawler that queued
    // a link under an earlier release still has it in flight.
    const trap = honeypotVerdict(this.#layers, path);

    if (trap !== null) {
      this.#report(context, 'BLOCK', 'Honeypot Trap', { ip, path, userAgent, request, context, reasonCode: trap.reason });

      return blockResponse();
    }

    if (isWhitelisted(ip, policy.settings.whitelist_ips)) {
      this.#report(context, 'ALLOW', 'Whitelisted IP', { ip, path, userAgent, request, context });

      return null;
    }

    // SEO Safety, ahead of the shared list, which is where the thin-wire agents
    // put it: a crawler the customer wants is admitted before anything compiled
    // from what other sites saw can refuse it.
    const seo = seoVerdict(this.#layers, this.#ranges, facts, isStatic);

    if (seo !== null) {
      if (seo.action === 'aside') {
        note(seo.reason);
        this.#noteCrawlerClaim(seo.reason, ip, userAgent);
      } else if (seo.action === 'allow') {
        this.#report(context, 'ALLOW', 'SEO Safety', { ip, path, userAgent, request, context, reasonCode: seo.reason });

        return null;
      } else {
        this.#report(context, 'BLOCK', 'SEO Safety', { ip, path, userAgent, request, context, reasonCode: seo.reason });

        return blockResponse();
      }
    }

    // The shared blocklist, after the licence's own release valves and ahead of
    // the customer's rules, which is where every other agent on the fleet puts
    // it. A request refused here is refused for the same reason everywhere, and
    // the entry a customer reads in their event log does not say which runtime
    // wrote it.
    const refused = this.#blocklist.reasonFor(ip);

    if (refused === REASON_ADDRESS) {
      this.#report(
        context,
        'BLOCK',
        'Global Blocklist',
        { ip, path, userAgent, request, context, reasonCode: refused },
      );

      return blockResponse();
    }

    // The geo fence sits between the address list and the range list, because
    // that is where the thin wire puts it. A visitor in a blocked range and a
    // fenced country is refused for the country.
    const fence = geoVerdict(this.#layers, facts, isStatic);

    if (fence !== null) {
      if (fence.action === 'block') {
        this.#report(context, 'BLOCK', 'Geo Firewall', { ip, path, userAgent, request, context, reasonCode: fence.reason });

        return geoBlockResponse();
      }

      note(fence.reason);
    }

    if (refused !== null) {
      this.#report(
        context,
        'BLOCK',
        'Blocked CIDR',
        { ip, path, userAgent, request, context, reasonCode: refused },
      );

      return blockResponse();
    }

    // The VPN and proxy shield, after the shared lists and ahead of the
    // customer's own rules.
    const shield = vpnVerdict(this.#layers, this.#ranges, facts, isStatic);

    if (shield !== null) {
      if (shield.action === 'block') {
        this.#report(context, 'BLOCK', 'VPN/Proxy', { ip, path, userAgent, request, context, reasonCode: shield.reason });

        return blockResponse();
      }

      note(shield.reason);
    }

    const verdict = evaluate(policy.rules, {
      ip,
      path,
      userAgent,
      headers: request.headers,
    }, policy.settings.enforcement);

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

    // Only when nothing else has anything to say. A rule that decided reports
    // without a code, which is what it has always done.
    this.#report(context, 'ALLOW', null, {
      ip, path, userAgent, request, context, score: verdict.score, reasonCode: standAside ?? undefined,
    });

    return null;
  }

  /**
   * The layer facts for one request.
   *
   * The country comes from the platform's own header first, which costs
   * nothing and is where essentially all of it comes from at the edge, then
   * from the per-isolate cache. A miss leaves the country unresolved and queues
   * the lookup behind `waitUntil`, so the request in flight never waits on the
   * control plane and the fence stands aside rather than refusing on an answer
   * nobody has yet.
   *
   * The reverse DNS name and the crawler verification come from the caller or
   * not at all: an isolate has no DNS. The two layers that need them stand
   * aside and say so.
   */
  #layerFacts(request, context, { ip, userAgent, path, isStatic }) {
    const facts = {
      ip,
      userAgent,
      path,
      country: context.country || countryFromHeaders(request.headers),
      rdns: context.rdns ?? null,
      crawlerVerified: context.crawlerVerified ?? null,
    };

    if (!this.#layers || isStatic || facts.country) {
      return facts;
    }

    const fenced = Array.isArray(this.#layers.geo_countries) && this.#layers.geo_countries.length > 0;

    if (!fenced) {
      return facts;
    }

    const cached = this.#countries.get(ip);

    if (cached !== undefined) {
      facts.country = cached;

      return facts;
    }

    // Marked as in flight before the lookup starts, so a burst from one address
    // costs one call rather than one per request. The marker is an unresolved
    // entry, which is also what the fence reads as "stand aside".
    this.#countries.set(ip, null);

    if (typeof context.waitUntil === 'function') {
      context.waitUntil(this.#resolveCountry(ip));
    }

    return facts;
  }

  /**
   * Resolve one address's country, after the response has gone out.
   *
   * Only ever called through `waitUntil`. A platform that provides no
   * `waitUntil` gets no resolution at all rather than a lookup on the request
   * path, which is the correct trade: the fence still applies to every visitor
   * whose country the platform reports in a header, and that is nearly all of
   * them.
   */
  async #resolveCountry(ip) {
    try {
      const response = await this.#call('/agent/geo-lookup', {
        license_key: this.#licenseKey,
        ip,
      });

      if (!response || !response.ok) {
        return;
      }

      const data = await response.json();
      const code = String(data?.country || '').trim().toUpperCase();

      // XX is what the platform answers when it has no record.
      this.#countries.set(ip, code.length === 2 && code !== 'XX' ? code : null);
    } catch {
      // Left unresolved for the short lifetime the cache gives a miss, and
      // tried again on a later request. It never turns into a refusal.
    }
  }

  /** Say it once, on the platform's own log. */
  #warnOnce(reason) {
    if (this.#warned.has(reason)) {
      return;
    }

    this.#warned.add(reason);

    // eslint-disable-next-line no-console
    console.warn(`[Relintio] ${standAsideAdvice(reason)}`);
  }

  /** The layer policy in force, or null when none has been refreshed. */
  layers() {
    return this.#layers;
  }

  /**
   * What this install can do with the Obsidian layer.
   *
   * `body` where the guard is the handler and builds the response, which is the
   * Supabase Edge Function shape. `headers` where it is middleware in front of
   * an origin whose body it never sees, which is the Vercel shape. The agent
   * kind is what tells the two apart, and saying which is what keeps a customer
   * from assuming the wrong one.
   */
  obsidianCapability() {
    return this.#agentKind === 'vercel' ? CAPABILITY_HEADERS : CAPABILITY_BODY;
  }

  /**
   * Shape an outgoing response.
   *
   * Call this with the response your function is about to return. It sets the
   * security headers the policy asks for and, where the body is in reach,
   * appends the injection to an HTML one. It can neither refuse nor delay
   * anything: every path that cannot inject returns the response it was given.
   */
  async shapeResponse(response, path = '') {
    try {
      const layers = this.#layers;
      const headers = obsidianHeaders(layers);

      for (const [name, value] of Object.entries(headers)) {
        if (!response.headers.has(name)) {
          response.headers.set(name, value);
        }
      }

      const injection = obsidianInjection(layers);

      // Never on an asset. This appends markup to a response body, which is
      // correct for a document and corruption for a PNG.
      if (injection === '' || isStaticPath(path) || this.obsidianCapability() !== CAPABILITY_BODY) {
        return response;
      }

      const contentType = response.headers.get('content-type');

      if (!String(contentType || '').toLowerCase().includes('text/html')) {
        return response;
      }

      // A compressed body cannot have markup spliced into it.
      const encoding = String(response.headers.get('content-encoding') || '').toLowerCase();

      if (encoding !== '' && encoding !== 'identity') {
        return response;
      }

      const length = Number(response.headers.get('content-length'));

      if (Number.isFinite(length) && length > BODY_LIMIT) {
        return response;
      }

      const body = await response.text();

      if (body.length > BODY_LIMIT) {
        return new Response(body, response);
      }

      const shaped = new Response(injectIntoHtml(body, contentType, injection), response);

      // A stale Content-Length truncates the page in the browser.
      if (shaped.headers.has('content-length')) {
        shaped.headers.delete('content-length');
      }

      return shaped;
    } catch {
      return response;
    }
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

  /**
   * Remember a crawler claim this isolate could not settle.
   *
   * Three gates, and each is doing work. The stand-aside has to be the crawler
   * one, because that is the only case where a claim went unanswered. The
   * published set has to be fresh enough for an ABSENCE to still mean
   * something, because a set a fortnight old lacks whatever was added last week
   * and reporting from one would be reporting the age of the file. And the
   * address must not already be a confirmed spoofer, because the fleet has the
   * conclusion and does not need it again.
   *
   * What is kept is the address and the crawler name claimed, which is what the
   * platform needs to know which check to run. No path, no header, no visitor
   * detail: none of it would make the answer better and all of it would be a
   * visitor's data leaving the edge for no reason.
   */
  #noteCrawlerClaim(reason, ip, userAgent) {
    if (reason !== REASON_SEO_UNVERIFIED || !ip) {
      return;
    }

    if (!this.#ranges.missIsEvidence() || this.#ranges.confirmedSpoofer(ip)) {
      return;
    }

    if (this.#claims.has(ip) || this.#claims.size >= CRAWLER_CLAIM_CEILING) {
      return;
    }

    const claim = crawlerClaim(userAgent);

    if (claim !== null) {
      this.#claims.set(ip, claim);
    }
  }

  /**
   * The claims collected since the last sync, cleared as they are handed over.
   *
   * Cleared whether or not the sync that carries them succeeds. A claim is a
   * courtesy rather than a debt: an isolate that keeps re-sending the ones it
   * could not deliver would spend an outage growing a queue, and the same
   * addresses will claim the same names again on the next request anyway.
   */
  #drainCrawlerClaims() {
    if (this.#claims.size === 0) {
      return [];
    }

    const claims = [...this.#claims].map(([ip, claim]) => ({ ip, claim }));

    this.#claims.clear();

    return claims;
  }

  async #refresh() {
    let response;

    try {
      response = await this.#call('/agent/verify', {
        license_key: this.#licenseKey,
        agent_kind: this.#agentKind,
        agent_version: AGENT_VERSION,
        protocol_version: 1,
        capabilities: [
          'enforce:block', 'enforce:challenge', 'telemetry:v1', 'blocklist',
          'geo', 'vpn_shield', 'seo_safety', `obsidian:${this.obsidianCapability()}`,
          'published_ranges',
        ],
        // And this is how the guard asks for the four layers. One that does not
        // send it is answered without them, so a deployment that predates this
        // release receives a byte-identical payload.
        layers_version: LAYERS_VERSION,
        // And this is how it asks for the published ranges, which are what let
        // an isolate answer the shield and the crawler check without any DNS.
        // The number is the content version already held rather than a contract
        // number, so every refresh after the first is answered with null.
        ranges_version: this.#ranges.version,
        // Sending this is how the guard asks for the shared blocklist at all.
        // The control plane holds the lists back from an agent that does not,
        // and echoing the version already held is what turns every later
        // refresh into a delta rather than the whole feed again.
        blocked_ips_version: this.#blocklist.version,
        // Whatever this isolate could not settle for itself, handed over here
        // and nowhere else. Drained rather than copied: a claim the control
        // plane never received is one this isolate will see again and collect
        // again, and one it did receive must not be sent for ever.
        crawler_claims: this.#drainCrawlerClaims(),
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
    // Replaced with whatever this policy carried, including nothing. A control
    // plane that stops sending the block is one whose layers no longer apply.
    this.#layers = data.layers && typeof data.layers === 'object' ? data.layers : null;
    this.#blocklist.apply(data);
    this.#ranges.apply(data);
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
    // Ahead of everything below, including the asset gate and the sampler. What
    // the platform meters and what an operator wants in their own log are two
    // different questions, and answering the first must not silently answer the
    // second.
    if (this.#onDecision) {
      try {
        this.#onDecision(String(action).toUpperCase(), facts.reasonCode ?? null, {
          ip: facts.ip, path: facts.path, userAgent: facts.userAgent, reason,
        });
      } catch {
        // A caller's logger must never be able to stop a request.
      }
    }

    // An asset that came back clean is not a security event.
    //
    // It is the single largest thing on the bill if it is treated as one: a
    // page view is one document and many subresources, and none of those is a
    // decision anybody would pay to have made.
    //
    // Reporting only, and `#shouldProtect` is untouched: an asset is still run
    // through the ruleset, and a block or a challenge on one still reports in
    // full below, because that is a decision and it is the evidence a rule
    // fired. Deliberately ahead of the sampling gate, because the platform
    // multiplies a reported ALLOW back up by ALLOW_SAMPLE_RATE, which would
    // put sampled asset traffic back on the meter at close to full size.
    if (String(action).toUpperCase() === 'ALLOW' && isStaticPath(facts.path)) {
      return;
    }

    if (!reportsAction(action)) {
      return;
    }

    const promise = this.#call('/agent/log', {
      license_key: this.#licenseKey,
      action,
      reason,
      // The layer that decided, named the way every runtime names it. Absent
      // for a rule match, which is what it has always been.
      reason_code: facts.reasonCode ?? undefined,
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

/**
 * Whether a path is a static asset.
 *
 * A suffix match, with any query string stripped first so `/a.png?v=2` is an
 * asset. `/a.png/../admin` is not, because that path does not end in the
 * extension: the check is on the last segment as written, and it decides what
 * gets reported rather than what gets enforced, so a path that dodges it costs
 * a log line and never a rule.
 */
export function isStaticPath(path) {
  const pathOnly = String(path || '').split('?')[0];
  const dot = pathOnly.lastIndexOf('.');

  if (dot === -1) {
    return false;
  }

  return STATIC_EXTENSION_SET.has(pathOnly.slice(dot + 1).toLowerCase());
}

function extractSettings(data) {
  return {
    bypass_paths: data.bypass_paths,
    whitelist_ips: data.whitelist_ips,
    challenge_enabled: data.challenge_enabled,
    rules_version: data.rules_version,

    // What a running total of rule scores escalates to. Read by name and
    // undefined when absent, so a control plane that does not send it leaves
    // the verdict to each rule's own action.
    enforcement: data.enforcement,
  };
}

function normalisePaths(value) {
  return Array.isArray(value) ? value.map(String).filter(Boolean) : [];
}

function isBypassed(path, bypassPaths) {
  return Array.isArray(bypassPaths) && bypassPaths.some((prefix) => {
    const value = String(prefix).trim();

    return value !== '' && path.startsWith(value);
  });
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

/**
 * A geo refusal, kept separate from the security block page so a regional
 * policy does not accuse anybody of anything.
 *
 * `X-Robots-Tag` because a crawler that hits the fence must not index the
 * refusal in place of the page, which is the same header the thin-wire agents
 * set on theirs.
 */
function geoBlockResponse() {
  return new Response(GEO_BLOCK_HTML, {
    status: 403,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Robots-Tag': 'noindex, nofollow, noarchive',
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

const GEO_BLOCK_HTML = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow"><title>Not available in your region</title><style>body{background:#0a0a0a;color:#aaa;font-family:system-ui;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}.box{text-align:center;max-width:480px}h1{font-size:1.5rem;color:#fff;margin:0 0 1rem}p{color:#666;font-size:.875rem}</style></head><body><div class="box"><h1>Not available in your region</h1><p>This site is not currently served to visitors in your location.</p></div></body></html>';

const BLOCK_HTML = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Request blocked</title><style>body{background:#0a0a0a;color:#aaa;font-family:system-ui;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}.box{text-align:center;max-width:480px}h1{font-size:1.5rem;color:#fff;margin:0 0 1rem}p{color:#666;font-size:.875rem}</style></head><body><div class="box"><h1>Request blocked</h1><p>This request was blocked by the site’s security policy.</p></div></body></html>';
