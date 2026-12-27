/**
 * Geo fencing, the VPN and proxy shield, SEO Safety and the Obsidian output
 * layer, for an edge isolate.
 *
 * None of the four reached this guard. A customer could author a geo fence in
 * the dashboard, save it, watch it sync and see nothing happen here, with no
 * event saying the layer had been skipped. The block is opted into by echoing
 * `layers_version`, so a deployment that predates this file receives the
 * payload it always received.
 *
 * THE WHOLE FAMILY IS FAIL-OPEN, and in an isolate that constraint is sharper
 * than anywhere else. There is no disk to cache on and no process to keep a
 * cache warm across, so a lookup on the request path would be paid again on
 * every cold start, on the visitor's time, against a control plane that may be
 * the thing that is down. Nothing here makes a network call: the country and
 * the visitor's reverse DNS name arrive already resolved, and a value that
 * could not be resolved stands its layer aside with a reason code rather than
 * deciding anything.
 *
 * WHAT THIS RUNTIME CAN RESOLVE. The country, for free, out of the header the
 * platform in front of the isolate already sets, which is where essentially all
 * of it comes from at the edge. A miss is filled through `waitUntil` after the
 * response has gone out, into a per-isolate cache that later requests read, so
 * the resolution never sits between a visitor and their page. There is no DNS
 * in an isolate at all, so the reverse DNS name and the crawler verification
 * are supplied by the caller or not at all, and the two layers that need them
 * stand aside and say so.
 *
 * Written to contracts/policy-layers-v1.json.
 */

/** The layer contract this guard implements, echoed on every refresh. */
export const LAYERS_VERSION = 2;

export const REASON_HONEYPOT = 'honeypot';
export const REASON_SEO_SAFETY = 'seo_safety';
export const REASON_SEO_DISABLED_CRAWLER = 'seo_disabled_crawler';
export const REASON_FAKE_CRAWLER = 'fake_crawler';
export const REASON_SEO_UNVERIFIED = 'seo_unverified';
export const REASON_GEO_SOFT = 'geo_soft';
export const REASON_GEO_UNDETERMINED = 'geo_undetermined';
export const REASON_VPN_PROXY = 'vpn_proxy';
export const REASON_VPN_UNRESOLVED = 'vpn_unresolved';

/**
 * The user-agent names a client can claim.
 *
 * Not a disclosure and not the scored keyword list: these name the crawlers a
 * site wants, every one is published by its own operator, and a client
 * borrowing one of these names fails verification and is refused harder than an
 * anonymous one would be. duckduckbot marks the list as this one rather than
 * the scored one.
 */
export const CRAWLER_TOKENS = Object.freeze([
  'googlebot', 'bingbot', 'yandex', 'baiduspider', 'duckduckbot', 'slurp',
  'applebot', 'facebookexternalhit', 'twitterbot', 'linkedinbot', 'pinterestbot',
]);

/**
 * Preview bots that fetch page metadata for link unfurling. They run on cloud
 * infrastructure without consistent reverse DNS, so they are admitted by name
 * while SEO safety is on and never counted as fake crawlers.
 */
export const SOCIAL_PREVIEW_TOKENS = Object.freeze([
  'slackbot', 'slack-imgproxy', 'discordbot', 'telegrambot', 'whatsapp',
]);

/** The reverse DNS suffixes a verified crawler resolves under. */
export const SEO_HOSTS = Object.freeze([
  'googlebot.com', 'google.com', 'search.msn.com',
  'yandex.ru', 'yandex.net', 'yandex.com',
  'crawl.yahoo.net', 'yahoo.com',
  'baidu.com', 'baidu.jp',
  'naver.com', 'seznam.cz', 'sogou.com',
  'duckduckgo.com', 'bing.com',
  'facebookexternalhit.com', 'facebook.com',
  'twitterbot.com', 'twitter.com',
  'linkedinbot.com', 'linkedin.com',
  'applebot.apple.com', 'apple.com',
  'pinterestbot.com', 'pinterest.com',
]);

/**
 * The headers a fronting platform sets, first non-empty wins.
 *
 * Read as sent. There is no check that the request came from the platform's own
 * edge, so an origin reachable directly lets a client pick its own country.
 * Firewall the origin before relying on geo fencing for anything that matters.
 */
export const COUNTRY_HEADERS = Object.freeze([
  'cf-ipcountry', 'x-vercel-ip-country', 'x-country-code',
  'x-azure-geo-country-pc', 'x-appengine-country', 'geoip-country-code',
  'x-geo-country', 'ci-geoip-country-code',
]);

/** A layer decided nothing, and there is nothing to record. */
const NOTHING = null;

function pathOnly(path) {
  const value = String(path || '');
  const at = value.indexOf('?');

  return at >= 0 ? value.slice(0, at) : value;
}

/**
 * The trap paths. Compared whole rather than by prefix: a path that merely
 * starts like the trap is a different path, and a prefix match would refuse a
 * legitimate route sharing the first characters.
 */
export function honeypotVerdict(layers, path) {
  if (!layers || !Array.isArray(layers.honeypot_watch_paths)) {
    return NOTHING;
  }

  const here = pathOnly(path);

  return layers.honeypot_watch_paths.some((entry) => entry && entry === here)
    ? { action: 'block', reason: REASON_HONEYPOT }
    : NOTHING;
}

/**
 * SEO Safety, after the licence's own allowlist and ahead of the shared
 * blocklist, so a crawler a customer wants is admitted before anything compiled
 * from what other sites saw can refuse it.
 *
 * Never evaluated for a static asset: a crawler admitted to fetch the page does
 * not need re-identifying to fetch the stylesheet.
 */
function matchesAnyToken(agent, tokens) {
  if (!Array.isArray(tokens) || tokens.length === 0) {
    return false;
  }

  return tokens.some((token) => token && agent.includes(String(token).toLowerCase()));
}

function botActionVerdict(prefix, action) {
  const normalized = String(action || 'allow').toLowerCase();

  if (normalized === 'block') {
    return { action: 'block', reason: `${prefix}_block` };
  }
  if (normalized === 'challenge') {
    return { action: 'block', reason: `${prefix}_challenge` };
  }
  if (normalized === 'log') {
    return { action: 'allow', reason: `${prefix}_log` };
  }

  return { action: 'allow', reason: `${prefix}_allow` };
}

/**
 * Separated 6-class bot & scanner policy (contracts/policy-layers-v2.json).
 * Runs ahead of v1 seo_enabled when layers.bot_policy_explicit is true.
 */
function botPolicyVerdict(layers, ranges, facts, agent) {
  if (agent === '') {
    return NOTHING;
  }

  // 1. Vulnerability & attack scanners
  if (matchesAnyToken(agent, layers.sig_malicious_scanners)) {
    return botActionVerdict('malicious_scanner', layers.bot_action_malicious_scanners);
  }

  // 2. Search engine crawlers (IP/rDNS or published-range verified; spoofers -> bad_bots; unverified -> fail-open)
  const claimsSearch = matchesAnyToken(agent, layers.sig_google_search)
    || matchesAnyToken(agent, layers.sig_search_crawlers);

  if (claimsSearch) {
    let verified = facts.crawlerVerified;
    if ((verified === null || verified === undefined) && ranges && ranges.publishedCrawler(facts.ip)) {
      verified = true;
    }
    if ((verified === null || verified === undefined) && ranges && ranges.confirmedSpoofer(facts.ip)) {
      verified = false;
    }
    if (verified === null || verified === undefined) {
      return { action: 'aside', reason: REASON_SEO_UNVERIFIED };
    }
    if (verified === true) {
      return botActionVerdict('search_crawler', layers.bot_action_search_crawlers);
    }

    return botActionVerdict('bad_bot', layers.bot_action_bad_bots);
  }

  // 3. AI crawlers & assistants
  if (matchesAnyToken(agent, layers.sig_ai_bots)) {
    return botActionVerdict('ai_bot', layers.bot_action_ai_bots);
  }

  // 4. Legitimate SEO & uptime scanners
  if (matchesAnyToken(agent, layers.sig_seo_scanners)) {
    return botActionVerdict('seo_scanner', layers.bot_action_seo_scanners);
  }

  // 5. Platform & social bots
  if (matchesAnyToken(agent, layers.sig_platform_bots)) {
    return botActionVerdict('platform_bot', layers.bot_action_platform_bots);
  }

  // 6. Bad & unverified automated bots
  if (matchesAnyToken(agent, layers.sig_bad_bots)) {
    return botActionVerdict('bad_bot', layers.bot_action_bad_bots);
  }

  return NOTHING;
}

export function seoVerdict(layers, ranges, facts, isStatic) {
  if (!layers || isStatic) {
    return NOTHING;
  }

  const agent = String(facts.userAgent || '').toLowerCase();

  if (layers.bot_policy_explicit === true) {
    return botPolicyVerdict(layers, ranges, facts, agent);
  }

  const claims = CRAWLER_TOKENS.some((token) => agent.includes(token));

  // The one answer, from whichever evidence has it.
  //
  // A completed reverse DNS answer wins where the caller supplied one, because
  // forward-confirmed reverse DNS is live, per-address and cannot be produced
  // without control of the operator's own DNS, while a published range list is
  // a snapshot that can be a day old. The published set answers where nothing
  // else did, which in an isolate is every request.
  //
  // Consulted only for a client wearing a crawler's name. A published range is
  // evidence about a claim, not a general allowlist, and reading it as one
  // would turn an operator's shared range into a way past the fence for
  // anything else inside it.
  let verified = facts.crawlerVerified;

  if ((verified === null || verified === undefined)
    && claims
    && ranges
    && ranges.publishedCrawler(facts.ip)) {
    verified = true;
  }

  // The operator's own published range is read first, so an address in both is
  // the operator's. A confirmed spoofer is not a new kind of evidence: it is the
  // same forward-confirmed reverse DNS answer, taken by the half of the
  // arrangement that owns a resolver and published for the half that does not.
  if ((verified === null || verified === undefined)
    && claims
    && ranges
    && ranges.confirmedSpoofer(facts.ip)) {
    verified = false;
  }

  if (layers.seo_enabled) {
    if (verified === true) {
      return { action: 'allow', reason: REASON_SEO_SAFETY };
    }

    return SOCIAL_PREVIEW_TOKENS.some((token) => agent.includes(token))
      ? { action: 'allow', reason: REASON_SEO_SAFETY }
      : NOTHING;
  }

  if (!claims) {
    return NOTHING;
  }

  // Nothing answered. Verification was not supplied and no published range
  // covers this address, and neither of those is a negative: refusing here
  // would be refusing because a lookup has not answered or a set was missing,
  // which this family does not do.
  if (verified === null || verified === undefined) {
    return { action: 'aside', reason: REASON_SEO_UNVERIFIED };
  }

  // A verified crawler is refused softly: it is the crawler it says it is and
  // the customer has switched search access off. One wearing a name that is not
  // its own is refused hard, and only a resolver reaches that, whether the
  // caller supplied the answer or the platform published one: a miss against a
  // published set left this unanswered above, because the copy in hand can be a
  // day behind its publisher.
  return verified
    ? { action: 'block', reason: REASON_SEO_DISABLED_CRAWLER }
    : { action: 'block', reason: REASON_FAKE_CRAWLER };
}

/**
 * The geo fence, between the shared address list and the shared range list,
 * which is where the thin-wire agents put it.
 *
 * A refusal is soft. Being in the wrong country is a policy outcome rather than
 * evidence of anything, and `geo_soft` is not on the platform's auto-ban list,
 * so a fenced visitor never reaches the shared blocklist.
 */
export function geoVerdict(layers, facts, isStatic) {
  if (!layers || isStatic || !Array.isArray(layers.geo_countries) || layers.geo_countries.length === 0) {
    return NOTHING;
  }

  const country = String(facts.country || '').trim().toUpperCase();

  // The thin wire refuses an unresolved country under an allowlist. This guard
  // does not, on either mode: a country that did not resolve is a lookup that
  // did not answer, and refusing on it would make a platform that strips a
  // header into an outage. The condition is recorded under the same code the
  // thin wire records it under.
  if (country === '' || country === 'XX') {
    return { action: 'aside', reason: REASON_GEO_UNDETERMINED };
  }

  const listed = layers.geo_countries.some(
    (entry) => String(entry || '').trim().toUpperCase() === country,
  );

  const refused = String(layers.geo_mode || '').toLowerCase() === 'whitelist' ? !listed : listed;

  return refused ? { action: 'block', reason: REASON_GEO_SOFT } : NOTHING;
}

/**
 * The VPN and proxy shield, after the shared lists and ahead of the customer's
 * own rules.
 *
 * A match blocks. The Node agent challenges instead, which predates this file
 * and is documented as a divergence; a challenge is a control-plane round trip
 * on the request path, and this family may not put one there.
 */
export function vpnVerdict(layers, ranges, facts, isStatic) {
  if (!layers || isStatic || !layers.vpn_enabled) {
    return NOTHING;
  }

  const domains = Array.isArray(layers.proxy_domains) ? layers.proxy_domains : [];
  const published = Boolean(ranges && ranges.usable());

  if (domains.length === 0 && !published) {
    // Nothing configured and nothing published. The shield has no evidence of
    // any kind, which is not the same as evidence that came back empty.
    return NOTHING;
  }

  const name = facts.rdns ? String(facts.rdns).toLowerCase() : '';

  if (name !== '') {
    const matched = domains.some((domain) => {
      const entry = String(domain || '').trim().toLowerCase();

      return entry !== '' && name.includes(entry);
    });

    if (matched) {
      return { action: 'block', reason: REASON_VPN_PROXY };
    }
  }

  // The published prefixes, which are the shield's other evidence and the only
  // one an isolate can read for itself. Refused under the same reason code as a
  // proxy name, because a customer reading their event log is being told their
  // shield refused a visitor and not which piece of evidence got there first.
  if (ranges && ranges.publishedProvider(facts.ip)) {
    return { action: 'block', reason: REASON_VPN_PROXY };
  }

  // No reverse DNS name and no published range covering the address. A miss
  // against a published set is silence rather than a clean bill, so the shield
  // records that it could not answer.
  return name === '' ? { action: 'aside', reason: REASON_VPN_UNRESOLVED } : NOTHING;
}

/**
 * Whether a reverse DNS name resolves under one of the published crawler hosts.
 * Exposed for a caller that has a resolver an isolate does not.
 */
export function isVerifiedCrawlerName(rdns) {
  const name = String(rdns || '').trim().replace(/\.+$/, '').toLowerCase();

  return SEO_HOSTS.some((host) => name === host || name.endsWith(`.${host}`));
}

/**
 * Whether a user agent wears one of the crawler names, which is what makes
 * verification worth paying for at all.
 */
export function claimsCrawlerName(userAgent) {
  const agent = String(userAgent || '').toLowerCase();

  return CRAWLER_TOKENS.some((token) => agent.includes(token));
}

/**
 * Which crawler name a user agent wears, or `null`.
 *
 * The token rather than the whole user agent string, because that is all the
 * platform needs to know which claim to check and it is the only part of a
 * visitor-controlled header worth carrying off this isolate at all.
 */
export function crawlerClaim(userAgent) {
  const agent = String(userAgent || '').toLowerCase();

  return CRAWLER_TOKENS.find((token) => agent.includes(token)) ?? null;
}

/** The country a fronting platform reported, or `null`. */
export function countryFromHeaders(headers) {
  if (!headers || typeof headers.get !== 'function') {
    return null;
  }

  for (const name of COUNTRY_HEADERS) {
    const value = String(headers.get(name) || '').trim();

    if (value === '') {
      continue;
    }

    const code = value.slice(0, 2).toUpperCase();

    // XX is what the platform answers when it has no record, so it is not a
    // country and must not be compared against a fence as though it were.
    if (code !== 'XX') {
      return code;
    }
  }

  return null;
}

/** What an operator should do about a layer that keeps standing aside. */
export function standAsideAdvice(reason) {
  if (reason === REASON_GEO_UNDETERMINED) {
    return 'The visitor country could not be determined, so geo rules did not apply to this request. '
      + 'Vercel sets x-vercel-ip-country and Cloudflare sets cf-ipcountry; if neither reaches this '
      + 'function, pass a country in the guard context. Decisions taken while the country is unknown '
      + 'are recorded as `geo_undetermined`.';
  }

  if (reason === REASON_VPN_UNRESOLVED) {
    return 'The VPN and proxy shield is on and neither piece of evidence answered for this visitor. '
      + 'The published provider ranges cover it in neither direction, or the policy carries none and '
      + 'the set has aged out. Check that the guard is refreshing its policy, or pass the visitor '
      + 'reverse DNS name in the guard context. Decisions taken while it is unresolved are recorded '
      + 'as `vpn_unresolved`.';
  }

  if (reason === REASON_SEO_UNVERIFIED) {
    return 'SEO Safety is off and a client claiming to be a crawler could not be verified, so it was '
      + 'allowed rather than refused. No published crawler range covers it and an edge isolate has no '
      + 'DNS resolver of its own. Check that the guard is refreshing its policy, or pass the '
      + 'verification in the guard context. Decisions taken while it is unverified are recorded as '
      + '`seo_unverified`.';
  }

  return `A protection layer stood aside on this request: ${reason}.`;
}

/**
 * The country cache an isolate can actually keep.
 *
 * A Map on the module, bounded and evicted oldest-first, holding the same two
 * lifetimes every runtime uses: a day for a resolved answer, minutes for one
 * that could not be resolved. It survives for as long as the isolate does and
 * no longer, which is exactly why the uncached path must stand aside rather
 * than reach the network: a platform that spins up an isolate per burst would
 * otherwise pay for a lookup on the first request of every one of them.
 */
export class CountryCache {
  #entries = new Map();

  #limit;

  constructor(limit = 5000) {
    this.#limit = limit;
  }

  /** The cached country, or `undefined` when nothing is held for this address. */
  get(ip) {
    const entry = this.#entries.get(ip);

    if (!entry) {
      return undefined;
    }

    if (entry.until <= Date.now()) {
      this.#entries.delete(ip);

      return undefined;
    }

    return entry.country;
  }

  /** True when a lookup for this address is already in flight or answered. */
  has(ip) {
    return this.get(ip) !== undefined;
  }

  set(ip, country) {
    // Oldest-first, which a Map gives for free: insertion order is iteration
    // order, so the first key is the oldest.
    if (this.#entries.size >= this.#limit) {
      const oldest = this.#entries.keys().next();

      if (!oldest.done) {
        this.#entries.delete(oldest.value);
      }
    }

    this.#entries.set(ip, {
      country,
      until: Date.now() + (country ? 24 * 60 * 60 * 1000 : 5 * 60 * 1000),
    });
  }
}
