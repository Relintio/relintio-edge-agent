/**
 * The published address ranges, which are how an isolate answers two questions
 * it has no resolver for.
 *
 * Is this visitor really the crawler it claims to be, and is it arriving from a
 * VPN, a proxy or a datacentre. Both used to be answered with reverse DNS, and
 * there is no DNS in an edge isolate at all, so the shield and the SEO
 * verification stood aside on every request unless the caller supplied the
 * facts itself. Neither question needs DNS. Verified crawlers publish the
 * addresses they crawl from and infrastructure providers publish the prefixes
 * they announce, and both are range membership, which this guard already
 * answers in constant time for the shared blocklist.
 *
 * A HIT IS EVIDENCE AND A MISS IS SILENCE. An address inside a published
 * crawler range is that crawler. An address in none of them is not thereby
 * proved to be nobody, because the copy in hand can be a day behind the
 * publisher, so a miss never refuses anything on its own and never turns a
 * client claiming a crawler's name into a fake one. That is the direction this
 * errs in, deliberately: refusing a real Googlebot costs the customer their
 * search ranking and is invisible to them, and admitting a client wearing the
 * name costs one request that still meets every other layer on its way in.
 *
 * THE TWO DECAY AT DIFFERENT RATES, SO THEY HAVE DIFFERENT HORIZONS. A hit
 * stays true for as long as the operator keeps announcing the prefix, and
 * operators withdraw prefixes a handful of times a year, so the hit horizon is
 * long. A miss stops meaning anything within a day or two, because a prefix
 * added yesterday is exactly what a fresh set has and a stale one lacks, so the
 * miss horizon is short. Nothing is refused on a miss; the short horizon
 * governs only whether an absence is worth reporting to a platform that can
 * check it with the resolver this isolate has not got.
 *
 * `crawler_spoofers` is that answer coming back: addresses whose crawler claim
 * the platform's own forward-confirmed reverse DNS refuted. It is the one
 * conclusion an isolate cannot reach for itself and the one it most needs.
 *
 * Written to contracts/policy-ranges-v1.json.
 */

import { Blocklist } from './blocklist.js';

/**
 * The range contract this guard implements.
 *
 * A block carrying any other number is ignored whole, which stands both layers
 * aside. That is what makes it safe to change what a key means later.
 */
export const RANGES_CONTRACT = 1;

/**
 * One policy's two published lists, prepared for lookup.
 *
 * The index is the blocklist's, reused rather than transcribed. Two copies of
 * one range grammar drift the moment either is corrected, and this guard has
 * already paid for that once.
 */
export class RangeSets {
  #contract = 0;

  #fetchedAt = 0;

  #maxAge = 0;

  #missMaxAge = 0;

  #version = 0;

  #crawler = new Blocklist();

  #provider = new Blocklist();

  #spoofer = new Blocklist();

  /**
   * The content version held, echoed on every refresh so the control plane can
   * answer with a delta. Zero before the first policy carrying one.
   */
  get version() {
    return this.#version;
  }

  /**
   * Take on whatever block a freshly fetched policy carried.
   *
   * A block that is present replaces what is held, including when it carries
   * empty lists or a timestamp of zero: that is the control plane saying the
   * platform has these sets configured and has never fetched one, which is a
   * state both layers have to be able to see. A block that is absent or null
   * leaves what is held alone, because that is what a delta answer means.
   */
  apply(data) {
    if (!data || typeof data !== 'object') {
      return;
    }

    if (Number.isFinite(data.ranges_version)) {
      this.#version = data.ranges_version;
    }

    const block = data.ranges;

    if (!block || typeof block !== 'object') {
      return;
    }

    this.#contract = Number.isFinite(block.ranges_contract) ? block.ranges_contract : 0;
    this.#fetchedAt = Number.isFinite(block.ranges_fetched_at) ? block.ranges_fetched_at : 0;
    this.#maxAge = Number.isFinite(block.ranges_max_age) ? block.ranges_max_age : 0;

    // Absent leaves a miss worth nothing rather than everything. A control
    // plane that predates this key is one whose misses were never evidence.
    this.#missMaxAge = Number.isFinite(block.ranges_miss_max_age) ? block.ranges_miss_max_age : 0;

    this.#crawler.apply({
      blocked_cidrs: Array.isArray(block.crawler_ranges) ? block.crawler_ranges : [],
    });

    this.#provider.apply({
      blocked_cidrs: Array.isArray(block.provider_ranges) ? block.provider_ranges : [],
    });

    this.#spoofer.apply({
      blocked_cidrs: Array.isArray(block.crawler_spoofers) ? block.crawler_spoofers : [],
    });
  }

  /**
   * How old this block is, or null when there is nothing readable to age.
   *
   * A timestamp in the future is age zero rather than suspect: an isolate whose
   * clock is behind ours is not holding a stale set, and refusing to trust one
   * on that basis would switch two layers off for a reason that has nothing to
   * do with the data.
   */
  #age() {
    if (this.#contract !== RANGES_CONTRACT || this.#fetchedAt <= 0) {
      return null;
    }

    return Math.max(0, Math.floor(Date.now() / 1000) - this.#fetchedAt);
  }

  /** Whether a HIT against this block is still worth trusting. */
  usable() {
    const age = this.#age();

    return age !== null && this.#maxAge > 0 && age <= this.#maxAge;
  }

  /**
   * Whether a MISS against this block still says anything about an address.
   *
   * Nothing is refused on a miss. This governs one thing: whether an absence is
   * worth handing to the platform as a claim to check with a resolver.
   */
  missIsEvidence() {
    const age = this.#age();

    return age !== null && this.#missMaxAge > 0 && age <= this.#missMaxAge;
  }

  /** Whether an address is inside a published crawler range still worth trusting. */
  publishedCrawler(ip) {
    return this.usable() && this.#crawler.inRange(ip);
  }

  /**
   * Whether an address is inside a published hosting, datacentre, proxy or VPN
   * range still worth trusting.
   */
  publishedProvider(ip) {
    return this.usable() && this.#provider.inRange(ip);
  }

  /**
   * Whether the platform's own resolver refuted this address's crawler claim.
   *
   * A hit here is forward-confirmed reverse DNS evidence, taken by the half of
   * the arrangement that has a resolver with no request waiting on it, so it is
   * read under the hit horizon like any other published fact. A miss is
   * silence: an address nobody has refuted is not thereby proved honest.
   */
  confirmedSpoofer(ip) {
    return this.usable() && this.#spoofer.inRange(ip);
  }
}
