import { addressBytes, carriesWhitespace, cidrContains, prefixLength } from './ip.js';

/**
 * The shared threat-intelligence blocklist, sized for an edge isolate.
 *
 * Two lists arrive with the policy: addresses seen attacking other sites, and
 * ranges an analyst has taken out wholesale. Every agent on the fleet enforces
 * them, and until this module existed the typed runtimes did not, so the
 * product's central promise stopped at the language boundary.
 *
 * Both are prepared once, when a policy is applied, into shapes that answer a
 * lookup without walking anything. Equality is a `Set` probe. Containment
 * cannot be, but every range sharing a prefix length covers the same number of
 * addresses, so masking the subject to that length and probing for the result
 * answers all of them at once. What is left is one probe per distinct prefix
 * length, which is bounded by the width of an address and does not grow with the
 * number of ranges.
 *
 * WHY THIS FILE HAS A CAP AND THE OTHER RUNTIMES DO NOT.
 *
 * The long-lived runtimes pay for a list once per process. This one pays per
 * isolate, and a platform that spins one up per region or per burst pays it
 * often, on the critical path of a request. Measured on V8 at the sizes this
 * feed reaches, the whole feed costs roughly six milliseconds to parse, close to
 * forty to turn into a set, and around eight megabytes of heap to hold. Forty-
 * odd milliseconds of cold start on middleware whose entire budget is single
 * digits is not a trade worth making for the last entries of a list.
 *
 * So the address list is capped, and the ranges are not. That asymmetry is the
 * argument: a few thousand ranges cover several orders of magnitude more
 * addresses than the same number of bytes spent on individual entries, so the
 * bytes are spent where the coverage is.
 *
 * WHAT HAPPENS PAST THE CAP. The most recently added entries are kept, because
 * the platform orders the list oldest first and recency is what a
 * threat-intelligence feed is for. Entries beyond the cap are not enforced by
 * this runtime. It degrades to enforcing fewer entries, never to enforcing none,
 * and never to failing a sync: a list twice the cap still blocks the newest half
 * of it, and the ranges are untouched. An operator who needs the whole list on
 * every request wants an origin agent, which holds it all.
 */

/**
 * How many individual addresses one isolate will hold.
 *
 * Not a security parameter and nothing an attacker can act on: it says nothing
 * about whether any particular address is enforced, only how many are. It is
 * here rather than in the policy because it is a property of where this code
 * runs, not of the customer who installed it.
 */
export const MAX_BLOCKED_ADDRESSES = 50000;

/** The reason codes, matching what every other runtime records. */
export const REASON_ADDRESS = 'global_blocklist';
export const REASON_RANGE = 'blocked_cidr';

export class Blocklist {
  #version = 0;

  #addresses = null;

  #rangesSource = null;

  /** Prefix length paired with the masked bases written at that length. */
  #v4 = [];

  #v6 = [];

  /** How many entries the last policy carried past what is held. */
  #dropped = 0;

  get version() {
    return this.#version;
  }

  /**
   * Entries the cap left unenforced in this isolate. Zero in the ordinary case;
   * read by the tests, and worth surfacing if this ever needs a diagnostic.
   */
  get dropped() {
    return this.#dropped;
  }

  /**
   * Take on whatever lists a freshly fetched policy carried.
   *
   * Nothing is rebuilt that has not changed: the address set is keyed on the
   * version the control plane sends, the range index on the array it arrived in.
   * A policy carrying neither leaves whatever is in force alone, which is what a
   * delta answer means.
   */
  apply(data) {
    if (!data || typeof data !== 'object') {
      return;
    }

    const version = data.blocked_ips_version;
    const list = Array.isArray(data.global_blocked_ips) ? data.global_blocked_ips : null;

    if (Number.isFinite(version)) {
      // A null list on a version already held is "unchanged", not "empty".
      if (list || this.#version !== version) {
        if (list) {
          this.#dropped = Math.max(0, list.length - MAX_BLOCKED_ADDRESSES);
          this.#addresses = new Set(
            this.#dropped > 0 ? list.slice(this.#dropped) : list,
          );
        }

        this.#version = version;
      }
    }

    const ranges = Array.isArray(data.blocked_cidrs) ? data.blocked_cidrs : null;

    // Keyed on the array itself rather than its contents: a list this isolate
    // has already indexed is the same object it indexed, and comparing a few
    // thousand strings on every refresh is the kind of work this file exists to
    // remove.
    if (this.#rangesSource !== ranges) {
      this.#rangesSource = ranges;
      this.#buildRanges(ranges);
    }
  }

  /** Whether the address is on the list of individual addresses. */
  hasAddress(ip) {
    return this.#addresses !== null && ip !== '' && this.#addresses.has(ip);
  }

  /**
   * Whether the address falls inside any blocked range.
   *
   * One probe per distinct prefix length present in the list. That count is
   * bounded by the width of an address, so this is flat in the size of the feed.
   */
  inRange(ip) {
    if (ip === '' || (this.#v4.length === 0 && this.#v6.length === 0)) {
      return false;
    }

    const bytes = addressBytes(ip);

    if (bytes === null) {
      return false;
    }

    const buckets = bytes.length === 4 ? this.#v4 : this.#v6;

    for (const [prefix, bases] of buckets) {
      if (bases.has(maskedKey(bytes, prefix))) {
        return true;
      }
    }

    return false;
  }

  /** The reason code this address is refused under, or `null`. */
  reasonFor(ip) {
    if (this.hasAddress(ip)) {
      return REASON_ADDRESS;
    }

    if (this.inRange(ip)) {
      return REASON_RANGE;
    }

    return null;
  }

  /**
   * Anything that is not a range this runtime can reason about is dropped here,
   * where it costs nothing, rather than being rediscovered on every request.
   * That includes a prefix length out of bounds for its family: the shape that
   * used to throw mid-request and take the response with it, which is a far
   * worse outcome than a range nobody can have meant holding nothing.
   *
   * This used to trim an entry first, and `cidrContains` never did, so a padded
   * range blocked a request off the shared list and did nothing in a customer's
   * own rule. Both paths now read a padded entry as no range at all.
   */
  #buildRanges(ranges) {
    const v4 = new Map();
    const v6 = new Map();

    for (const entry of ranges || []) {
      if (typeof entry !== 'string' || carriesWhitespace(entry)) {
        continue;
      }

      const slash = entry.indexOf('/');

      if (slash === -1) {
        continue;
      }

      const network = addressBytes(entry.slice(0, slash));

      if (network === null) {
        continue;
      }

      // Read through the same parser `cidrContains` uses rather than a second
      // copy of the pattern. The copy that used to sit here is the shape this
      // whole exercise is about: a customer's own rule and a shared-list entry
      // written identically have to decide identically, and two transcriptions
      // of one grammar drift the moment either is corrected.
      const prefix = prefixLength(entry.slice(slash + 1), network.length * 8);

      if (prefix === null) {
        continue;
      }

      const buckets = network.length === 4 ? v4 : v6;
      let bases = buckets.get(prefix);

      if (!bases) {
        bases = new Set();
        buckets.set(prefix, bases);
      }

      bases.add(maskedKey(network, prefix));
    }

    this.#v4 = [...v4];
    this.#v6 = [...v6];
  }
}

/**
 * The leading bytes of an address a prefix of this length covers, as a string.
 *
 * A string rather than a byte array because a `Set` compares arrays by identity
 * and would answer no to every probe. Built from character codes rather than
 * hex, so it is one character per byte and no formatting per lookup.
 */
function maskedKey(bytes, prefix) {
  const whole = prefix >> 3;
  const spare = prefix & 7;
  let key = '';

  for (let index = 0; index < whole; index += 1) {
    key += String.fromCharCode(bytes[index]);
  }

  if (spare > 0) {
    key += String.fromCharCode(bytes[whole] & ((0xff << (8 - spare)) & 0xff));
  }

  // Two prefixes on the same byte boundary produce keys of the same length, so
  // the length itself has to be part of the key. It is, implicitly: the buckets
  // are keyed by prefix length, so keys never meet across lengths.
  return key;
}

/**
 * Whether the visitor's address is on the licence's allowlist.
 *
 * The operator's release valve, and it is read before the shared list is: the
 * list is compiled from what other sites saw, so an address on it can still be
 * the customer's own office, and an allowlist that loses to it is an operator
 * locked out of their own site with no way back in.
 *
 * An entry is either an address or a CIDR range, matching what the dashboard
 * accepts and what the platform resolves on its own decision path.
 */
export function isWhitelisted(ip, whitelistIps) {
  if (!Array.isArray(whitelistIps) || ip === '') {
    return false;
  }

  return whitelistIps.some((entry) => {
    const value = String(entry).trim();

    if (value === '') {
      return false;
    }

    return value.includes('/') ? cidrContains(ip, value) : value === ip;
  });
}
