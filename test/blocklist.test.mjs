/**
 * The shared threat-intelligence blocklist, as this runtime enforces it.
 *
 * The lookups are prepared once per policy and answered without walking
 * anything, so what has to be held is that the prepared form decides the same
 * way a scan would over every case where the two could plausibly disagree: an
 * address on the list and one beside it, the first and last address of a range,
 * a range holding one address, a range holding all of them, both address
 * families, entries that are not addresses at all, and the licence's own
 * allowlist beating all of it.
 *
 * Plus the two this runtime has and the others do not: a list larger than one
 * isolate will hold, which must degrade to enforcing fewer entries rather than
 * none, and a policy applied twice, which must not rebuild anything.
 *
 * Run: node --test test/blocklist.test.mjs
 */
import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

const { Blocklist, MAX_BLOCKED_ADDRESSES, REASON_ADDRESS, REASON_RANGE, isWhitelisted } = await import('../src/blocklist.js');
const { EdgeGuard } = await import('../src/guard.js');

const LICENSE = 'UP_LIVE_' + 'a'.repeat(32);
const API = 'https://api.relintio.test/v1';

const realFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = realFetch;
});

const POLICY = {
  rules: [],
  whitelist_ips: ['198.51.100.9', '198.51.100.64/26'],
  blocked_ips_version: 7,
  global_blocked_ips: ['203.0.113.10', '2001:db8::cafe', '198.51.100.9', '', 'not-an-address'],
  blocked_cidrs: [
    '192.0.2.0/24',
    '10.1.2.3/32',
    '172.16.0.0/12',
    '2001:db8:beef::/48',
    '203.0.113.0/33',
    'nonsense',
    '198.51.100.0/24',
  ],
};

function prepared(policy = POLICY) {
  const list = new Blocklist();
  list.apply(policy);

  return list;
}

describe('the prepared blocklist', () => {
  it('decides the same way a scan would', () => {
    const list = prepared();

    const cases = [
      ['an address on the list', '203.0.113.10', REASON_ADDRESS],
      ['an address not on the list', '203.0.113.11', null],
      ['an ipv6 address on the list', '2001:db8::cafe', REASON_ADDRESS],

      ['an address inside a range', '192.0.2.77', REASON_RANGE],
      ['the address just below a range', '192.0.1.255', null],
      ['the address just above a range', '192.0.3.0', null],
      ['the network address of a range', '192.0.2.0', REASON_RANGE],
      ['the broadcast address of a range', '192.0.2.255', REASON_RANGE],

      ['a /32 holds its own address', '10.1.2.3', REASON_RANGE],
      ['a /32 holds nothing beside it', '10.1.2.4', null],

      ['a range on an unaligned boundary', '172.31.255.254', REASON_RANGE],
      ['an address just outside that range', '172.32.0.1', null],

      ['an ipv6 range', '2001:db8:beef::1', REASON_RANGE],
      ['an ipv6 address outside it', '2001:db8:beee::1', null],

      ['a prefix out of bounds for its family', '203.0.113.5', null],
      ['an address the guard could not resolve', '', null],
    ];

    for (const [name, ip, expected] of cases) {
      assert.equal(list.reasonFor(ip), expected, name);
    }
  });

  it('reads a zero prefix as the whole of one family and none of the other', () => {
    const v6 = prepared({ blocked_cidrs: ['::/0'] });
    assert.equal(v6.reasonFor('2001:dead::1'), REASON_RANGE);
    assert.equal(v6.reasonFor('8.8.8.8'), null);

    const v4 = prepared({ blocked_cidrs: ['0.0.0.0/0'] });
    assert.equal(v4.reasonFor('8.8.8.8'), REASON_RANGE);
    assert.equal(v4.reasonFor('2001:dead::1'), null);
  });

  it('enforces nothing from an absent or empty list', () => {
    assert.equal(prepared({ rules: [] }).reasonFor('203.0.113.10'), null);

    const empty = prepared({
      blocked_ips_version: 2, global_blocked_ips: [], blocked_cidrs: [],
    });
    assert.equal(empty.reasonFor('203.0.113.10'), null);
  });

  it('keeps the list across a delta refresh and replaces it on a new version', () => {
    const list = new Blocklist();
    list.apply({ blocked_ips_version: 3, global_blocked_ips: ['203.0.113.10'], blocked_cidrs: [] });

    // Same version, no list: "unchanged", not "empty". Reading it the other way
    // switches the layer off between one refresh and the next.
    list.apply({ blocked_ips_version: 3, blocked_cidrs: [] });
    assert.equal(list.reasonFor('203.0.113.10'), REASON_ADDRESS);
    assert.equal(list.version, 3);

    list.apply({ blocked_ips_version: 4, global_blocked_ips: ['198.51.100.1'], blocked_cidrs: [] });
    assert.equal(list.reasonFor('203.0.113.10'), null);
    assert.equal(list.reasonFor('198.51.100.1'), REASON_ADDRESS);
  });

  it('degrades to enforcing fewer entries rather than none', () => {
    const over = MAX_BLOCKED_ADDRESSES + 2;
    const list = Array.from({ length: over }, (_, i) => `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`);

    const prepared = new Blocklist();
    prepared.apply({ blocked_ips_version: 1, global_blocked_ips: list, blocked_cidrs: [] });

    assert.equal(prepared.dropped, 2, 'the overflow is counted');

    // The most recent entries are the ones kept: the platform orders the list
    // oldest first, and recency is what a threat feed is for.
    assert.equal(prepared.reasonFor(list.at(-1)), REASON_ADDRESS, 'the newest entry is enforced');
    assert.equal(prepared.reasonFor(list[0]), null, 'the oldest entry fell past the cap');
    assert.equal(prepared.reasonFor(list[2]), REASON_ADDRESS, 'everything inside the cap is enforced');
  });

  it('leaves the ranges uncapped', () => {
    // The asymmetry is deliberate: a few thousand ranges cover several orders
    // of magnitude more addresses than the same count of individual entries.
    const ranges = Array.from({ length: 5000 }, (_, i) => `172.${16 + ((i >> 8) % 16)}.${i & 255}.0/24`);

    const prepared = new Blocklist();
    prepared.apply({ blocked_cidrs: ranges });

    assert.equal(prepared.reasonFor('172.16.0.7'), REASON_RANGE);
    assert.equal(prepared.reasonFor('172.16.255.7'), REASON_RANGE);
    assert.equal(prepared.reasonFor('203.0.113.7'), null);
  });
});

describe('the licence allowlist', () => {
  it('beats both halves of the shared list', () => {
    assert.equal(isWhitelisted('198.51.100.9', POLICY.whitelist_ips), true, 'an address on both lists');
    assert.equal(isWhitelisted('198.51.100.70', POLICY.whitelist_ips), true, 'a range covering a blocked range');
    assert.equal(isWhitelisted('198.51.100.200', POLICY.whitelist_ips), false);
    assert.equal(isWhitelisted('', POLICY.whitelist_ips), false);
    assert.equal(isWhitelisted('203.0.113.10', null), false);
  });
});

describe('the guard applying it', () => {
  function stubPlatform(verify) {
    const logged = [];

    globalThis.fetch = async (url, options) => {
      const target = String(url);

      if (target.endsWith('/agent/verify')) {
        return new Response(JSON.stringify(verify), {
          status: 200, headers: { 'Content-Type': 'application/json' },
        });
      }

      logged.push(JSON.parse(options.body));

      return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
    };

    return logged;
  }

  function visitor(ip) {
    return new Request('https://shop.example.com/checkout', {
      headers: { 'user-agent': 'Mozilla/5.0', 'x-forwarded-for': ip },
    });
  }

  /** The report is fire-and-forget, so the isolate is held open the way a real
   * platform holds it: through `waitUntil`. */
  function held() {
    const pending = [];

    return { waitUntil: (promise) => pending.push(promise), settle: () => Promise.all(pending) };
  }

  it('blocks an address on the shared list and records the fleet-wide reason', async () => {
    const logged = stubPlatform(POLICY);
    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API });
    const context = held();

    const response = await guard.protect(visitor('203.0.113.10'), context);
    await context.settle();

    assert.equal(response?.status, 403);
    assert.equal(logged.at(-1).reason, 'Global Blocklist');
    assert.equal(logged.at(-1).reason_code, REASON_ADDRESS);
  });

  it('blocks an address inside a blocked range under its own reason', async () => {
    const logged = stubPlatform(POLICY);
    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API });
    const context = held();

    const response = await guard.protect(visitor('192.0.2.77'), context);
    await context.settle();

    assert.equal(response?.status, 403);
    assert.equal(logged.at(-1).reason, 'Blocked CIDR');
    assert.equal(logged.at(-1).reason_code, REASON_RANGE);
  });

  it('lets a whitelisted address past the shared list', async () => {
    stubPlatform(POLICY);
    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API });

    assert.equal(await guard.protect(visitor('198.51.100.9')), null);
  });

  it('lets an address on neither list through unchanged', async () => {
    stubPlatform(POLICY);
    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API });

    assert.equal(await guard.protect(visitor('203.0.113.11')), null);
  });

  it('leaves a policy that carries no lists deciding exactly as it did', async () => {
    stubPlatform({ rules: [] });
    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API });

    assert.equal(await guard.protect(visitor('203.0.113.10')), null);
  });
});
