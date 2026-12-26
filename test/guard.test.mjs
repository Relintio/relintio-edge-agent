/**
 * The edge guard's behaviour at the boundaries.
 *
 * Everything here is a way an edge deployment fails without looking like it
 * has failed: a cache emptied by an answer nobody recognised, a stampede
 * against the control plane from a cold isolate, an allowed request billed at
 * a hundred times its weight, a licence key that is not a licence key.
 *
 * Run: node --test test/guard.test.mjs
 */
import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

const { EdgeGuard, ALLOW_SAMPLE_RATE, RULES_TTL_SECONDS, reportsAction } = await import('../src/guard.js');

const LICENSE = 'UP_LIVE_' + 'a'.repeat(32);
const API = 'https://api.relintio.test/v1';

const realFetch = globalThis.fetch;
const realError = console.error;

afterEach(() => {
  globalThis.fetch = realFetch;
  console.error = realError;
});

function request(url = 'https://shop.example.com/checkout', init = {}) {
  // `...init` first, then the merged headers. The other order silently
  // replaces the defaults with whatever the caller passed, which cost an
  // afternoon: a test that meant "this visitor, plus a cookie" was actually
  // sending no User-Agent and no address at all, so the rule under test did
  // not match and the assertion passed for the wrong reason.
  return new Request(url, {
    ...init,
    headers: {
      'user-agent': 'Mozilla/5.0',
      'x-forwarded-for': '203.0.113.10',
      ...(init.headers || {}),
    },
  });
}

/** Run something with every allow reported, rather than one in a hundred. */
async function withEveryAllowReported(body) {
  const real = Math.random;
  Math.random = () => 0;

  try {
    return await body();
  } finally {
    Math.random = real;
  }
}

/** A control plane that answers `/agent/verify` with whatever is given. */
function stubPlatform({ verify, onLog } = {}) {
  const calls = { verify: 0, log: 0, logged: [] };

  globalThis.fetch = async (url, options) => {
    const target = String(url);

    if (target.endsWith('/agent/verify')) {
      calls.verify += 1;

      if (typeof verify === 'function') {
        return verify(calls.verify);
      }

      return jsonResponse(verify ?? { rules: [] });
    }

    if (target.endsWith('/agent/log')) {
      calls.log += 1;
      calls.logged.push(JSON.parse(options.body));
      onLog?.(calls.logged.at(-1));

      return jsonResponse({ status: 'ok' });
    }

    throw new Error(`unexpected call to ${target}`);
  };

  return calls;
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const blockRule = {
  type: 'ip',
  pattern: '203.0.113.10',
  condition: 'equals',
  action: 'block',
  score: 100,
};

describe('the credential', () => {
  it('refuses a publishable key and never transmits it', async () => {
    // The inverse of the browser SDKs' check. A publishable key cannot sign a
    // passport, so an edge deployment holding one would mint passports that
    // every origin agent rejects: every visitor challenged on every request,
    // forever, with nothing in any log saying why.
    const errors = [];
    console.error = (message) => errors.push(String(message));

    let called = false;
    globalThis.fetch = async () => {
      called = true;

      return jsonResponse({ rules: [] });
    };

    const guard = new EdgeGuard({ licenseKey: 'pk_live_' + 'b'.repeat(40), apiUrl: API });

    assert.equal(guard.isUsable(), false);
    assert.equal(await guard.protect(request()), null, 'a refused guard must let traffic through');
    assert.equal(called, false, 'a refused guard must not call out');
    assert.match(errors.join(' '), /licence key/i);
  });

  it('refuses an empty key', () => {
    console.error = () => {};

    assert.equal(new EdgeGuard({ apiUrl: API }).isUsable(), false);
    assert.equal(new EdgeGuard({ licenseKey: '', apiUrl: API }).isUsable(), false);
    assert.equal(new EdgeGuard({ licenseKey: LICENSE, apiUrl: API }).isUsable(), true);
  });
});

describe('the policy cache', () => {
  it('keeps what it has when the control plane is unreachable', async () => {
    // An outage of ours must not take the customer's protection with it.
    let mode = 'ok';
    stubPlatform({
      verify: () => {
        if (mode === 'down') {
          throw new Error('ECONNREFUSED');
        }

        return jsonResponse({ rules: [blockRule] });
      },
    });

    // rulesTtlSeconds: 0 makes every request attempt a refresh, which is the
    // condition under test — the second attempt fails and must leave the
    // policy from the first in place.
    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API, rulesTtlSeconds: 0 });

    assert.equal((await guard.protect(request())).status, 403);

    mode = 'down';

    assert.equal((await guard.protect(request())).status, 403, 'the cached policy must survive the outage');
  });

  it('keeps what it has when the answer carries no rules array', async () => {
    // The defect the whole fleet shared: any 200 without a `rules` array —
    // an error envelope, an unknown status, a proxy's idea of a 200 —
    // replaced the policy with nothing and switched protection off.
    for (const body of [{ status: 'error' }, {}, { rules: null }, { rules: 'none' }, { rules: {} }]) {
      let first = true;
      stubPlatform({
        verify: () => {
          const answer = first ? { rules: [blockRule] } : body;
          first = false;

          return jsonResponse(answer);
        },
      });

      const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API, rulesTtlSeconds: 0 });
      await guard.protect(request());

      const response = await guard.protect(request());

      assert.equal(response?.status, 403, `answer ${JSON.stringify(body)} emptied the cache`);
    }
  });

  it('applies an explicitly empty policy, which is a policy', async () => {
    let first = true;
    stubPlatform({
      verify: () => {
        const answer = first ? { rules: [blockRule] } : { rules: [] };
        first = false;

        return jsonResponse(answer);
      },
    });

    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API, rulesTtlSeconds: 0 });
    assert.equal((await guard.protect(request())).status, 403);

    assert.equal(await guard.protect(request()), null, 'an empty rules array means "no rules", not "ignore me"');
  });

  it('makes one call to the control plane however many requests arrive at once', async () => {
    // A cold isolate taking a burst would otherwise stampede the control
    // plane at exactly the moment it is least able to absorb it.
    const calls = stubPlatform({
      verify: async () => {
        await new Promise((resolve) => setTimeout(resolve, 20));

        return jsonResponse({ rules: [] });
      },
    });

    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API });
    await Promise.all(Array.from({ length: 12 }, () => guard.protect(request())));

    assert.equal(calls.verify, 1);
  });

  it('does not refetch within the TTL', async () => {
    const calls = stubPlatform({ verify: { rules: [] } });
    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API });

    await guard.protect(request());
    await guard.protect(request());
    await guard.protect(request());

    assert.equal(calls.verify, 1);
    assert.ok(RULES_TTL_SECONDS >= 10, 'a TTL below ten seconds is a call per page view');
  });
});

describe('the verdict', () => {
  it('lets a request through when no rule matches', async () => {
    stubPlatform({ verify: { rules: [blockRule] } });

    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API });
    const allowed = request('https://shop.example.com/checkout', {
      headers: { 'x-forwarded-for': '198.51.100.4' },
    });

    assert.equal(await guard.protect(allowed), null);
  });

  it('answers a blocked request itself rather than letting it reach the app', async () => {
    stubPlatform({ verify: { rules: [blockRule] } });

    const response = await new EdgeGuard({ licenseKey: LICENSE, apiUrl: API }).protect(request());

    assert.equal(response.status, 403);
    assert.match(response.headers.get('content-type'), /text\/html/);
    assert.equal(response.headers.get('cache-control'), 'no-store', 'a block page must never be cached at the edge');
  });

  it('allows rather than blocks when a challenge is called for but unavailable', async () => {
    // A challenge the platform cannot present is a block the customer did not
    // ask for. The score is still recorded — it is evidence either way.
    const challengeRule = { ...blockRule, action: 'challenge', score: 60 };
    const calls = stubPlatform({ verify: { rules: [challengeRule], challenge_enabled: false } });

    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API });
    const waits = [];

    // The outcome here is an ALLOW, which is sampled at one in a hundred. The
    // sampling is correct and the assertion is about the reason, so this run
    // reports every allow rather than gambling on it.
    await withEveryAllowReported(async () => {
      assert.equal(await guard.protect(request(), { waitUntil: (p) => waits.push(p) }), null);
    });

    await Promise.all(waits);
    assert.equal(calls.logged.at(-1)?.reason, 'Challenge unavailable');
  });

  it('sends a challenged visitor somewhere they can solve it', async () => {
    const challengeRule = { ...blockRule, action: 'challenge', score: 60 };
    stubPlatform({ verify: { rules: [challengeRule], challenge_enabled: true } });

    const response = await new EdgeGuard({ licenseKey: LICENSE, apiUrl: API }).protect(request());

    assert.equal(response.status, 302);

    const location = new URL(response.headers.get('location'));

    assert.equal(location.pathname, '/challenge');
    assert.equal(location.searchParams.get('return_url'), 'https://shop.example.com/checkout');
  });

  it('skips the paths it was told to skip', async () => {
    const calls = stubPlatform({ verify: { rules: [blockRule] } });
    const guard = new EdgeGuard({
      licenseKey: LICENSE,
      apiUrl: API,
      exceptPaths: ['/health'],
    });

    assert.equal(await guard.protect(request('https://shop.example.com/health')), null);
    assert.equal(calls.verify, 0, 'a skipped path must not even fetch a policy');
  });

  it('protects only the paths it was told to protect', async () => {
    stubPlatform({ verify: { rules: [blockRule] } });
    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API, onlyPaths: ['/api'] });

    assert.equal(await guard.protect(request('https://shop.example.com/blog')), null);
    assert.equal((await guard.protect(request('https://shop.example.com/api/orders'))).status, 403);
  });

  it('lets a whitelisted address past a rule that would block it', async () => {
    stubPlatform({ verify: { rules: [blockRule], whitelist_ips: ['203.0.113.10'] } });

    assert.equal(await new EdgeGuard({ licenseKey: LICENSE, apiUrl: API }).protect(request()), null);
  });

  it('reads a whitelist entry written as a range', async () => {
    // The dashboard takes a range wherever it takes an address, and an
    // allowlist that answers no is an operator locked out of their own site.
    stubPlatform({ verify: { rules: [blockRule], whitelist_ips: ['203.0.113.0/24'] } });

    assert.equal(await new EdgeGuard({ licenseKey: LICENSE, apiUrl: API }).protect(request()), null);
  });

  it('does not read a range as covering an address outside it', async () => {
    stubPlatform({ verify: { rules: [blockRule], whitelist_ips: ['198.51.100.0/24'] } });

    assert.equal((await new EdgeGuard({ licenseKey: LICENSE, apiUrl: API }).protect(request())).status, 403);
  });

  it('releases a path the licence marks as bypassed', async () => {
    stubPlatform({ verify: { rules: [blockRule], bypass_paths: ['/webhooks/'] } });
    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API });

    assert.equal(await guard.protect(request('https://shop.example.com/webhooks/stripe')), null);
    assert.equal((await guard.protect(request('https://shop.example.com/orders'))).status, 403);
  });

  it('matches a range rule against the address rather than against its text', async () => {
    // A dashboard ip_block rule accepts a range, and the platform sends it
    // through unchanged with the `equals` condition.
    stubPlatform({
      verify: { rules: [{ ...blockRule, pattern: '203.0.113.0/24' }] },
    });

    assert.equal((await new EdgeGuard({ licenseKey: LICENSE, apiUrl: API }).protect(request())).status, 403);
  });
});

describe('the passport', () => {
  it('exchanges a solved challenge for a cookie and a clean URL', async () => {
    const { mintPassport } = await import('../src/crypto.js');
    stubPlatform({ verify: { rules: [blockRule] } });

    const token = await mintPassport(3600, LICENSE, 'Mozilla/5.0', '');
    const url = `https://shop.example.com/checkout?step=2&up_token=${encodeURIComponent(token)}`;

    const response = await new EdgeGuard({ licenseKey: LICENSE, apiUrl: API }).protect(request(url));

    assert.equal(response.status, 302);
    assert.equal(response.headers.get('location'), '/checkout?step=2', 'the token must not survive in the address bar');

    const cookie = response.headers.get('set-cookie');

    assert.match(cookie, /^relintio_passport=v2\./);
    assert.match(cookie, /HttpOnly/);
    assert.match(cookie, /SameSite=Lax/);
    assert.match(cookie, /Secure/, 'a passport over https must not travel in clear text');
  });

  it('refuses a token it did not sign', async () => {
    stubPlatform({ verify: { rules: [] } });

    const response = await new EdgeGuard({ licenseKey: LICENSE, apiUrl: API })
      .protect(request('https://shop.example.com/checkout?up_token=v2.forged.signature'));

    assert.equal(response.status, 403, 'the only way to hold a valid token is to have just passed');
  });

  it('lets a passport holder past a rule that would block them', async () => {
    const { mintPassport } = await import('../src/crypto.js');
    stubPlatform({ verify: { rules: [blockRule] } });

    const passport = await mintPassport(3600, LICENSE, 'Mozilla/5.0', '');
    const held = request('https://shop.example.com/checkout', {
      headers: { cookie: `relintio_passport=${passport}` },
    });

    assert.equal(await new EdgeGuard({ licenseKey: LICENSE, apiUrl: API }).protect(held), null);
  });

  it('does not accept a passport bound to a different visitor', async () => {
    const { mintPassport } = await import('../src/crypto.js');
    stubPlatform({ verify: { rules: [blockRule] } });

    const passport = await mintPassport(3600, LICENSE, 'a-different-browser', '');
    const stolen = request('https://shop.example.com/checkout', {
      headers: { cookie: `relintio_passport=${passport}` },
    });

    assert.equal((await new EdgeGuard({ licenseKey: LICENSE, apiUrl: API }).protect(stolen)).status, 403);
  });
});

describe('the meter', () => {
  it('reports every decision that is not an allow, in full', () => {
    for (const action of ['BLOCK', 'CHALLENGE', 'DECOY', 'SLOW']) {
      for (let i = 0; i < 50; i += 1) {
        assert.equal(reportsAction(action), true, `${action} must never be sampled away`);
      }
    }
  });

  it('samples allows at the platform rate', () => {
    assert.equal(ALLOW_SAMPLE_RATE, 0.01, 'must match the platform allow-sample rate');

    const real = Math.random;

    try {
      Math.random = () => 0.005;
      assert.equal(reportsAction('ALLOW'), true);

      Math.random = () => 0.5;
      assert.equal(reportsAction('ALLOW'), false);
    } finally {
      Math.random = real;
    }
  });

  it('never lets telemetry hold up the request', async () => {
    // A report awaited on the request path is our latency added to every page
    // view the customer serves.
    stubPlatform({
      verify: { rules: [blockRule] },
      onLog: () => {},
    });

    let held = null;
    globalThis.fetch = ((inner) => async (url, options) => {
      if (String(url).endsWith('/agent/log')) {
        return new Promise(() => {}); // never settles
      }

      return inner(url, options);
    })(globalThis.fetch);

    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API });
    const response = await Promise.race([
      guard.protect(request(), { waitUntil: (p) => { held = p; } }),
      new Promise((resolve) => setTimeout(() => resolve('timed out'), 500)),
    ]);

    assert.notEqual(response, 'timed out', 'the response must not wait on the report');
    assert.equal(response.status, 403);
    assert.ok(held, 'the report must be handed to waitUntil so the isolate stays alive for it');
  });
});

describe('failing open', () => {
  it('lets the request through when anything at all throws', async () => {
    globalThis.fetch = async () => {
      throw new Error('the control plane is on fire');
    };

    assert.equal(await new EdgeGuard({ licenseKey: LICENSE, apiUrl: API }).protect(request()), null);
  });

  it('lets the request through when the answer is not JSON', async () => {
    globalThis.fetch = async () => new Response('<html>504</html>', { status: 200 });

    assert.equal(await new EdgeGuard({ licenseKey: LICENSE, apiUrl: API }).protect(request()), null);
  });

  it('lets the request through when the host itself throws at us', async () => {
    // The three cases above are all caught inside the policy fetch, so none of
    // them reaches the outer boundary. This one does: several edge hosts throw
    // from `waitUntil` when it is called at the wrong moment, and without the
    // outermost catch that host's exception becomes a failed page view on a
    // request we had already decided to allow.
    stubPlatform({ verify: { rules: [] } });

    const guard = new EdgeGuard({ licenseKey: LICENSE, apiUrl: API });

    const result = await withEveryAllowReported(() => guard.protect(request(), {
      waitUntil: () => {
        throw new Error('waitUntil called outside a request context');
      },
    }));

    assert.equal(result, null);
  });

  it('lets the request through when the control plane answers an error', async () => {
    globalThis.fetch = async () => jsonResponse({ status: 'error' }, 503);

    assert.equal(await new EdgeGuard({ licenseKey: LICENSE, apiUrl: API }).protect(request()), null);
  });
});

