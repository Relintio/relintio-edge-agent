/**
 * The edge passport must be the same passport.
 *
 * A visitor solves a challenge at the Vercel edge and is issued a passport.
 * Their next request reaches an origin running the Node agent, or the PHP one,
 * or Go. If the format differs by a byte — the JSON key order, the base64
 * padding, what the HMAC covers — that visitor is challenged again on every
 * request forever, and the failure looks like "the challenge does not work"
 * rather than like a serialisation bug.
 *
 * `node:crypto` is not available in an edge runtime, so this format is
 * implemented twice. These tests are the reason that is safe: they mint with
 * one implementation and verify with the other, in both directions. Writing
 * the two files to look alike is not evidence that they agree.
 *
 * Run: node --test test/parity.test.mjs
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

const edge = await import('../src/crypto.js');
const node = await import('../../node/src/node-utils.js');

const LICENSE = 'UP_LIVE_' + 'a'.repeat(32);
const UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36';
const LANG = 'en-GB,en;q=0.9';
const NOW = 1_800_000_000;

describe('the passport, across engines', () => {
  it('binds a client to the same value in both implementations', async () => {
    assert.equal(
      await edge.passportBinding(LICENSE, UA, LANG),
      node.passportBinding(LICENSE, UA, LANG),
    );
  });

  it('produces the identical passport for identical inputs', async () => {
    // Not merely mutually verifiable — byte-identical. Anything less means the
    // two are only compatible by accident of what each one happens to accept.
    assert.equal(
      await edge.mintPassport(3600, LICENSE, UA, LANG, NOW),
      node.mintPassport(3600, LICENSE, UA, LANG, NOW),
    );
  });

  it('accepts at the origin what the edge issued', async () => {
    const minted = await edge.mintPassport(3600, LICENSE, UA, LANG, NOW);
    const payload = node.verifySignedPassport(minted, LICENSE, UA, LANG, NOW);

    assert.ok(payload, 'the Node agent must accept an edge-issued passport');
    assert.equal(payload.v, 2);
  });

  it('accepts at the edge what the origin issued', async () => {
    const minted = node.mintPassport(3600, LICENSE, UA, LANG, NOW);
    const payload = await edge.verifySignedPassport(minted, LICENSE, UA, LANG, NOW);

    assert.ok(payload, 'the edge must accept an origin-issued passport');
    assert.equal(payload.v, 2);
  });

  it('signs an ingest call the same way', async () => {
    const body = JSON.stringify({ action: 'BLOCK', ip: '198.51.100.9' });

    assert.equal(
      await edge.signRequest(body, LICENSE, NOW, 'nonce-value'),
      node.signRequest(body, LICENSE, NOW, 'nonce-value'),
    );
  });

  it('clamps an implausible ttl to the same bounds', () => {
    for (const [input, expected] of [[0, 86400], [1, 300], [10 ** 9, 604800], [3600, 3600]]) {
      assert.equal(edge.clampPassportTtl(input), expected, `ttl ${input}`);
      assert.equal(node.clampPassportTtl(input), expected, `ttl ${input} (node)`);
    }
  });
});

describe('the passport, on its own terms', () => {
  it('refuses a passport signed with a different licence key', async () => {
    // The whole point of the signature. A tenant who can mint their own would
    // hold a pass through every other tenant's WAF.
    const forged = await edge.mintPassport(3600, 'UP_LIVE_' + 'b'.repeat(32), UA, LANG, NOW);

    assert.equal(await edge.verifySignedPassport(forged, LICENSE, UA, LANG, NOW), null);
  });

  it('refuses a passport whose payload was edited after signing', async () => {
    const minted = await edge.mintPassport(3600, LICENSE, UA, LANG, NOW);
    const [, payload, signature] = minted.split('.');

    const decoded = JSON.parse(new TextDecoder().decode(edge.base64UrlDecode(payload)));
    decoded.exp = NOW + 10 ** 9;

    const tampered = [
      'v2',
      edge.base64UrlEncode(new TextEncoder().encode(JSON.stringify(decoded))),
      signature,
    ].join('.');

    assert.equal(await edge.verifySignedPassport(tampered, LICENSE, UA, LANG, NOW), null);
  });

  it('refuses a passport bound to a different client', async () => {
    // Otherwise a solved challenge is a bearer token: lift the cookie, replay
    // it from anywhere.
    const minted = await edge.mintPassport(3600, LICENSE, UA, LANG, NOW);

    assert.equal(
      await edge.verifySignedPassport(minted, LICENSE, 'curl/8.4.0', LANG, NOW),
      null,
    );
  });

  it('refuses an expired passport, and allows for clock skew against the challenge server', async () => {
    const minted = await edge.mintPassport(3600, LICENSE, UA, LANG, NOW);

    assert.ok(await edge.verifySignedPassport(minted, LICENSE, UA, LANG, NOW + 3600 + 30));
    assert.equal(await edge.verifySignedPassport(minted, LICENSE, UA, LANG, NOW + 3600 + 120), null);
  });

  it('refuses anything that is not a v2 passport', async () => {
    for (const value of ['', 'v1.abc.def', 'v2.abc', 'v2..', 'v2.a.b.c', null, 42, {}]) {
      assert.equal(
        await edge.verifySignedPassport(value, LICENSE, UA, LANG, NOW),
        null,
        `${String(value)} must be refused`,
      );
    }
  });

  it('round-trips base64url without padding', async () => {
    for (const length of [1, 2, 3, 16, 31, 32, 33]) {
      const bytes = new Uint8Array(length).map((_, i) => (i * 37) % 256);
      const encoded = edge.base64UrlEncode(bytes);

      assert.ok(!encoded.includes('='), 'padding must be stripped');
      assert.ok(!/[+/]/.test(encoded), 'must be URL-safe');
      assert.deepEqual(edge.base64UrlDecode(encoded), bytes, `length ${length}`);
    }
  });
});
