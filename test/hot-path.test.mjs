/**
 * The decision has to stay arithmetic.
 *
 * The landing page says "no network call sits on the request path" and that a
 * verdict is reached against a ruleset already in memory. That is a claim about
 * this function, and it used to be a claim about nothing — the page previously
 * promised "under one millisecond" with no benchmark anywhere in the repository
 * to say whether that was true, generous or wildly optimistic.
 *
 * Measured at the time of writing: ~9 µs for a full 50-rule customer set, which
 * is roughly 111× under a millisecond. The ceiling asserted here is deliberately
 * a hundred times looser than that. This is not a benchmark that guards
 * microseconds on somebody else's CI hardware — it guards the *shape* of the
 * function. Put a network call, a synchronous DNS lookup or an accidental
 * O(n²) in the matcher and this fails by orders of magnitude, on any machine,
 * rather than quietly making the sentence on the homepage false.
 *
 * Run: node --test test/hot-path.test.mjs
 */

import assert from 'node:assert/strict';
import test from 'node:test';

import { evaluate } from '../src/rules.js';

/** A ruleset the size of the documented ceiling — `CustomWafRule::DEFAULT_MAX_RULES`. */
function customerRuleset() {
  const rules = [];

  for (let i = 0; i < 50; i++) {
    rules.push({ type: 'path', condition: 'contains', pattern: `/admin-${i}`, action: 'block' });

    // A regex every fifth rule: compiled once and cached, and the thing most
    // likely to be quietly recompiled per request by a well-meaning refactor.
    if (i % 5 === 0) {
      rules.push({ type: 'user_agent', condition: 'regex', pattern: `bot-?${i}`, action: 'challenge' });
    }
  }

  return rules;
}

const context = {
  ip: '203.0.113.47',
  path: '/api/v2/orders',
  userAgent:
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36',
  headers: {
    'accept-language': 'en-GB,en;q=0.9',
    accept: 'text/html,application/xhtml+xml',
    referer: 'https://shop.example.com/cart',
  },
};

test('reaches a verdict without leaving the process', async () => {
  const rules = customerRuleset();

  // A miss is the expensive case: every rule is examined before the request is
  // released. Asserting it here means the measurement below is of the worst
  // path rather than of an early return.
  assert.equal(evaluate(rules, context).action, 'allow');

  // Warm, the way a live isolate is warm between requests.
  for (let i = 0; i < 2_000; i++) evaluate(rules, context);

  const runs = 20_000;
  const started = process.hrtime.bigint();
  for (let i = 0; i < runs; i++) evaluate(rules, context);
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;

  const perRequestMs = elapsedMs / runs;

  assert.ok(
    perRequestMs < 1,
    `a verdict over ${rules.length} rules took ${perRequestMs.toFixed(4)} ms. `
      + 'At this magnitude something is doing I/O, recompiling a regex per call, or scanning quadratically — '
      + 'the decision path is meant to be arithmetic against memory.',
  );
});

test('does not degrade faster than the ruleset grows', async () => {
  // Linear in the number of rules is the contract. Quadratic is the failure
  // that a fixed-size benchmark cannot see: 50 rules stays fast while the
  // customer with 500 waits, and nothing says so.
  const time = (count) => {
    const rules = customerRuleset().slice(0, count);
    for (let i = 0; i < 1_000; i++) evaluate(rules, context);

    const started = process.hrtime.bigint();
    for (let i = 0; i < 5_000; i++) evaluate(rules, context);

    return Number(process.hrtime.bigint() - started) / 5_000;
  };

  const small = time(10);
  const large = time(60);

  // Six times the rules should cost roughly six times the work. Twenty is the
  // ceiling, because a loaded CI runner is noisy and quadratic growth here
  // would be thirty-six.
  assert.ok(
    large / small < 20,
    `60 rules cost ${(large / small).toFixed(1)}× what 10 rules cost. `
      + 'Linear was the contract; this looks quadratic.',
  );
});
