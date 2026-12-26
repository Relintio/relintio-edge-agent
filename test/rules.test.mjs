/**
 * The edge guard against the shared rule-matching contract.
 *
 * The platform's shared rule-condition contract is loaded rather than restated. Every
 * SDK that evaluates synced rules runs these same vectors, and the contract
 * exists because this logic was written twelve times and disagreed with
 * itself — four runtimes had no `header` branch at all and three substring-
 * matched the `regex` condition. A thirteenth implementation that asserted
 * against its own idea of the semantics would add a fourteenth opinion.
 *
 * Run: node --test test/rules.test.mjs
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';

const { matchRule, evaluate, ACTION_SCORES } = await import('../src/rules.js');

const contract = JSON.parse(
  readFileSync(new URL('../../../contracts/rule-conditions-v1.json', import.meta.url), 'utf8'),
);

describe('the shared rule contract', () => {
  it('has vectors to run', () => {
    // If the file moves or empties, every test below passes vacuously.
    assert.ok(contract.vectors.length >= 25, `only ${contract.vectors.length} vectors loaded`);
  });

  for (const vector of contract.vectors) {
    it(vector.name, () => {
      const request = vector.request || {};

      const actual = matchRule(vector.rule, {
        ip: request.ip,
        path: request.path,
        userAgent: request.user_agent,
        headers: request.headers,
      });

      assert.equal(actual, vector.matches);
    });
  }

  it('adopts the action scores the policy carries rather than holding its own', () => {
    // The module ships with no scores in it: the numbers are the control
    // plane's and this package is public. `evaluate` copies them across the
    // first time a policy carries them, so what the export shows is what was
    // last synced.
    evaluate([], { ip: '203.0.113.10' }, enforcement);

    for (const [action, definition] of Object.entries(contract.actions)) {
      assert.equal(ACTION_SCORES[action], definition.score, `action ${action}`);
    }
  });
});

/**
 * The rungs a total escalates on, as the platform sends them.
 *
 * Read out of the shared contract rather than restated, for the same reason
 * every vector below is: a second copy in a test is a second opinion.
 */
const enforcement = {
  action_scores: Object.fromEntries(
    Object.entries(contract.actions).map(([action, definition]) => [action, definition.score]),
  ),
  rule_thresholds: {
    block: contract.rule_thresholds.block,
    challenge: contract.rule_thresholds.challenge,
  },
};

describe('the verdict across several rules', () => {
  const score = (action) => contract.actions[action].score;

  const ipRule = (pattern, action) => ({
    type: 'ip',
    pattern,
    condition: 'equals',
    action,
    score: score(action),
  });

  it('allows a request no rule matches', () => {
    const result = evaluate([ipRule('203.0.113.10', 'block')], { ip: '198.51.100.1' }, enforcement);

    assert.equal(result.action, 'allow');
    assert.equal(result.score, 0);
  });

  it('blocks on a block rule', () => {
    assert.equal(evaluate([ipRule('203.0.113.10', 'block')], { ip: '203.0.113.10' }, enforcement).action, 'block');
  });

  it('escalates two challenges into a block', () => {
    // Two challenge rules cross the block rung. This is the accumulation the
    // score exists for: two separate weak signals about the same request are a
    // strong one.
    const result = evaluate(
      [ipRule('203.0.113.10', 'challenge'), { type: 'user_agent', pattern: 'curl', condition: 'contains', action: 'challenge', score: score('challenge') }],
      { ip: '203.0.113.10', userAgent: 'curl/8.4.0' },
      enforcement,
    );

    assert.equal(result.score, score('challenge') * 2);
    assert.ok(result.score >= contract.rule_thresholds.block, 'the fixture no longer crosses the block rung');
    assert.equal(result.action, 'block');
  });

  it('escalates nothing when the policy carries no rungs', () => {
    // An agent talking to a control plane that predates the field, or one
    // running before its first sync. There is nothing to compare a total
    // against, so each rule's own action stands and the accumulation that
    // would have made a block does not happen.
    const rules = [
      ipRule('203.0.113.10', 'challenge'),
      { type: 'user_agent', pattern: 'curl', condition: 'contains', action: 'challenge', score: score('challenge') },
    ];
    const facts = { ip: '203.0.113.10', userAgent: 'curl/8.4.0' };

    assert.equal(evaluate(rules, facts).action, 'challenge');
    assert.equal(evaluate(rules, facts, {}).action, 'challenge');
    assert.equal(evaluate(rules, facts, { rule_thresholds: null }).action, 'challenge');

    // And a rule that asks for a block outright is still a block: the rungs
    // escalate a total, they are not what makes a single rule bite.
    assert.equal(evaluate([ipRule('203.0.113.10', 'block')], facts).action, 'block');
  });

  it('never de-escalates a block that a later rule only logs', () => {
    const result = evaluate(
      [ipRule('203.0.113.10', 'block'), { type: 'path', pattern: '/', condition: 'contains', action: 'log', score: 0 }],
      { ip: '203.0.113.10', path: '/' },
      enforcement,
    );

    assert.equal(result.action, 'block');
  });

  it('treats a malformed rule list as no rules rather than as an error', () => {
    // The ruleset arrives over the network. A guard that throws on a shape it
    // did not expect turns a bad deploy of ours into an outage of theirs.
    for (const rules of [null, undefined, 'rules', 42, {}]) {
      assert.equal(evaluate(rules, { ip: '203.0.113.10' }, enforcement).action, 'allow');
    }

    assert.equal(evaluate([null, 'x', 42, {}], { ip: '203.0.113.10' }, enforcement).action, 'allow');
  });
});
