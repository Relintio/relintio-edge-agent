/**
 * The edge guard against the shared rule-matching contract.
 *
 * `contracts/rule-conditions-v1.json` is loaded rather than restated. Every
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

  it('scores each action the way the platform does', () => {
    for (const [action, definition] of Object.entries(contract.actions)) {
      assert.equal(ACTION_SCORES[action], definition.score, `action ${action}`);
    }
  });
});

describe('the verdict across several rules', () => {
  const ipRule = (pattern, action) => ({
    type: 'ip',
    pattern,
    condition: 'equals',
    action,
    score: ACTION_SCORES[action],
  });

  it('allows a request no rule matches', () => {
    const result = evaluate([ipRule('203.0.113.10', 'block')], { ip: '198.51.100.1' });

    assert.equal(result.action, 'allow');
    assert.equal(result.score, 0);
  });

  it('blocks on a block rule', () => {
    assert.equal(evaluate([ipRule('203.0.113.10', 'block')], { ip: '203.0.113.10' }).action, 'block');
  });

  it('escalates two challenges into a block', () => {
    // 60 + 60 crosses 100. This is the accumulation the score exists for: two
    // separate weak signals about the same request are a strong one.
    const result = evaluate(
      [ipRule('203.0.113.10', 'challenge'), { type: 'user_agent', pattern: 'curl', condition: 'contains', action: 'challenge', score: 60 }],
      { ip: '203.0.113.10', userAgent: 'curl/8.4.0' },
    );

    assert.equal(result.score, 120);
    assert.equal(result.action, 'block');
  });

  it('never de-escalates a block that a later rule only logs', () => {
    const result = evaluate(
      [ipRule('203.0.113.10', 'block'), { type: 'path', pattern: '/', condition: 'contains', action: 'log', score: 0 }],
      { ip: '203.0.113.10', path: '/' },
    );

    assert.equal(result.action, 'block');
  });

  it('treats a malformed rule list as no rules rather than as an error', () => {
    // The ruleset arrives over the network. A guard that throws on a shape it
    // did not expect turns a bad deploy of ours into an outage of theirs.
    for (const rules of [null, undefined, 'rules', 42, {}]) {
      assert.equal(evaluate(rules, { ip: '203.0.113.10' }).action, 'allow');
    }

    assert.equal(evaluate([null, 'x', 42, {}], { ip: '203.0.113.10' }).action, 'allow');
  });
});
