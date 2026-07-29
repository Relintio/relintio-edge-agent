/**
 * Synced-rule matching, to `contracts/rule-conditions-v1.json`.
 *
 * That contract exists because this logic was written twelve times and
 * disagreed with itself: four SDKs had no branch for the `header` type at all,
 * so a rule authored in the dashboard scored zero and reported nothing in
 * those runtimes, silently; three others accepted the `regex` condition and
 * then substring-matched it, so the day someone adds a regex rule those three
 * would match something other than what its author wrote.
 *
 * `agents/edge/test/rules.test.mjs` loads the contract's vectors directly.
 * This file must never be the place the semantics are decided.
 */

/** Scores the platform attaches to each action, per the contract. */
export const ACTION_SCORES = { block: 100, challenge: 60, log: 0 };

/** A rule with a score at or above this makes the whole request a block. */
export const BLOCK_SCORE = 100;

/** And at or above this, a challenge. */
export const CHALLENGE_SCORE = 50;

const KNOWN_CONDITIONS = ['equals', 'contains', 'regex'];

/**
 * Evaluate every rule against one request.
 *
 * @param {Array<object>} rules
 * @param {{ ip?: string, path?: string, userAgent?: string, headers?: Headers|object }} facts
 * @returns {{ score: number, action: 'allow'|'challenge'|'block', matched: Array<object> }}
 */
export function evaluate(rules, facts) {
  let score = 0;
  let action = 'allow';
  const matched = [];

  for (const rule of Array.isArray(rules) ? rules : []) {
    if (!matchRule(rule, facts)) {
      continue;
    }

    matched.push(rule);
    score += Number(rule.score) || 0;

    if (rule.action === 'block') {
      action = 'block';
    } else if (rule.action === 'challenge' && action !== 'block') {
      action = 'challenge';
    }
  }

  if (score >= BLOCK_SCORE) {
    action = 'block';
  } else if (score >= CHALLENGE_SCORE && action !== 'block') {
    action = 'challenge';
  }

  return { score, action, matched };
}

/**
 * Whether one rule matches one request.
 *
 * Fails closed twice, and both are the contract rather than caution. An
 * unrecognised condition is rejected before the type is looked at, so the
 * presence form of a header rule cannot match on a condition this agent
 * cannot evaluate. And an unrecognised type never matches, because a rule
 * that quietly means something other than what its author wrote is worse than
 * one that does nothing.
 */
export function matchRule(rule, facts) {
  if (!rule || typeof rule !== 'object') {
    return false;
  }

  const condition = String(rule.condition || '');

  if (!KNOWN_CONDITIONS.includes(condition)) {
    return false;
  }

  const pattern = String(rule.pattern ?? '');

  switch (String(rule.type || '')) {
    case 'ip':
      return matchValue(facts.ip, pattern, condition);
    case 'user_agent':
      return matchValue(facts.userAgent, pattern, condition);
    case 'path':
      return matchValue(facts.path, pattern, condition);
    case 'header':
      return matchHeader(facts.headers, pattern, condition);
    default:
      return false;
  }
}

/**
 * `equals` and `contains` are both case-insensitive, per the contract.
 *
 * Case-insensitive `equals` reads odd until you see why: the only type using
 * it is `ip`, and an IPv6 address contains hex letters that runtimes render in
 * different cases — so one dashboard rule matched in some SDKs and not others.
 */
function matchValue(subject, pattern, condition) {
  const value = String(subject ?? '');

  if (condition === 'regex') {
    return matchRegex(value, pattern);
  }

  const haystack = value.toLowerCase();
  const needle = pattern.toLowerCase();

  return condition === 'equals' ? haystack === needle : haystack.includes(needle);
}

/**
 * An invalid pattern skips the rule. It never matches and never throws — a
 * malformed rule must not be able to take down a request.
 */
function matchRegex(value, pattern) {
  let expression;

  try {
    expression = new RegExp(pattern);
  } catch {
    return false;
  }

  return expression.test(value);
}

/**
 * A header pattern takes two shapes: a bare name tests that the header is
 * present with a non-empty value, and `Name: value` tests that the named
 * header matches. Whitespace around the colon is not significant, and both
 * sides are compared case-insensitively.
 */
function matchHeader(headers, pattern, condition) {
  const colon = pattern.indexOf(':');
  const name = (colon === -1 ? pattern : pattern.slice(0, colon)).trim();

  if (name === '') {
    return false;
  }

  const present = headerValue(headers, name);

  if (colon === -1) {
    return present !== null && present !== '';
  }

  if (present === null) {
    return false;
  }

  return matchValue(present, pattern.slice(colon + 1).trim(), condition);
}

function headerValue(headers, name) {
  if (!headers) {
    return null;
  }

  if (typeof headers.get === 'function') {
    return headers.get(name);
  }

  const wanted = name.toLowerCase();

  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === wanted) {
      const value = headers[key];

      return Array.isArray(value) ? value.join(', ') : String(value ?? '');
    }
  }

  return null;
}
