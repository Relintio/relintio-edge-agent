# @relintio/edge-core

The Relintio agent protocol for Web-standard edge runtimes. This is the engine
behind [`@relintio/vercel`](https://relintio.com/docs/vercel) and
[`@relintio/supabase`](https://relintio.com/docs/supabase) — install one of
those rather than this, unless you are writing an integration of your own.

```js
import { EdgeGuard } from '@relintio/edge-core';

const guard = new EdgeGuard({ licenseKey: process.env.RELINTIO_LICENSE_KEY });

export default async function handler(request, context) {
  const refused = await guard.protect(request, context);

  return refused ?? new Response('hello');
}
```

`protect()` returns a `Response` to send instead of running your application,
or `null` to let the request through. It never throws.

## Why this exists separately

Edge runtimes have no filesystem and no `node:crypto`, so `@relintio/agent` —
which caches the ruleset on disk, resolves reverse DNS and reads TLS
fingerprints — cannot run there. This is the same protocol against `fetch` and
`crypto.subtle`.

That reimplementation is the risk, so the passport format is tested against the
Node implementation directly: `test/parity.test.mjs` mints with one and
verifies with the other, in both directions, and asserts the two produce
byte-identical output for identical inputs. A visitor who solves a challenge at
the edge and then reaches an origin running the PHP agent must not be
challenged again.

Rule matching is likewise tested against `contracts/rule-conditions-v1.json`,
the same vectors every other SDK runs.

## The key

A licence key (`UP_LIVE_…`), because this runs on a server and needs the HMAC
key that signs passports. It refuses to start on a publishable key and says
why — a publishable key cannot sign a passport, so an install holding one would
challenge every visitor on every request, forever, with nothing in any log
saying why.

## What is different at the edge

**The ruleset cache is per isolate.** A platform that starts an isolate per
region, or per burst, fetches the ruleset once per isolate rather than once per
deployment. A rule you change in the dashboard therefore takes effect within
`RULES_TTL_SECONDS` per isolate rather than globally at once. A burst against a
cold isolate makes one fetch, not one per request — the refresh is
single-flight.

**The rate-limit bucket is per isolate too**, and this one is a real
limitation: traffic spread across ten isolates gets ten buckets. Edge rate
limiting is a coarse backstop; the enforcing limiter is the one at your origin.

**Telemetry needs `waitUntil`.** Pass the platform's `waitUntil` in the context
argument or the report is cancelled when the response is sent, and the console
shows a fraction of the traffic that arrived.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `licenseKey` | — | Required. `UP_LIVE_…`. |
| `apiUrl` | `https://api.relintio.com/v1` | Override for staging or self-hosting. |
| `onlyPaths` | all paths | Protect only these prefixes. |
| `exceptPaths` | none | Skip these prefixes. |
| `rulesTtlSeconds` | `60` | How long a fetched ruleset is trusted. |
| `agentKind` | `edge` | Reported so the console can tell the integrations apart. |

`ALLOW_SAMPLE_RATE` is a constant, not an option. Allowed requests are reported
at a fixed 1% and the platform multiplies that back up; an install sampling at
a different rate would report a figure the platform then corrected with the
wrong constant. Blocks, challenges, decoys and slows are never sampled.

## Failing open

Every path. An unreachable control plane, a timeout, an answer that is not
JSON, a fault in the guard itself — all of them let the request through. A
policy fetch that fails leaves whatever was cached in place rather than
replacing it with nothing.

## Licence

See [LICENSE](LICENSE). Same terms as `@relintio/agent`.
