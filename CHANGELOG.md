# Changelog

All notable changes to `@relintio/edge-agent` will be documented in this file.

## [1.5.1] - 2026-08-14

### Added

- The confirmed crawler spoofer list, `crawler_spoofers`, which travels inside
  the published range block. It carries addresses whose crawler claim the
  platform's own forward-confirmed reverse DNS refuted, so a conclusion one
  runtime reached is inherited by every runtime on its next sync. It is read
  after `crawler_ranges`, so an address an operator publishes stays the
  operator's, and a hit is treated exactly as a failed reverse DNS check is.

### Changed

- The freshness horizon is no longer symmetric. A MATCH against a published set
  is trusted for `ranges_max_age`, which is now thirty days, because a match
  says an address sits inside a prefix an operator publishes and operators
  withdraw prefixes a handful of times a year. An ABSENCE stops counting as
  evidence after the new `ranges_miss_max_age`, forty-eight hours, because a
  prefix added yesterday is exactly what a fresh set has and a stale one lacks.
  Nothing is refused on an absence at any age; past `ranges_max_age` the set is
  not read at all, as before. A policy carrying no `ranges_miss_max_age` leaves
  an absence worth nothing rather than everything.

- Crawler claims this runtime cannot settle are reported to the platform on the
  next policy sync, as `crawler_claims`, and never from the request path. Only
  the address and the crawler name travel; the collection is bounded, deduped
  per address, and dropped rather than queued when it cannot be delivered. This
  runtime has no resolver, so the platform performs the lookup instead and
  publishes the answer to the whole fleet.

## [1.5.0] - 2026-08-14

### Added

- The published crawler and provider address ranges, which are how this agent
  now answers the two questions that used to need reverse DNS: whether a client
  is really the crawler it claims to be, and whether a visitor is arriving from
  a VPN, a proxy or a datacentre. Both sets travel with the policy and are asked
  for by echoing `ranges_version`, so an install that predates this release
  receives the payload it always received, and every sync after the first is
  answered with nothing to send. See `contracts/policy-ranges-v1.json`.

### Changed

- The VPN and proxy shield and the SEO Safety verification answer from a range
  probe against an index built when the policy was applied. Where a
  forward-confirmed reverse DNS answer is also available and the two disagree,
  the reverse DNS answer decides, so no verdict this agent already reached has
  moved.
- A published set older than the freshness horizon the policy carries is not
  read at all. Both layers then stand aside and record why, exactly as they do
  when a lookup cannot be answered. A hit is evidence and a miss is silence: an
  address in none of the published ranges is never refused on that basis.

## [1.4.0] - 2026-08-13

### Added
- **Geo fencing, the VPN and proxy shield, SEO Safety and the Obsidian output layer now reach this runtime.** They did not before. A customer could author a geo fence in the dashboard, save it, watch it sync and see nothing happen here, with no event saying the layer had been skipped: the policy that carries them was never sent to this wire at all. The agent now asks for it by sending `layers_version` on every sync and enforces what comes back, in the same pipeline position and under the same reason codes every other runtime on the fleet uses, so an entry in a customer's event log does not say which package produced it. `contracts/policy-layers-v1.json` publishes the order, the codes and the vectors, and a cross-runtime suite drives those vectors through every agent.

  **This changes what the agent enforces**, which is why the minor version moves. A licence with a geo fence, a VPN shield or SEO Safety configured will start seeing those decisions taken here. Nothing that was already enforced changes: the bypass paths, the licence allowlist, the shared blocklist and the customer's own rules decide exactly as they did, in exactly the order they did.

- **Nothing in the decision path makes a network call, and no layer refuses because a lookup failed.** A country header set by a fronting CDN is read first and costs nothing, which is where almost all traffic resolves. Anything else is answered from a cache the agent fills off the request path; a miss leaves the fact unresolved, the layer stands aside, and the reason it stood aside is recorded as `geo_undetermined`, `vpn_unresolved` or `seo_unverified` rather than being swallowed. An unreachable control plane costs a stand-aside and never a blocked visitor, and the cross-runtime suite drives the whole table a second time against a closed port to prove it.

  An unresolved country is allowed on **both** geo modes here, including an allowlist. The thin-wire agents refuse it under an allowlist; this agent does not, because refusing there is refusing on an answer nobody could give. Put a CDN that sets a country header in front of the agent before relying on an allowlist.

- **What this guard can do with Obsidian now depends on where it is deployed, and it says which case it is in.** A Supabase Edge Function builds its own response, so `obsidianCapability()` reports `body` and `shapeResponse()` sets the security headers and appends the injection to an HTML body. Vercel Edge Middleware never sees the bytes the origin produces, so it reports `headers`, sets what it can, and does not pretend to inject. The inbound half, the trap paths, works on both.
- **The country cache is per isolate and the uncached path stands aside rather than reaching the network.** A country the platform did not put in a header is resolved through `waitUntil`, after the response has gone out; a platform providing no `waitUntil` gets no resolution rather than a lookup on the critical path. An isolate has no DNS at all, so the VPN shield and the SEO verification stand aside unless `rdns` and `crawlerVerified` are passed in the guard context.
- `applyPolicy` applies a `/agent/verify` body without making the call, and an `onDecision` callback receives every decision before the sampling gate, for an operator who wants a complete local log rather than the sampled one the platform meters.
- **A request let through by the licence's bypass paths is now recorded as `bypass_path`** rather than passing silently, which is what every other runtime on the fleet already did. An operator who cannot see that their bypass list is what let a request through cannot tell it apart from a rule that failed to match.
