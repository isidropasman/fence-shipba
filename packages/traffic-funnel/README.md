# @immune/traffic-funnel

Classifies HTTP requests in three floors, so that only what is neither obviously hostile nor obviously
ordinary reaches a person. Pure and deterministic: no LLM, no database, no network, no clock (time comes
from each request's `timestamp`).

```
request ── 1. static signatures + per-IP ban ── 2. application profile ── 3. rare but undecided ── decision
              block                                allow / block             review
```

## Input

`FunnelRequest` (`src/request.ts`): `{ timestamp, ip, method, path, query?, status?, userAgent?,
contentType?, bodySize?, country? }`. A `NormalizedLogEntry` from `@immune/log-drain/vercel` can be passed
as is. A query string left inside `path` is split off. Without `status` (classifying before the response
exists) the ban counter and the 404 rules do not apply.

The application profile is `{ endpoints: { method, route }[], coverage }`. It comes from a code manifest
(`profileFromManifest`) or is learned from logs (`observeRequest` + `buildProfile`).

## Floor 1: deterministic

**Static signatures** (`src/signatures.ts`, `STATIC_SIGNATURES`): a reviewable list, each entry with an
`id`, a category and plain lowercase needles. Categories: path traversal, sensitive-file probes, classic
SQL injection and XSS markers, null byte, overlong UTF-8, scanner user agents. Pass your own list in
`FunnelConfig.signatures` to add or remove entries.

Matching is substring / whole-segment / suffix on a canonical form (`src/canonical.ts`): input cut to 2048
characters, percent-decoded twice (so `%252e%252e` is seen as `..`), lowercased, backslashes and repeated
slashes folded; for queries also `+` as space, `/**/` as space and spacing around `=` removed. There are
no regular expressions with repetition over request data, so cost is linear in the input and bounded by
the cut.

**Ban counter** (`src/ban.ts`), fail2ban style: `maxFailures` failures from one IP inside `windowMs` start
a ban of `banMs`. A failure is a 4xx response (401, 403, 404…; not 5xx) or, with
`signatureHitCountsAsFailure`, a signature match. Defaults: 10 failures / 60 s / 10 min. State is bounded
by `maxTrackedIps` (oldest dropped first) and at most `maxFailures` timestamps per IP. The request that
completes the threshold carries `banStarted`; later ones from that IP are `ip-banned` (`ruleId:
"ban.active"`).

## Floor 2: application profile

`normalizeRoute` turns variable segments into `:id` (numbers, UUIDs, hex hashes, long mixed tokens) and
static assets into one route per directory and extension (`/assets/*.js`). Learning (`LearnerConfig`): an
endpoint is known after `minResponses` (5) successful responses from `minDistinctIps` (3) clients. Only
2xx/3xx count, so a scanner cannot teach the profile its own probes. A route with `sustainedNotFound` (5)
404s and no success is remembered as nonexistent.

| Request | `coverage: "complete"` | `coverage: "partial"` |
|---|---|---|
| known route and method | `allow` · `expected` | same |
| known route, other method | `block` · `unexpected-method` | same |
| unknown route | `block` · `unknown-endpoint` | `block` · `unknown-endpoint` if it answered 404 or is a remembered 404 route; otherwise floor 3 |

`complete` means the list is the whole application: a manifest, or a learned profile somebody accepted. A
learned profile is `partial` until then, and absence from it proves nothing.

## Floor 3: review

What floor 2 could not decide and is unusual, each with its reason and a `detail` sentence:

- `rare-route`: not in a partial profile and did not answer 404.
- `unusual-content-type`: a media type never seen for that endpoint.
- `unusual-body-size`: above `maxBodySize * bodySizeFactor + bodySizeSlackBytes` for that endpoint.

These are explicit rules over what was observed, not a score.

## Output

```ts
classifyRequest(state, request, compiledProfile, config?) → {
  stage: 1 | 2 | 3,
  verdict: "block" | "allow" | "review",
  reason, detail, ruleId?, banStarted?
}
summarizeFunnel(state) → {
  total,
  stage1: { blocked, byRule },
  stage2: { allowed, flagged, byReason },
  stage3: { review, byReason },
  reviewRate
}
```

A verdict is a classification. Nothing here enforces it: turning a decision into a firewall rule goes
through the policy lifecycle like any other proposal.

Feed requests in time order. `snapshotFunnelState` / `restoreFunnelState` and `snapshotLearnerState` /
`restoreLearnerState` round-trip the state through JSON; restoring validates the snapshot and returns a
`Result`.

```ts
import { classifyRequest, createFunnelState, summarizeFunnel } from "@immune/traffic-funnel";
import { buildProfile, compileProfile, createLearnerState, observeRequest } from "@immune/traffic-funnel/profile";

const learner = createLearnerState();
for (const entry of baselineEntries) observeRequest(learner, entry);
const profile = compileProfile(buildProfile(learner));

const state = createFunnelState();
for (const entry of newEntries) classifyRequest(state, entry, profile);
summarizeFunnel(state);
```

## Limits

- Signatures only see path, query and user agent. A payload in a body or a header is not inspected here.
- A Vercel log drain entry has no content type or body size, so with that source the two shape rules of
  floor 3 have nothing to look at. `parseVercelLogDrain` keeps the query string when `proxy.path` carries
  one, so the query signatures do apply; sources that deliver the path alone leave them without input.
- The ban is per IP: clients behind one NAT share it, and a distributed attacker stays under the threshold.
- Requests that use valid endpoints with valid shapes (broken authorization, business logic abuse) are
  `expected`. Nothing at this layer tells them apart.
