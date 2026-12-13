# @immune/log-drain

Turns a customer's Vercel Log Drain into firewall rule proposals when traffic by origin deviates from its
own baseline. Deterministic: no LLM, no database, no network.

```
raw body ── verifyDrainSignature ── parseVercelLogDrain ── enrichWithGeo ── ingestEntries ── Finding[] (each with a RuleProposal)
```

`ingestVercelDrain` (package root) runs that whole chain for one batch. The pieces are importable on
their own: `@immune/log-drain/signature`, `/vercel`, `/geo`, `/geo-local`, `/detector`, `/ip`.

## Vercel Log Drain format

Checked against <https://vercel.com/docs/drains/reference/logs> and <https://vercel.com/docs/drains/security>.

- Delivery is a JSON array or NDJSON, chosen when the drain is configured. Both are accepted.
- Request data lives under `proxy`: `timestamp` (epoch ms), `method`, `host`, `path`, `userAgent` (array of
  strings), `statusCode`, `clientIp`, `region`. Records without `proxy` (build output, etc.) are counted as
  `nonRequest` and dropped.
- **There is no client country or ASN in the payload.** `proxy.region` and `executionRegion` are Vercel
  regions. Country comes from a `GeoResolver` (below); without one the country dimension stays empty and
  only network and user-agent proposals are produced.
- If the team hides IP addresses in drains, `proxy.clientIp` is absent and those records are counted as
  `missingClientIp`.
- `x-vercel-signature` is the hex HMAC-SHA1 of the raw body keyed with the drain's signature secret. Verify
  against the exact bytes received, before any JSON parsing.

Several records can describe one request (a function that logs several lines). Within a batch they are
collapsed by `requestId` (falling back to `proxy.vercelId`).

## Detector

State is a current window plus a decayed baseline, per dimension: country, network (`/24` IPv4, `/48` IPv6)
and user-agent family. A window is evaluated when it closes (first entry of a later window, or
`closeWindow`). Findings need a warm baseline (`minBaselineWindows` and `minBaselineRequests`).

| Rule | Fires when (defaults) |
|---|---|
| `new-origin` | key absent from the baseline, ≥ 100 requests and ≥ 5% of the window |
| `share-spike` | key present, ≥ 100 requests, share ≥ 4× baseline share and ≥ 10 points above it |
| `error-concentration` | ≥ 50 responses 4xx/5xx, ≥ 60% of the origin's requests, ≥ 3× the baseline ratio |
| `sensitive-path-concentration` | ≥ 20 hits on `sensitivePathPrefixes`, ≥ 50% of the origin's requests, ≥ 3× the baseline ratio |

Every threshold is a field of `DetectorConfig`; `DEFAULT_DETECTOR_CONFIG` holds the defaults (5-minute
windows, 288-window baseline memory, 2000 keys per dimension).

Suggested action: `challenge` for countries and for volume rules, `deny` for a network or user agent that
concentrates errors or sensitive paths, `log` when the origin held ≥ 20% of the baseline or the user agent
is a mainstream browser family. An origin with a finding is not learned into the baseline for that window,
so a sustained anomaly keeps being reported; deduplicating across windows is the caller's job.

Bounds: at most `maxKeysPerDimension` keys per dimension in the window (later keys only add to the totals,
see `unattributed`) and in the baseline (smallest keys evicted). `snapshotDetectorState` /
`restoreDetectorState` round-trip the state through JSON.

## Country and ASN: plugging a real resolver

`GeoResolver` (`src/geo.ts`) is `resolve(ip) → { country?, asn? } | undefined`, synchronous. The only
implementation here is `createLocalRangeGeoResolver` in `src/geo.local-adapter.ts`, a **local adapter**: it
answers from the CIDR table passed by the caller and from nothing else, so it is only as complete as that
table. To use real data, implement `GeoResolver` over an in-memory database reader and pass it as `geo` to
`ingestVercelDrain` — for example MaxMind GeoLite2 (`GeoLite2-Country.mmdb` + `GeoLite2-ASN.mmdb`, needs a
MaxMind licence key to download and a refresh job) read with the `maxmind` npm package: open both readers
once at startup and return `{ country: country.get(ip)?.country?.iso_code, asn:
asn.get(ip)?.autonomous_system_number }`. Keep it synchronous and off the network: it runs once per log
entry on the ingest path.
