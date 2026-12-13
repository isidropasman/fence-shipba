# Operations

Use these procedures on the local stack. Keep an independent inventory of which instances serve traffic. Record the app, deployment, incident, target bundle revision, affected instances, timestamps and responsible operator before intervening. Do not put secrets in incident notes. Routes below are relative to the [API](../architecture/API.md) and require an appropriately scoped user unless explicitly public.

## Deploy the local stores

Docker Compose provisions PostgreSQL 16 on 55480 and Redis 7 on 56380. The database uses development credentials. Redis has append-only storage and noeviction. Both have named volumes. Restrict published ports to a trusted development host. Compose does not provide production TLS, backups, key management or high availability.

```sh
pnpm infra:up
docker compose ps
docker compose exec -T postgres pg_isready -U immune -d immune
docker compose exec -T redis redis-cli ping
pnpm --filter @immune/db migrate
```

Expect healthy containers, an accepting database and PONG. Run migrations once per target using the intended DATABASE_URL. Only on a disposable local setup run `pnpm --filter @immune/db seed`. It preserves demo identifiers but replaces all seed-labeled tokens for that organization and writes root `.env.generated`. Restart consumers with the new credentials. Old cache MACs depend on the prior key. See [startup](../../README.md) for application processes. Stop clients before `pnpm infra:down`, which leaves named volumes intact.

## Incident procedures

### 1. Control plane unreachable

Check the API process, URL, name resolution, certificate and readiness from the affected environment. Compare `immune.status()` across instances. A loaded revision survives disconnect and can become stale. Individual policies can still expire. A fresh instance with no valid cache starts empty. Avoid replacing healthy instances until registration works. Monitor queue depth and loss. After recovery compare revisions and pause flags, check fresh heartbeats and exercise the affected route with a safe synthetic request. Account for lost telemetry.

### 2. Redis unavailable

Check `docker compose ps redis`, `docker compose logs --tail=50 redis` and PING. Check REDIS_URL, capacity, disk and append-only persistence. Preserve the volume. Restore connectivity or use `docker compose up -d --wait redis` for a stopped service. Check queued and active work against persisted verification records before retrying any action. Verify a fresh event reaches every API instance. Local session scoring has no Redis dependency.

### 3. PostgreSQL unavailable

Check pg_isready, DATABASE_URL, connection limits and disk. Suspend administrative writes and publication. Recover the original volume or restore a tested backup under operator supervision. Confirm migrations, signing key identity, approvals and maximum per-application revisions before reconnecting writers. A restored database behind agent revisions needs a newer authorized snapshot. Do not reset caches to force acceptance. Verify readiness, registration, audit access and a new receipt.

### 4. Invalid bundle

Read lastRejection, activeBundleRevision and cacheError. For unknown-key compare registration trust with the intended signer. For bad-signature or unexpected tenant/application, isolate the distribution problem and preserve restricted evidence. For incompatible-agent upgrade the canary. For not-yet-valid check clocks. For invalid-policy validate every projection, duplicate ID and unsupported counter. Rejecting the new set keeps the old set in memory. Correct the source, issue a higher revision and verify activation. Never edit the cached envelope.

### 5. Signing key rotation

Inventory all consumers first. The signing key table is global. Confirm support for the selected algorithm on every runtime. Keep P-384 for Node 20/22 fleets. Record active and next key IDs via `GET /v1/policy-bundles/keys`. Use `POST /v1/policy-bundles/keys/rotate` for each of the two stages only with an authorized operator. Publish next, refresh registrations and confirm trust before activation. Agents can also refresh registration on unknown-key. Monitor the first newly signed revision for rejection across every application. A disconnected cache can still trust an earlier key. Compromise requires separate trusted recovery and review of previously signed state.

### 6. Expired or revoked credential

Identify the failing principal. A 401 suggests missing or invalid authentication, a 403 insufficient scope or authority, and a 404 can indicate a wrong tenant or app. Check provider revocation independently. Issue an application key through `POST /v1/applications/:id/agent-keys` when appropriate. Replace secrets through the service's secret store, restart one consumer, confirm registration and a freshly saved cache, then roll out. Revoke the old credential at its issuer. Never substitute the owner token in an agent or MCP client.

### 7. Pause and resume

A pause affects the entire application, including local quarantine responses. Get incident-owner authorization and arrange compensating coverage first. With policies:write, send `POST /v1/applications/:id/pause` with a reason. Track the returned revision and protectionPaused on each serving agent. Paused requests still feed evaluation and counters. External rules and disconnected agents must be checked separately. After correcting the cause, use `POST /v1/applications/:id/resume` and repeat the fleet check.

### 8. Roll back a policy

Inspect `GET /v1/policies/:id/versions`, current status and the intended impact. For an ordinary enforcing policy use `POST /v1/policies/:id/rollback` with a reason and verify the returned status and higher bundle revision. Check both the affected and an unrelated workflow. ENFORCING moves to SHADOW. A second rollback from SHADOW revokes the policy. Re-read state after a timeout. Use the dedicated restoration flow for quarantines. Check any external rule separately.

### 9. Stuck quarantine

Read `GET /v1/quarantines/:id`, incident timeline, verification evidence and distribution. Escalate overdue reviews to the owner. Verify the actual fix, both test suites, fixed serving version and drained vulnerable instances. Record evidence for the five technical items, request restoration through `POST /v1/quarantines/:id/request-restoration` and have an authorized reviewer inspect the bound action. Only with all six true use `POST /v1/quarantines/:id/restore`. On 409 inspect missing items. On 403 inspect the grant. Verify policy withdrawal, traffic recovery and remaining side effects independently.

### 10. Partial propagation

Compare the application bundle history with `GET /v1/policy-bundles/:revision?applicationId=…`, agent heartbeats and the serving inventory. Separate pending, rejected, offline and active instances. An absent instance is unknown. Check identity, clock, trust, version and poll connectivity. Route around unprotected instances using the customer's approved infrastructure procedure if necessary. Confirm a safe canary on every serving version before marking containment.

### 11. Worker restart

Record outstanding IDs, attempts and latest persisted outcomes. Stop the worker gracefully and preserve Redis and PostgreSQL. Restart the same build with the same service URLs. Check for resumed work, duplicate side effects, stale jobs and missing evidence. Compare provider state before retrying writes. Never infer successful verification from a worker exit or empty queue.

## Retention and recovery evidence

`apps/control-plane/src/core.ts` defaults IMMUNE_RETENTION_EVENTS_DAYS to 30 and IMMUNE_RETENTION_AUDIT_DAYS to 365. Idempotency reservations carry 24-hour expiry. The default bundle validity is 86,400 seconds. Approval lifetime defaults to seven days. Expiry timestamps do not by themselves delete PostgreSQL rows. Check actual worker cleanup and the oldest remaining expired records. For the local database use a read-only count.

```sh
docker compose exec -T postgres psql -U immune -d immune -c "
SELECT count(*) AS expired_events FROM behavioral_events
WHERE expires_at < extract(epoch FROM now()) * 1000"
```

Retention of profiles, incident timelines, approvals, provider records, signing keys, Redis persistence, cached registration files and backups requires separate review. Keep credential-bearing database dumps encrypted and access restricted. Retention for derived data must account for stable pseudonyms. Rotating a pseudonym key breaks historical joins. Check restore procedures on an isolated target, including revision continuity and protection against duplicate external actions.
