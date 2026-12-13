import { newId } from "@immune/db";
import { applications, dependencies, endpoints, exposures, vulnerabilities, vulnerabilitySources } from "@immune/db/schema";
import { type Exposure, MitigationClassSchema, type Vulnerability } from "@immune/shared-types";
import { and, eq, isNull, sql } from "drizzle-orm";
import * as engines from "../adapters/engines";
import { type Actor, audit, type Ctx } from "../core";
import { respondToNewExposures } from "./exposure-response";

export const vulnOf = (row: { data: unknown }): Vulnerability => row.data as Vulnerability;
export const exposureOf = (row: { data: unknown }): Exposure => row.data as Exposure;

/** Evidence the mitigation classifier needs about one application: routes and the request content types agents observed on them. */
export async function mitigationContext(ctx: Ctx, tenantId: string, applicationId: string): Promise<{ endpoints: { route: string; contentTypes: string[] }[] }> {
  const rows = await ctx.db.select({ route: endpoints.route, contentTypes: endpoints.contentTypes }).from(endpoints).where(and(eq(endpoints.tenantId, tenantId), eq(endpoints.applicationId, applicationId))).limit(2000);
  return { endpoints: rows.filter((r) => r.contentTypes.length > 0) };
}

export const affectedBy = (vuln: Vulnerability, pkg: string): Vulnerability => ({ ...vuln, affected: vuln.affected.filter((a) => a.package === pkg) });

export interface IngestResult {
  source: engines.AdvisorySourceName;
  ingested: number;
  updated: number;
  rejected: number;
  replayed: boolean;
  engine: "vulnerability-intelligence" | "unavailable";
  ids: string[];
}

/**
 * Stores advisories in the global catalogue. Normalization and merging belong to @immune/vulnerability-intelligence;
 * without it only advisories already in the canonical Vulnerability shape are accepted — nothing is guessed.
 */
export async function ingestAdvisories(ctx: Ctx, source: engines.AdvisorySourceName, inline: unknown[] | undefined, tenantId?: string): Promise<IngestResult> {
  const out: IngestResult = { source, ingested: 0, updated: 0, rejected: 0, replayed: source === "fixture", engine: "vulnerability-intelligence", ids: [] };
  const now = ctx.now();
  let raw = inline;
  let nextCursor: string | null | undefined;
  if (!raw) {
    const [state] = await ctx.db.select().from(vulnerabilitySources).where(eq(vulnerabilitySources.source, source)).limit(1);
    const deps = source === "osv" ? await ctx.db.selectDistinct({ name: dependencies.name, version: dependencies.version }).from(dependencies).where(and(eq(dependencies.ecosystem, "npm"), tenantId ? eq(dependencies.tenantId, tenantId) : undefined)).limit(20_000) : [];
    const cves = source === "epss" ? (await ctx.db.select({ id: vulnerabilities.id, aliases: vulnerabilities.aliases }).from(vulnerabilities).limit(20_000)).flatMap((v) => [v.id, ...v.aliases]).filter((id) => id.startsWith("CVE-")) : [];
    const fetched = await engines.fetchAdvisories(source, state?.cursor ?? null, { dependencies: deps, cves: [...new Set(cves)], fixtureFiles: (process.env.IMMUNE_ADVISORY_FIXTURES ?? "").split(",").filter(Boolean), githubToken: process.env.GITHUB_TOKEN });
    if (!fetched.ok) {
      await ctx.db.insert(vulnerabilitySources).values({ source, lastRunAt: now, lastStatus: fetched.error.code }).onConflictDoUpdate({ target: vulnerabilitySources.source, set: { lastRunAt: now, lastStatus: fetched.error.code } });
      return { ...out, engine: fetched.error.code === "engine-unavailable" ? "unavailable" : "vulnerability-intelligence" };
    }
    raw = fetched.value.advisories;
    nextCursor = fetched.value.nextCursor;
  }
  for (const advisory of raw) {
    let vuln: Vulnerability | null = null;
    const normalized = engines.normalizeAdvisory(advisory, source, now);
    if (!normalized.ok) {
      out.rejected++;
      continue;
    }
    vuln = normalized.value;
    const [existing] = await ctx.db.select().from(vulnerabilities).where(eq(vulnerabilities.id, vuln.id)).limit(1);
    if (existing) {
      const merged = engines.mergeVulnerability(vulnOf(existing), vuln);
      vuln = merged.ok ? merged.value : { ...vuln, revision: vulnOf(existing).revision + 1 };
      out.updated++;
    } else out.ingested++;
    const row = { aliases: vuln.aliases, severity: vuln.severity ?? null, knownExploited: vuln.knownExploited, replayed: vuln.replayed, packages: [...new Set(vuln.affected.map((a) => a.package))], data: vuln, updatedAt: now };
    await ctx.db.insert(vulnerabilities).values({ id: vuln.id, createdAt: now, ...row }).onConflictDoUpdate({ target: vulnerabilities.id, set: row });
    out.ids.push(vuln.id);
  }
  await ctx.db
    .insert(vulnerabilitySources)
    .values({ source, cursor: nextCursor ?? null, lastRunAt: now, lastStatus: "ok", ingested: out.ingested + out.updated })
    .onConflictDoUpdate({ target: vulnerabilitySources.source, set: { ...(nextCursor !== undefined ? { cursor: nextCursor } : {}), lastRunAt: now, lastStatus: "ok", ingested: sql`${vulnerabilitySources.ingested} + ${out.ingested + out.updated}` } });
  return out;
}

/** Matches the stored inventory of one application against the catalogue. Returns the number of new exposures. */
export async function matchApplicationExposures(ctx: Ctx, tenantId: string, applicationId: string): Promise<number> {
  const deps = await ctx.db.select().from(dependencies).where(and(eq(dependencies.tenantId, tenantId), eq(dependencies.applicationId, applicationId)));
  if (deps.length === 0) return 0;
  const names = [...new Set(deps.map((d) => d.name))];
  const candidates = await ctx.db.select().from(vulnerabilities).where(sql`${vulnerabilities.packages} ?| ${sql.param(names)}::text[]`).limit(5000);
  let created = 0;
  const fresh: Exposure[] = [];
  const now = ctx.now();
  const context = await mitigationContext(ctx, tenantId, applicationId);
  for (const row of candidates) {
    const vuln = vulnOf(row);
    const matches = engines.matchInventory(vuln, deps.flatMap((d) => (d.ecosystem === "npm" ? [{ name: d.name, version: d.version, ecosystem: "npm" as const, source: d.source }] : [])));
    if (!matches.ok) continue;
    for (const m of matches.value) {
      const evidence = deps.filter((d) => d.name === m.package && d.version === m.installedVersion);
      const presence = evidence.some((d) => d.source === "runtime") ? "runtime" : (evidence[0]?.source ?? "lockfile");
      const mitigation = engines.classifyMitigation(affectedBy(vuln, m.package), context);
      const mitigationClass = mitigation.ok ? MitigationClassSchema.safeParse(mitigation.value.class) : null;
      const exposure: Exposure = {
        id: newId("exp"),
        tenantId,
        applicationId,
        vulnerabilityId: vuln.id,
        package: m.package,
        installedVersion: m.installedVersion,
        fixedVersion: m.fixedVersion,
        presence,
        reachability: "unknown",
        reachabilityEvidence: [],
        mitigationClass: mitigationClass?.success ? mitigationClass.data : "insufficient-evidence",
        proposedPolicyId: null,
        status: "open",
        createdAt: now,
        updatedAt: now,
      };
      const inserted = await ctx.db
        .insert(exposures)
        .values({ id: exposure.id, tenantId, applicationId, vulnerabilityId: vuln.id, package: m.package, installedVersion: m.installedVersion, status: "open", data: exposure, createdAt: now, updatedAt: now })
        .onConflictDoNothing()
        .returning({ id: exposures.id });
      created += inserted.length;
      if (inserted.length > 0) fresh.push(exposure);
    }
  }
  await respondToNewExposures(ctx, tenantId, applicationId, fresh);
  return created;
}

export async function matchTenantExposures(ctx: Ctx, tenantId: string): Promise<number> {
  const apps = await ctx.db.select({ id: applications.id }).from(applications).where(and(eq(applications.tenantId, tenantId), isNull(applications.deletedAt)));
  let created = 0;
  for (const a of apps) created += await matchApplicationExposures(ctx, tenantId, a.id);
  return created;
}

export async function auditIngest(ctx: Ctx, tenantId: string, actor: Actor, result: IngestResult, requestId?: string | null): Promise<void> {
  await audit(ctx, ctx.db, { tenantId, actor, action: "vulnerability.ingest", resourceType: "vulnerability-source", resourceId: result.source, requestId, detail: { ingested: result.ingested, updated: result.updated, rejected: result.rejected, engine: result.engine } });
}

