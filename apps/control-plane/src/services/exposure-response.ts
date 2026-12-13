import { codeInventories, integrations, quarantines, vulnerabilities } from "@immune/db/schema";
import { ManifestSchema } from "@immune/repo-inventory/contract";
import { endpointsUsingPackage, type PackageUsage } from "@immune/repo-inventory/usage";
import { err, type Exposure, ok, type Result, type Severity } from "@immune/shared-types";
import { and, eq, inArray, ne } from "drizzle-orm";
import { createGitHubTokenClient, type GitHubApiError, type GitHubTokenClient, parseRepository, type RepoRef } from "../adapters/github";
import { fetchNpmVersion } from "../adapters/npm-registry";
import { type Actor, audit, type Ctx, lockApp, notFound, txResult } from "../core";
import { authorize } from "./authority";
import { fixPullRequestText, type LockOutcome, planManifestBump, planNpmLockBump } from "./dependency-fix";
import { afterPolicyChange, type ExternalState, externalOf } from "./external-enforcement";
import { raiseOrFold, timeline } from "./incidents";
import type { ApprovalRow } from "./policies";
import { quarantineOf, requestQuarantine } from "./quarantines";
import { approvalButtons, firewallLine, inlineCode, mrkdwn } from "./slack-reviews";
import { vulnOf } from "./vulnerabilities";

const ACTOR: Actor = { type: "system", id: "exposure-response" };
const MAX_SOURCE_FILES = 25;
const MAX_ENDPOINTS = 10;
const SEVERITY_RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

export interface RepositoryLink {
  client: GitHubTokenClient;
  repo: RepoRef;
}

/** The tenant's repository link, when one is connected and not bound to another application. */
export async function repositoryFor(ctx: Ctx, tenantId: string, applicationId: string): Promise<RepositoryLink | null> {
  const [row] = await ctx.db.select({ config: integrations.config }).from(integrations).where(and(eq(integrations.tenantId, tenantId), eq(integrations.provider, "github"), eq(integrations.connected, true))).limit(1);
  if (!row?.config.token || !row.config.repository) return null;
  if (row.config.applicationId && row.config.applicationId !== applicationId) return null;
  const repo = parseRepository(row.config.repository);
  if (!repo.ok) return null;
  return { repo: repo.value, client: createGitHubTokenClient({ token: row.config.token, baseUrl: ctx.config.githubApiUrl, fetch: ctx.externalFetch }) };
}

const plainVersion = (v: string): [number, number, number] | null => {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(v);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
};
const compare = (a: [number, number, number], b: [number, number, number]): number => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
/** The lowest version that fixes every advisory is the highest of their fixed versions. Null when any is unknown or not plain x.y.z. */
function fixFor(exposures: readonly Exposure[]): string | null {
  let best: { text: string; parts: [number, number, number] } | null = null;
  for (const e of exposures) {
    const parts = e.fixedVersion ? plainVersion(e.fixedVersion) : null;
    if (!e.fixedVersion || !parts) return null;
    if (!best || compare(parts, best.parts) > 0) best = { text: e.fixedVersion, parts };
  }
  return best?.text ?? null;
}

/** Endpoints whose handler references the package, read from the published code inventory and the source at that commit. */
async function usagesOf(ctx: Ctx, link: RepositoryLink, tenantId: string, applicationId: string, packageName: string): Promise<PackageUsage[]> {
  const [inventory] = await ctx.db.select().from(codeInventories).where(and(eq(codeInventories.applicationId, applicationId), eq(codeInventories.tenantId, tenantId))).limit(1);
  const manifest = ManifestSchema.safeParse(inventory?.manifest);
  if (!inventory || !manifest.success) return [];
  const paths = [...new Set(manifest.data.endpoints.map((e) => e.source.file))].slice(0, MAX_SOURCE_FILES);
  const files = new Map<string, string>();
  for (const path of paths) {
    const file = await link.client.getFile(link.repo, path, inventory.commit);
    if (file.ok) files.set(path, file.value.content);
  }
  return endpointsUsingPackage({ files, endpoints: manifest.data.endpoints, packageName }).slice(0, MAX_ENDPOINTS);
}

export interface FixPullRequest {
  number: number;
  htmlUrl: string;
  branch: string;
  title: string;
  existing: boolean;
  lock: LockOutcome["status"];
}
export type FixPullRequestError = { code: "github"; step: string; error: GitHubApiError } | { code: "plan" | "registry" | "archived"; message: string };

export interface FixRequest {
  packageName: string;
  fixedVersion: string;
  advisoryIds: string[];
  summary: string;
  usages: readonly PackageUsage[];
  containment?: { provider: string; ruleId: string | null; routes: string[] };
}

const MANIFEST = "package.json";
const NPM_LOCK = "package-lock.json";

/**
 * Opens (or finds) the upgrade pull request. Only the root `package.json` and an npm lockfile are edited; any
 * other layout gets the manifest change alone and a body that says the lockfile must be regenerated.
 */
export async function openFixPullRequest(ctx: Ctx, link: RepositoryLink, fix: FixRequest): Promise<Result<FixPullRequest, FixPullRequestError>> {
  const { client, repo } = link;
  const gh = <T>(step: string, r: Result<T, GitHubApiError>): Result<T, FixPullRequestError> => (r.ok ? r : err({ code: "github", step, error: r.error }));

  const info = gh("repository", await client.getRepository(repo));
  if (!info.ok) return info;
  if (info.value.archived) return err({ code: "archived", message: "the repository is archived" });
  const base = info.value.defaultBranch;

  const manifest = gh("read package.json", await client.getFile(repo, MANIFEST, base));
  if (!manifest.ok) return manifest;
  const bump = planManifestBump({ path: MANIFEST, text: manifest.value.content, packageName: fix.packageName, fixedVersion: fix.fixedVersion });
  if (!bump.ok) return err({ code: "plan", message: bump.error.message });

  let lock: LockOutcome = { status: "needs-regeneration", reason: `no ${NPM_LOCK} at the repository root` };
  const lockFile = await client.getFile(repo, NPM_LOCK, base);
  if (!lockFile.ok && lockFile.error.code !== "not-found") return gh("read package-lock.json", lockFile);
  if (lockFile.ok) {
    const registry = await fetchNpmVersion({ name: fix.packageName, version: fix.fixedVersion, registryUrl: ctx.config.npmRegistryUrl, fetch: ctx.externalFetch });
    if (!registry.ok && registry.error.code !== "not-found") return err({ code: "registry", message: registry.error.message });
    lock = registry.ok ? planNpmLockBump({ path: NPM_LOCK, text: lockFile.value.content, packageName: fix.packageName, fixedVersion: fix.fixedVersion, registry: registry.value, manifestRange: bump.value.to }) : { status: "needs-regeneration", reason: "the fixed version was not found in the npm registry" };
  }

  const text = fixPullRequestText({
    packageName: fix.packageName,
    from: bump.value.from,
    to: bump.value.to,
    advisoryIds: fix.advisoryIds,
    summary: fix.summary,
    endpoints: fix.usages.map((u) => ({ method: u.endpoint.method, route: u.endpoint.route, file: u.file, line: u.line, expression: u.expression })),
    lock: lock.status,
    ...(lock.status === "needs-regeneration" ? { lockReason: lock.reason } : {}),
    ...(fix.containment ? { containment: fix.containment } : {}),
  });
  const done = (pr: { number: number; htmlUrl: string }, existing: boolean): Result<FixPullRequest, FixPullRequestError> => ok({ ...pr, branch: text.branch, title: text.title, existing, lock: lock.status });

  const open = gh("find pull request", await client.findOpenPullRequest(repo, text.branch));
  if (!open.ok) return open;
  if (open.value) return done(open.value, true);

  const head = gh("read default branch", await client.getBranchHead(repo, base));
  if (!head.ok) return head;
  const branch = await client.createBranch(repo, text.branch, head.value.sha);
  // A branch left by an earlier attempt is reused: each file is written against whatever it holds now.
  if (!branch.ok && branch.error.code !== "conflict") return gh("create branch", branch);
  const changes = [bump.value.change, ...(lock.status === "updated" && lock.change.before !== lock.change.after ? [lock.change] : [])];
  for (const change of changes) {
    const current = gh(`read ${change.path}`, await client.getFile(repo, change.path, text.branch));
    if (!current.ok) return current;
    if (current.value.content === change.after) continue;
    const written = gh(`write ${change.path}`, await client.putFile(repo, { branch: text.branch, path: change.path, content: change.after, sha: current.value.sha, message: `${text.title}\n\n${change.path}` }));
    if (!written.ok) return written;
  }
  const request = { title: text.title, body: text.body, head: text.branch, base };
  let created = await client.createPullRequest(repo, { ...request, draft: true });
  // Draft pull requests do not exist on every plan (private repositories of free accounts refuse them).
  if (!created.ok && created.error.code === "invalid-request") created = await client.createPullRequest(repo, { ...request, draft: false });
  const pr = gh("create pull request", created);
  return pr.ok ? done(pr.value, false) : pr;
}

interface Contained {
  usages: PackageUsage[];
  policyId: string;
  quarantineId: string;
  approval: ApprovalRow | null;
  external: ExternalState[];
}

async function quarantineUsages(ctx: Ctx, tenantId: string, applicationId: string, incidentId: string, severity: Severity, packageName: string, installedVersion: string, advisoryIds: string[], usages: PackageUsage[]): Promise<Contained[]> {
  const open = (await ctx.db.select().from(quarantines).where(and(eq(quarantines.tenantId, tenantId), eq(quarantines.applicationId, applicationId), ne(quarantines.state, "RESTORED")))).map(quarantineOf);
  const covered = (method: string, route: string): boolean => open.some((q) => (q.scope.routes ?? []).includes(route) && (!q.scope.methods?.length || q.scope.methods.includes(method)));
  const byMethod = new Map<string, PackageUsage[]>();
  for (const usage of usages) {
    if (covered(usage.endpoint.method, usage.endpoint.route)) continue;
    byMethod.set(usage.endpoint.method, [...(byMethod.get(usage.endpoint.method) ?? []), usage]);
  }
  const out: Contained[] = [];
  // A scope is routes × methods, so endpoints are grouped by method to keep each quarantine exactly as wide as the evidence.
  for (const [method, group] of byMethod) {
    const routes = [...new Set(group.map((u) => u.endpoint.route))];
    const reason = `${packageName} ${installedVersion} is affected by ${advisoryIds.slice(0, 5).join(", ")} and is called from ${group.map((u) => `${u.file}:${u.line}`).join(", ")}`;
    const requested = await txResult(ctx, async (tx) => {
      if (!(await lockApp(tx, tenantId, applicationId))) return notFound("application");
      return requestQuarantine(ctx, tx, { tenantId, applicationId, incidentId, scope: { routes, methods: [method] }, reason, reviewInHours: 24, severity, confidence: 0.9, actor: ACTOR });
    });
    if (!requested.ok) {
      ctx.log.warn({ applicationId, packageName, code: requested.error.code }, "exposure containment was not requested");
      continue;
    }
    await afterPolicyChange(ctx, tenantId, applicationId, ACTOR);
    out.push({ usages: group, policyId: requested.value.policy.id, quarantineId: requested.value.quarantine.id, approval: requested.value.approval, external: await externalOf(ctx.db, tenantId, requested.value.policy.id) });
  }
  return out;
}

export interface ExposureResponse {
  packageName: string;
  installedVersion: string;
  fixedVersion: string | null;
  incidentId: string | null;
  endpoints: { method: string; route: string; file: string; line: number }[];
  quarantineIds: string[];
  pullRequest: FixPullRequest | null;
  pullRequestSkipped: string | null;
}

async function respondToPackage(ctx: Ctx, link: RepositoryLink, tenantId: string, applicationId: string, exposures: Exposure[]): Promise<ExposureResponse | null> {
  const [first] = exposures;
  if (!first) return null;
  const packageName = first.package;
  const installedVersion = first.installedVersion;
  const vulns = (await ctx.db.select().from(vulnerabilities).where(inArray(vulnerabilities.id, exposures.map((e) => e.vulnerabilityId)))).map(vulnOf);
  const worst = [...vulns].sort((a, b) => SEVERITY_RANK[b.severity ?? "medium"] - SEVERITY_RANK[a.severity ?? "medium"])[0];
  const severity: Severity = worst?.severity ?? "medium";
  const advisoryIds = [...new Set(vulns.map((v) => v.id))];
  const summary = worst?.summary ?? `${packageName} ${installedVersion} has known vulnerabilities`;
  const fixedVersion = fixFor(exposures);
  const usages = await usagesOf(ctx, link, tenantId, applicationId, packageName);

  let incidentId: string | null = null;
  let contained: Contained[] = [];
  if (usages.length > 0) {
    const raised = await raiseOrFold(
      ctx,
      ctx.db,
      {
        tenantId,
        applicationId,
        title: `${packageName} ${installedVersion}: ${advisoryIds.slice(0, 3).join(", ")}`,
        severity,
        confidence: 0.9,
        detectionSource: "vulnerability-intelligence",
        dedupKey: `exposure:${applicationId}:${packageName}@${installedVersion}`,
        potentialImpact: summary.slice(0, 1000),
        affectedEndpoints: usages.map((u) => ({ method: u.endpoint.method, route: u.endpoint.route })),
        vulnerabilityId: worst?.id ?? null,
        uncertainties: ["Static analysis found the package referenced in these handlers; whether the vulnerable function is reached with attacker-controlled input is not established."],
        count: 1,
        summary: `Vulnerable ${packageName} ${installedVersion} is called from ${usages.length} endpoint(s)`,
        // One message with the containment and the fix replaces the generic incident notice.
        notify: false,
      },
      ACTOR,
    );
    incidentId = raised.incident.id;
    contained = await quarantineUsages(ctx, tenantId, applicationId, incidentId, severity, packageName, installedVersion, advisoryIds, usages);
  }

  let pullRequest: FixPullRequest | null = null;
  let pullRequestSkipped: string | null = null;
  if (!fixedVersion) pullRequestSkipped = "no single fixed version is known for every advisory";
  else {
    const authority = await authorize(ctx, ctx.db, { tenantId, applicationId, action: "create-pull-requests", actor: ACTOR });
    if (authority.decision !== "allowed") pullRequestSkipped = `authority for create-pull-requests is ${authority.decision === "forbidden" ? "never" : "ask-first"}`;
    else {
      const edge = contained.flatMap((c) => c.external.filter((e) => e.status === "active").map((e) => ({ provider: e.provider, ruleId: e.resourceId, routes: c.usages.map((u) => `${u.endpoint.method} ${u.endpoint.route}`) })))[0];
      const opened = await openFixPullRequest(ctx, link, { packageName, fixedVersion, advisoryIds, summary, usages, ...(edge ? { containment: edge } : {}) });
      if (opened.ok) pullRequest = opened.value;
      else pullRequestSkipped = opened.error.code === "github" ? `GitHub refused "${opened.error.step}" (${opened.error.error.code})` : opened.error.message;
    }
  }

  const response: ExposureResponse = { packageName, installedVersion, fixedVersion, incidentId, endpoints: usages.map((u) => ({ method: u.endpoint.method, route: u.endpoint.route, file: u.file, line: u.line })), quarantineIds: contained.map((c) => c.quarantineId), pullRequest, pullRequestSkipped };
  await audit(ctx, ctx.db, { tenantId, actor: ACTOR, action: "exposure.respond", resourceType: "application", resourceId: applicationId, applicationId, detail: { ...response, pullRequest: pullRequest ? { number: pullRequest.number, url: pullRequest.htmlUrl, existing: pullRequest.existing, lock: pullRequest.lock } : null, advisoryIds } });
  if (incidentId && pullRequest) await timeline(ctx, ctx.db, tenantId, incidentId, "action", ACTOR, `Fix pull request ${pullRequest.existing ? "already open" : "opened"}: ${pullRequest.htmlUrl}`, { number: pullRequest.number });

  const blocks: unknown[] = [
    { type: "header", text: { type: "plain_text", text: `${packageName} ${installedVersion} is vulnerable`.slice(0, 150) } },
    { type: "section", text: { type: "mrkdwn", text: `*${mrkdwn(advisoryIds.slice(0, 5).join(", "))}* · ${severity}\n${mrkdwn(summary.slice(0, 600))}` } },
    {
      type: "section",
      text: { type: "mrkdwn", text: usages.length > 0 ? `*Endpoints calling it*\n${usages.map((u) => `• ${inlineCode(`${u.endpoint.method} ${u.endpoint.route}`, 120)} — ${mrkdwn(u.file)}:${u.line} ${inlineCode(u.expression, 120)}`).join("\n")}` : "*Endpoints calling it*\nNone found in the published code inventory; nothing was blocked." },
    },
  ];
  for (const c of contained) {
    const what = c.usages.map((u) => inlineCode(`${u.endpoint.method} ${u.endpoint.route}`, 120)).join(", ");
    if (c.approval) {
      blocks.push({ type: "section", text: { type: "mrkdwn", text: `*Firewall*\nBlocking ${what} is waiting for approval.` } });
      blocks.push(approvalButtons(tenantId, c.approval, "Block endpoint", false));
    } else blocks.push({ type: "section", text: { type: "mrkdwn", text: `*Firewall*\n${what} quarantined.\n${c.external.length > 0 ? c.external.map(firewallLine).join("\n") : "No firewall connected: enforced by Immune agents only."}` } });
  }
  blocks.push({ type: "section", text: { type: "mrkdwn", text: pullRequest ? `*Fix*\n<${pullRequest.htmlUrl}|#${pullRequest.number} ${mrkdwn(pullRequest.title)}>${pullRequest.lock === "needs-regeneration" ? "\nThe lockfile must be regenerated on the branch." : ""}` : `*Fix*\nNo pull request: ${mrkdwn(pullRequestSkipped ?? "unknown reason")}.${fixedVersion ? ` Upgrade to ${inlineCode(fixedVersion, 40)}.` : ""}` } });
  const pending = contained.find((c) => c.approval)?.approval;
  const sent = await ctx.slack.postMessage(tenantId, { text: `${packageName} ${installedVersion} is vulnerable (${advisoryIds.slice(0, 3).join(", ")})`, blocks, ...(incidentId ? { incidentId } : {}), ...(pending ? { approvalId: pending.id } : {}) });
  if (incidentId) await timeline(ctx, ctx.db, tenantId, incidentId, "notification", { type: "system", id: "slack" }, sent.ok ? `Slack notification sent (${sent.value.mode})` : `Slack notification failed (${sent.error.code})`);
  return response;
}

/**
 * Runs for exposures the matcher just created, when the tenant connected a repository: finds the endpoints that
 * call the package, asks for their quarantine, and opens the upgrade pull request. Each step goes through the
 * authority matrix; with the defaults the quarantine waits for approval and no pull request is opened.
 */
export async function respondToNewExposures(ctx: Ctx, tenantId: string, applicationId: string, created: readonly Exposure[]): Promise<ExposureResponse[]> {
  if (created.length === 0) return [];
  const out: ExposureResponse[] = [];
  try {
    const link = await repositoryFor(ctx, tenantId, applicationId);
    if (!link) return [];
    const byPackage = new Map<string, Exposure[]>();
    for (const e of created) byPackage.set(`${e.package}@${e.installedVersion}`, [...(byPackage.get(`${e.package}@${e.installedVersion}`) ?? []), e]);
    for (const group of byPackage.values()) {
      const response = await respondToPackage(ctx, link, tenantId, applicationId, group);
      if (response) out.push(response);
    }
  } catch (e) {
    ctx.log.warn({ err: e, applicationId }, "exposure response failed");
  }
  return out;
}
