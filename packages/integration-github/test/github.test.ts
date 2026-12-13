import { type RemediationContext, buildRemediationContext } from "@immune/incident-engine";
import type { Incident, Vulnerability } from "@immune/shared-types";
import { describe, expect, it } from "vitest";
import {
  GITHUB_APP_PERMISSIONS,
  GITHUB_REQUESTED_PERMISSIONS,
  type GitHubClient,
  GitHubIntegration,
  InMemoryIncidentRepoLinkStore,
  LocalGitHubClient,
  buildRemediationIssue,
  buildRemediationPullRequest,
} from "../src/index";

const REPO = { owner: "acme", repo: "prod-api" };

const incident: Incident = {
  id: "inc_1",
  tenantId: "t_1",
  applicationId: "app_1",
  deploymentId: "dep_1",
  title: "Path traversal in file processing @acme/security fixes #12 <!-- hidden -->",
  state: "CONTAINED",
  severity: "critical",
  confidence: 0.9,
  detectionSource: "vulnerability-intelligence",
  dedupKey: "dk",
  vulnerabilityId: "CVE-2025-0001",
  affectedEndpoints: [{ method: "POST", route: "/files/process" }],
  affectedSessions: [],
  behavioralDeviations: [],
  potentialImpact: "Arbitrary file read",
  observedImpact: null,
  containmentStatus: "contained",
  activePolicyIds: ["pol_q1"],
  remediationRecommendations: [],
  verificationRequirements: ["Traversal payloads are rejected"],
  uncertainties: ["Reachability of the vulnerable function was not proven"],
  assignedOwner: null,
  signalCount: 3,
  createdAt: 1,
  updatedAt: 2,
  resolvedAt: null,
};
const vulnerability: Vulnerability = {
  id: "CVE-2025-0001",
  aliases: [],
  summary: "Path traversal in file-proc",
  sources: [{ source: "osv", url: "https://osv.dev/vulnerability/CVE-2025-0001", fetchedAt: 1 }],
  affected: [],
  cwes: ["CWE-22"],
  knownExploited: false,
  exposureRequirements: [],
  mitigations: [],
  confidence: 0.9,
  revision: 1,
  replayed: false,
};
const context = (over: Parameters<typeof buildRemediationContext>[2] = {}): RemediationContext =>
  buildRemediationContext(incident, vulnerability, { deployment: { gitCommit: "abc123", appVersion: "1.4.2" }, components: [{ package: "file-proc", installedVersion: "2.1.0", fixedVersion: "2.1.4" }], ...over }, 9);

describe("permission manifest", () => {
  it("asks only for what the integration uses and never for write access to code or admin surfaces", () => {
    expect(GITHUB_APP_PERMISSIONS).toEqual({ metadata: "read", contents: "read", deployments: "read", issues: "write", pull_requests: "write" });
    expect(GITHUB_REQUESTED_PERMISSIONS.map((p) => `${p.name}:${p.access}`)).toEqual(Object.entries(GITHUB_APP_PERMISSIONS).map(([k, v]) => `${k}:${v}`));
    expect(GITHUB_REQUESTED_PERMISSIONS.find((p) => p.name === "pull_requests")?.optional).toBe(true);
    for (const forbidden of ["administration", "actions", "workflows", "secrets", "members"]) expect(Object.keys(GITHUB_APP_PERMISSIONS)).not.toContain(forbidden);
  });

  it("offers no way to merge, push or deploy", () => {
    const client: GitHubClient = new LocalGitHubClient();
    const methods = Object.getOwnPropertyNames(Object.getPrototypeOf(client));
    expect(methods.filter((m) => /^(merge|push|deploy|approve|delete|update|close)/i.test(m))).toEqual([]);
  });
});

describe("LocalGitHubClient", () => {
  const seeded = (): LocalGitHubClient => {
    const gh = new LocalGitHubClient();
    gh.seed(REPO, {
      files: { "package.json": '{"dependencies":{"file-proc":"2.1.0"}}', "pnpm-lock.yaml": "lockfileVersion: '9.0'", "README.md": "ignored" },
      commits: { abc123: { committedAt: "2026-12-01T10:00:00Z", message: "release 1.4.2" }, def456: { committedAt: "2026-12-02T10:00:00Z", message: "release 1.4.3" } },
      deployments: [
        { sha: "abc123", environment: "production" },
        { sha: "def456", environment: "staging" },
      ],
      branches: ["main", "fix/inc-1"],
    });
    return gh;
  };

  it("returns repository metadata and not-found for unknown repositories", async () => {
    const gh = seeded();
    expect(await gh.getRepository(REPO)).toMatchObject({ ok: true, value: { defaultBranch: "main" } });
    expect(await gh.getRepository({ owner: "acme", repo: "other" })).toEqual({ ok: false, error: { code: "not-found" } });
  });

  it("identifies the deployment commit from a GitHub deployment or confirms an agent-reported sha", async () => {
    const gh = seeded();
    expect(await gh.identifyDeploymentCommit(REPO, { environment: "production" })).toMatchObject({ ok: true, value: { sha: "abc123", source: "github-deployment", environment: "production" } });
    expect(await gh.identifyDeploymentCommit(REPO, { sha: "def456" })).toMatchObject({ ok: true, value: { sha: "def456", source: "agent-reported" } });
    expect(await gh.identifyDeploymentCommit(REPO, { sha: "000000" })).toEqual({ ok: false, error: { code: "not-found" } });
    expect(await gh.identifyDeploymentCommit(REPO, { environment: "canary" })).toEqual({ ok: true, value: null });
  });

  it("reads only supported dependency manifests", async () => {
    const res = await seeded().readDependencyManifests(REPO);
    expect(res.ok && res.value.map((f) => f.path)).toEqual(["package.json", "pnpm-lock.yaml"]);
  });

  it("records issues and draft pull requests, and refuses a PR without an existing head branch", async () => {
    const gh = seeded();
    const issue = buildRemediationIssue({ context: context(), incidentUrl: "https://immune.example/incidents/inc_1" });
    const created = await gh.createIssue(REPO, issue);
    expect(created).toMatchObject({ ok: true, value: { number: 1 } });
    expect(await gh.createPullRequest(REPO, { title: "t", body: "b", head: "fix/missing", base: "main" })).toMatchObject({ ok: false, error: { code: "invalid-request" } });
    expect(await gh.createPullRequest(REPO, { title: "t", body: "b", head: "main", base: "main" })).toMatchObject({ ok: false, error: { code: "invalid-request" } });
    const pr = await gh.createPullRequest(REPO, { title: "t", body: "b", head: "fix/inc-1", base: "main" });
    expect(pr.ok).toBe(true);
    expect(gh.created().map((r) => `${r.kind}:${r.draft}`)).toEqual(["issue:false", "pull-request:true"]);
    expect(gh.created()[0]?.labels).toEqual(["security", "immune"]);
  });

  it("labels itself as a local adapter and links incidents to repositories per tenant", async () => {
    const gh = seeded();
    expect(await new GitHubIntegration(gh, () => 1).status()).toMatchObject({ kind: "github", connected: false, mode: "local-adapter" });
    const links = new InMemoryIncidentRepoLinkStore();
    await links.put({ tenantId: "t_1", incidentId: "inc_1", repo: REPO, deploymentCommit: "abc123", issue: { number: 1, htmlUrl: "x" }, pullRequest: null, linkedAt: 1 });
    expect((await links.get("t_1", "inc_1"))?.repo).toEqual(REPO);
    expect(await links.get("t_2", "inc_1")).toBeNull();
  });
});

describe("issue and pull request bodies", () => {
  const HEADINGS = ["## Incident reference", "## Vulnerability reference", "## Root cause", "## Proposed fix", "## Security reasoning", "## Tests", "## Known limitations", "## Verification status"];

  it("issue contains every required section and states that nothing is verified yet", () => {
    const issue = buildRemediationIssue({ context: context(), incidentUrl: "https://immune.example/incidents/inc_1" });
    for (const h of HEADINGS) expect(issue.body).toContain(h);
    expect(issue.title).toMatch(/^\[Immune\] CRITICAL: /);
    expect(issue.body).toContain("[inc_1](https://immune.example/incidents/inc_1)");
    expect(issue.body).toContain("**CVE-2025-0001** (CWE-22)");
    expect(issue.body).toContain("`file-proc@2.1.0` → fixed in `2.1.4`");
    expect(issue.body).toContain("Deployed commit: `abc123`");
    expect(issue.body).toContain("Upgrade file-proc from 2.1.0 to 2.1.4 or later and redeploy.");
    expect(issue.body).toContain("Traversal payloads are rejected");
    expect(issue.body).toContain("Reachability of the vulnerable function was not proven");
    expect(issue.body).toContain("**Not verified.**");
    expect(issue.body).toContain("**Observed:** Not established by current evidence.");
    expect(issue.body).toContain("**Potential:** Arbitrary file read");
  });

  it("neutralizes mentions, issue references and hidden HTML from incident text", () => {
    const issue = buildRemediationIssue({ context: context(), incidentUrl: "https://immune.example/incidents/inc_1" });
    expect(issue.title).not.toContain("@acme");
    expect(issue.title).not.toContain("#12");
    expect(issue.title).not.toContain("<!--");
    expect(issue.title).toContain("@​acme");
  });

  it("pull request carries the author's fix, tests and limitations, the real verification result, and never claims to merge", () => {
    const pr = buildRemediationPullRequest({
      context: context({ verification: [{ id: "ver_1", kind: "remediation-verification", status: "completed", result: "mitigation-verified-under-tested-conditions", securityTestsPass: true, regressionTestsPass: true, limitations: ["Only the upload path was replayed"] }] }),
      incidentUrl: "https://immune.example/incidents/inc_1",
      proposedFix: { summary: "Upgrade file-proc and reject path separators in filenames.", changes: ["package.json: file-proc 2.1.4", "src/files.ts: validate filename"], securityReasoning: "Removes the vulnerable code path and adds input validation as defense in depth.", testsAdded: ["test/files.traversal.test.ts"] },
      knownLimitations: ["Archive extraction is not covered"],
    });
    for (const h of HEADINGS) expect(pr.body).toContain(h);
    expect(pr.body).toContain("Upgrade file-proc and reject path separators in filenames.");
    expect(pr.body).toContain("- src/files.ts: validate filename");
    expect(pr.body).toContain("Removes the vulnerable code path");
    expect(pr.body).toContain("- test/files.traversal.test.ts");
    expect(pr.body).toContain("Archive extraction is not covered");
    expect(pr.body).toContain("`ver_1` (remediation-verification): **completed** — mitigation-verified-under-tested-conditions");
    expect(pr.body).toContain("Limitations: Only the upload path was replayed");
    expect(pr.body).toContain("Immune does not merge or deploy");
    expect(pr.body).not.toContain("**Not verified.**");
  });
});
