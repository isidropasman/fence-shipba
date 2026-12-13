import type { RemediationContext } from "@immune/incident-engine";
import type { Integration, IntegrationStatus, RequestedPermission, SecretValue } from "@immune/integration-sdk";
import { type Result, err, ok } from "@immune/shared-types";
import { App, Octokit } from "octokit";

/* ───────────── Permission manifest ───────────── */

/**
 * GitHub App repository permissions, by the names used in the App manifest (`default_permissions`).
 * Deliberately absent: administration, actions, workflows, secrets, members, checks, statuses, merge queues.
 * `contents` stays read-only: Immune reads manifests and commits, it never pushes code. A remediation PR is opened
 * from a branch someone else pushed (the developer or their coding agent).
 */
export const GITHUB_APP_PERMISSIONS = { metadata: "read", contents: "read", deployments: "read", issues: "write", pull_requests: "write" } as const;

export const GITHUB_REQUESTED_PERMISSIONS: readonly RequestedPermission[] = [
  { name: "metadata", access: "read", reason: "Identify the repository and its default branch (mandatory for every GitHub App)." },
  { name: "contents", access: "read", reason: "Read dependency manifests and lockfiles, and resolve the commit a deployment runs." },
  { name: "deployments", access: "read", reason: "Match a running deployment to the commit that produced it." },
  { name: "issues", access: "write", reason: "Open a remediation issue for an incident." },
  { name: "pull_requests", access: "write", reason: "Open a draft remediation pull request from an existing branch. Immune never merges.", optional: true },
];

/* ───────────── Contract ───────────── */

export interface RepoRef {
  owner: string;
  repo: string;
}

export interface RepositoryInfo extends RepoRef {
  defaultBranch: string;
  private: boolean;
  htmlUrl: string;
  archived: boolean;
}

export interface DeploymentCommit {
  sha: string;
  /** How the commit was established. `agent-reported` = the runtime agent sent this sha and GitHub confirmed it exists. */
  source: "github-deployment" | "agent-reported";
  environment: string | null;
  committedAt: string | null;
  message: string | null;
  htmlUrl: string | null;
}

export const SUPPORTED_MANIFESTS = ["package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "npm-shrinkwrap.json"] as const;

export interface ManifestFile {
  path: string;
  sha: string;
  size: number;
  content: string;
}

export interface CreatedRef {
  number: number;
  htmlUrl: string;
}

export interface PullRequestInput {
  title: string;
  body: string;
  /** Existing branch that already contains the fix. Immune does not create or push it. */
  head: string;
  base: string;
}

export type GitHubError =
  | { code: "not-found" }
  | { code: "permission-denied"; message: string }
  | { code: "rate-limited"; retryAfterSeconds: number | null }
  | { code: "invalid-request"; message: string }
  | { code: "github-unavailable"; message: string };

/** There is intentionally no merge, push, approve or deploy operation on this interface. */
export interface GitHubClient {
  readonly mode: "github-app" | "local-adapter";
  getRepository(repo: RepoRef): Promise<Result<RepositoryInfo, GitHubError>>;
  /** With `sha`: confirm that commit. Without: the latest GitHub deployment for `environment`. Null = cannot be established. */
  identifyDeploymentCommit(repo: RepoRef, query: { sha?: string; environment?: string }): Promise<Result<DeploymentCommit | null, GitHubError>>;
  /** Root-level manifests only; missing files are skipped, never guessed. */
  readDependencyManifests(repo: RepoRef, ref?: string): Promise<Result<ManifestFile[], GitHubError>>;
  createIssue(repo: RepoRef, issue: { title: string; body: string; labels?: string[] }): Promise<Result<CreatedRef, GitHubError>>;
  /** Always opened as a draft. */
  createPullRequest(repo: RepoRef, pr: PullRequestInput): Promise<Result<CreatedRef, GitHubError>>;
  checkConnection(): Promise<Result<true, GitHubError>>;
}

/* ───────────── GitHub App (official octokit) ───────────── */

const MAX_MANIFEST_BYTES = 5 * 1024 * 1024;

const toGitHubError = (cause: unknown): GitHubError => {
  const e = typeof cause === "object" && cause !== null ? (cause as { status?: unknown; message?: unknown; response?: { headers?: Record<string, unknown> } }) : {};
  const status = typeof e.status === "number" ? e.status : 0;
  const message = typeof e.message === "string" ? e.message.slice(0, 300) : "unknown error";
  const headers = e.response?.headers ?? {};
  if (status === 404) return { code: "not-found" };
  if (status === 429 || (status === 403 && (headers["x-ratelimit-remaining"] === "0" || headers["retry-after"] !== undefined))) {
    const retry = Number(headers["retry-after"]);
    return { code: "rate-limited", retryAfterSeconds: Number.isFinite(retry) ? retry : null };
  }
  if (status === 401 || status === 403) return { code: "permission-denied", message };
  if (status === 400 || status === 409 || status === 422) return { code: "invalid-request", message };
  return { code: "github-unavailable", message };
};

export interface GitHubAppConfig {
  appId: string | number;
  privateKey: SecretValue;
  installationId: number;
  /** GitHub Enterprise Server API root, e.g. https://github.example.com/api/v3. */
  baseUrl?: string;
}

type InstallationOctokit = Awaited<ReturnType<App["getInstallationOctokit"]>>;

export class GitHubAppClient implements GitHubClient {
  readonly mode = "github-app" as const;
  private readonly app: App;
  private octokit: InstallationOctokit | null = null;

  constructor(private readonly config: GitHubAppConfig) {
    this.app = new App({ appId: config.appId, privateKey: config.privateKey.reveal(), ...(config.baseUrl ? { Octokit: Octokit.defaults({ baseUrl: config.baseUrl }) } : {}) });
  }

  private async client(): Promise<InstallationOctokit> {
    this.octokit ??= await this.app.getInstallationOctokit(this.config.installationId);
    return this.octokit;
  }

  private async run<T>(fn: (octokit: InstallationOctokit) => Promise<T>): Promise<Result<T, GitHubError>> {
    try {
      return ok(await fn(await this.client()));
    } catch (cause) {
      return err(toGitHubError(cause));
    }
  }

  getRepository(repo: RepoRef): Promise<Result<RepositoryInfo, GitHubError>> {
    return this.run(async (octokit) => {
      const { data } = await octokit.request("GET /repos/{owner}/{repo}", { owner: repo.owner, repo: repo.repo });
      return { owner: data.owner.login, repo: data.name, defaultBranch: data.default_branch, private: data.private, htmlUrl: data.html_url, archived: data.archived };
    });
  }

  identifyDeploymentCommit(repo: RepoRef, query: { sha?: string; environment?: string }): Promise<Result<DeploymentCommit | null, GitHubError>> {
    return this.run(async (octokit) => {
      let sha = query.sha;
      let source: DeploymentCommit["source"] = "agent-reported";
      let environment = query.environment ?? null;
      if (!sha) {
        const { data } = await octokit.request("GET /repos/{owner}/{repo}/deployments", { ...repo, per_page: 1, ...(query.environment ? { environment: query.environment } : {}) });
        const latest = data[0];
        if (!latest) return null;
        sha = latest.sha;
        source = "github-deployment";
        environment = latest.environment;
      }
      const { data: commit } = await octokit.request("GET /repos/{owner}/{repo}/commits/{ref}", { ...repo, ref: sha });
      return { sha: commit.sha, source, environment, committedAt: commit.commit.committer?.date ?? null, message: commit.commit.message.split("\n")[0] ?? null, htmlUrl: commit.html_url };
    });
  }

  async readDependencyManifests(repo: RepoRef, ref?: string): Promise<Result<ManifestFile[], GitHubError>> {
    const files: ManifestFile[] = [];
    for (const path of SUPPORTED_MANIFESTS) {
      const res = await this.run(async (octokit) => (await octokit.request("GET /repos/{owner}/{repo}/contents/{path}", { ...repo, path, ...(ref ? { ref } : {}) })).data);
      if (!res.ok) {
        if (res.error.code === "not-found") continue;
        return res;
      }
      const file = res.value;
      if (Array.isArray(file) || file.type !== "file" || file.size > MAX_MANIFEST_BYTES || typeof file.content !== "string") continue;
      files.push({ path, sha: file.sha, size: file.size, content: Buffer.from(file.content, "base64").toString("utf8") });
    }
    return ok(files);
  }

  createIssue(repo: RepoRef, issue: { title: string; body: string; labels?: string[] }): Promise<Result<CreatedRef, GitHubError>> {
    return this.run(async (octokit) => {
      const { data } = await octokit.request("POST /repos/{owner}/{repo}/issues", { ...repo, title: issue.title, body: issue.body, ...(issue.labels ? { labels: issue.labels } : {}) });
      return { number: data.number, htmlUrl: data.html_url };
    });
  }

  createPullRequest(repo: RepoRef, pr: PullRequestInput): Promise<Result<CreatedRef, GitHubError>> {
    return this.run(async (octokit) => {
      const { data } = await octokit.request("POST /repos/{owner}/{repo}/pulls", { ...repo, title: pr.title, body: pr.body, head: pr.head, base: pr.base, draft: true, maintainer_can_modify: false });
      return { number: data.number, htmlUrl: data.html_url };
    });
  }

  async checkConnection(): Promise<Result<true, GitHubError>> {
    const res = await this.run(async (octokit) => octokit.request("GET /installation/repositories", { per_page: 1 }));
    return res.ok ? ok(true) : res;
  }
}

/* ───────────── Local adapter ───────────── */

export interface LocalRepository {
  info: RepositoryInfo;
  /** path → content at the default ref. */
  files: Record<string, string>;
  commits: Record<string, { committedAt: string; message: string }>;
  deployments: { sha: string; environment: string }[];
  branches: string[];
}

export interface LocalGitHubRecord {
  kind: "issue" | "pull-request";
  repo: RepoRef;
  number: number;
  title: string;
  body: string;
  labels: string[];
  head: string | null;
  base: string | null;
  draft: boolean;
}

/**
 * LOCAL TEST ADAPTER — not GitHub. Serves repositories seeded in memory and records the issues / pull requests that
 * would have been created. Nothing is sent anywhere. Used when no GitHub App is configured.
 */
export class LocalGitHubClient implements GitHubClient {
  readonly mode = "local-adapter" as const;
  private readonly repos = new Map<string, LocalRepository>();
  private readonly records: LocalGitHubRecord[] = [];
  private seq = 0;

  private key(repo: RepoRef): string {
    return `${repo.owner}/${repo.repo}`.toLowerCase();
  }

  seed(repo: RepoRef, data: Partial<Omit<LocalRepository, "info">> & { defaultBranch?: string } = {}): void {
    const defaultBranch = data.defaultBranch ?? "main";
    this.repos.set(this.key(repo), {
      info: { ...repo, defaultBranch, private: true, htmlUrl: `local-adapter://github/${repo.owner}/${repo.repo}`, archived: false },
      files: data.files ?? {},
      commits: data.commits ?? {},
      deployments: data.deployments ?? [],
      branches: data.branches ?? [defaultBranch],
    });
  }

  created(): readonly LocalGitHubRecord[] {
    return this.records;
  }

  async getRepository(repo: RepoRef): Promise<Result<RepositoryInfo, GitHubError>> {
    const found = this.repos.get(this.key(repo));
    return found ? ok(found.info) : err({ code: "not-found" });
  }

  async identifyDeploymentCommit(repo: RepoRef, query: { sha?: string; environment?: string }): Promise<Result<DeploymentCommit | null, GitHubError>> {
    const found = this.repos.get(this.key(repo));
    if (!found) return err({ code: "not-found" });
    const deployment = query.sha ? undefined : [...found.deployments].reverse().find((d) => !query.environment || d.environment === query.environment);
    const sha = query.sha ?? deployment?.sha;
    if (!sha) return ok(null);
    const commit = found.commits[sha];
    if (!commit) return err({ code: "not-found" });
    return ok({ sha, source: query.sha ? "agent-reported" : "github-deployment", environment: deployment?.environment ?? query.environment ?? null, committedAt: commit.committedAt, message: commit.message, htmlUrl: null });
  }

  async readDependencyManifests(repo: RepoRef): Promise<Result<ManifestFile[], GitHubError>> {
    const found = this.repos.get(this.key(repo));
    if (!found) return err({ code: "not-found" });
    return ok(SUPPORTED_MANIFESTS.flatMap((path) => {
      const content = found.files[path];
      return content === undefined ? [] : [{ path, sha: `local-${path}`, size: Buffer.byteLength(content), content }];
    }));
  }

  async createIssue(repo: RepoRef, issue: { title: string; body: string; labels?: string[] }): Promise<Result<CreatedRef, GitHubError>> {
    if (!this.repos.has(this.key(repo))) return err({ code: "not-found" });
    const number = ++this.seq;
    this.records.push({ kind: "issue", repo, number, title: issue.title, body: issue.body, labels: issue.labels ?? [], head: null, base: null, draft: false });
    return ok({ number, htmlUrl: `local-adapter://github/${repo.owner}/${repo.repo}/issues/${number}` });
  }

  async createPullRequest(repo: RepoRef, pr: PullRequestInput): Promise<Result<CreatedRef, GitHubError>> {
    const found = this.repos.get(this.key(repo));
    if (!found) return err({ code: "not-found" });
    if (!found.branches.includes(pr.head)) return err({ code: "invalid-request", message: `head branch '${pr.head}' does not exist` });
    if (!found.branches.includes(pr.base)) return err({ code: "invalid-request", message: `base branch '${pr.base}' does not exist` });
    if (pr.head === pr.base) return err({ code: "invalid-request", message: "head and base are the same branch" });
    const number = ++this.seq;
    this.records.push({ kind: "pull-request", repo, number, title: pr.title, body: pr.body, labels: [], head: pr.head, base: pr.base, draft: true });
    return ok({ number, htmlUrl: `local-adapter://github/${repo.owner}/${repo.repo}/pull/${number}` });
  }

  async checkConnection(): Promise<Result<true, GitHubError>> {
    return ok(true);
  }
}

/* ───────────── Incident ↔ repository links ───────────── */

export interface IncidentRepoLink {
  tenantId: string;
  incidentId: string;
  repo: RepoRef;
  deploymentCommit: string | null;
  issue: CreatedRef | null;
  pullRequest: CreatedRef | null;
  linkedAt: number;
}

/** Implemented by the control plane on Postgres. Tenant-scoped like everything else. */
export interface IncidentRepoLinkStore {
  get(tenantId: string, incidentId: string): Promise<IncidentRepoLink | null>;
  put(link: IncidentRepoLink): Promise<void>;
}

export class InMemoryIncidentRepoLinkStore implements IncidentRepoLinkStore {
  private readonly links = new Map<string, IncidentRepoLink>();

  async get(tenantId: string, incidentId: string): Promise<IncidentRepoLink | null> {
    return this.links.get(`${tenantId}\u0000${incidentId}`) ?? null;
  }

  async put(link: IncidentRepoLink): Promise<void> {
    this.links.set(`${link.tenantId}\u0000${link.incidentId}`, link);
  }
}

/* ───────────── Issue / PR bodies ───────────── */

/** Text from incidents and advisories must not ping people, reference other issues or hide content when rendered. */
export const neutralizeMarkdown = (value: string): string =>
  value
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/</g, "&lt;")
    .replace(/@(?=[\w-])/g, "@​")
    .replace(/#(?=\d)/g, "#​")
    .trim();

const list = (items: string[], empty: string): string => (items.length === 0 ? `_${empty}_` : items.map((i) => `- ${neutralizeMarkdown(i)}`).join("\n"));

export interface RemediationDocumentInput {
  context: RemediationContext;
  incidentUrl: string;
  /** Present only for pull requests: what the change does, written by whoever authored the branch. */
  proposedFix?: { summary: string; changes: string[]; securityReasoning: string; testsAdded: string[] };
  knownLimitations?: string[];
}

const verificationLine = (context: RemediationContext): string => {
  if (context.verificationStatus.length === 0) return "**Not verified.** No Immune verification has run for this incident yet.";
  return context.verificationStatus
    .map((v) => `- \`${v.jobId}\` (${v.kind}): **${v.status}**${v.result ? ` — ${v.result}` : ""}${v.limitations.length > 0 ? `\n  - Limitations: ${v.limitations.map(neutralizeMarkdown).join("; ")}` : ""}`)
    .join("\n");
};

function sections(input: RemediationDocumentInput, kind: "issue" | "pull-request"): string {
  const { context } = input;
  const vuln = context.vulnerabilityReferences;
  // Inside a code span nothing is linked or mentioned; a backtick in the value is the only way out of it.
  // biome-ignore lint/suspicious/noControlCharactersInRegex: control characters and line breaks end a code span
  const code = (value: string): string => `\`${value.replace(/`/g, "'").replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, " ")}\``;
  const endpoints = context.affectedComponents.endpoints.map((e) => code(`${e.method} ${e.route}`));
  const packages = context.affectedComponents.packages.map((p) => `${code(`${p.package}@${p.installedVersion}`)}${p.fixedVersion ? ` → fixed in ${code(p.fixedVersion)}` : " (no fixed version known)"}`);
  const components = [...endpoints, ...packages];
  const rootCause = context.probableRootCause
    ? `${neutralizeMarkdown(context.probableRootCause.statement)}\n\n_Basis: ${context.probableRootCause.basis}, confidence ${context.probableRootCause.confidence.toFixed(2)}. This is a probable cause, not a confirmed one._`
    : "_Not established._";
  const fix = input.proposedFix;
  const limitations = [...(input.knownLimitations ?? []), ...context.uncertainties];

  return [
    "## Incident reference",
    `[${context.incidentId}](${input.incidentUrl}) — **${context.summary.severity}**, state \`${context.summary.state}\`, detected by ${context.summary.detectionSource}.`,
    neutralizeMarkdown(context.summary.statement),
    "",
    "## Vulnerability reference",
    vuln.length === 0
      ? "_No published vulnerability is linked to this incident._"
      : vuln.map((v) => `- **${neutralizeMarkdown(v.id)}**${v.cwes.length > 0 ? ` (${v.cwes.join(", ")})` : ""}: ${neutralizeMarkdown(v.summary)}${v.knownExploited ? " — _known exploited_" : ""}${v.replayed ? " — _replayed fixture, not a live advisory_" : ""}${v.urls[0] ? `\n  - ${v.urls[0]}` : ""}`).join("\n"),
    "",
    "## Affected components",
    components.length === 0 ? "_None identified._" : components.map((c) => `- ${c}`).join("\n"),
    context.deploymentVersion.gitCommit ? `\nDeployed commit: ${code(context.deploymentVersion.gitCommit)}${context.deploymentVersion.appVersion ? ` (version ${code(context.deploymentVersion.appVersion)})` : ""}` : "",
    "",
    "## Root cause",
    rootCause,
    "",
    "## Impact",
    `**Potential:** ${neutralizeMarkdown(context.potentialImpact)}`,
    `**Observed:** ${context.observedImpact.established ? neutralizeMarkdown(context.observedImpact.statement) : "Not established by current evidence."}`,
    "",
    "## Proposed fix",
    fix ? `${neutralizeMarkdown(fix.summary)}\n\n${list(fix.changes, "No change list provided.")}` : list(context.recommendedRemediation, "No remediation recommendation is available yet."),
    "",
    "## Security reasoning",
    fix ? neutralizeMarkdown(fix.securityReasoning) : "The fix is acceptable when all of these hold:",
    list(context.securityAcceptanceCriteria, "No acceptance criteria recorded."),
    "",
    "## Tests",
    fix ? `Added in this change:\n${list(fix.testsAdded, "None — a regression test is required before this can be verified.")}\n\nRequired:` : "Required:",
    list(context.requiredRegressionTests, "None recorded."),
    "",
    "## Known limitations",
    list(limitations, "None recorded."),
    "",
    "## Verification status",
    verificationLine(context),
    "",
    "## Containment",
    `Status: **${context.containment.status}**. ${context.containment.note}`,
    "",
    "---",
    kind === "pull-request"
      ? "_Opened by Immune as a draft. Immune does not merge or deploy: a maintainer reviews and merges, then Immune verifies the deployed fix before any containment is lifted._"
      : "_Opened by Immune. Full remediation context is available to coding agents through the Immune MCP server (`get_remediation_plan`)._",
  ]
    .filter((line, i, all) => !(line === "" && all[i - 1] === ""))
    .join("\n");
}

const title = (context: RemediationContext): string => `[Immune] ${context.summary.severity.toUpperCase()}: ${neutralizeMarkdown(context.summary.title).replace(/\s+/g, " ").slice(0, 180)}`;

export function buildRemediationIssue(input: RemediationDocumentInput): { title: string; body: string; labels: string[] } {
  return { title: title(input.context), body: sections(input, "issue"), labels: ["security", "immune"] };
}

export function buildRemediationPullRequest(input: RemediationDocumentInput & { proposedFix: NonNullable<RemediationDocumentInput["proposedFix"]> }): { title: string; body: string } {
  return { title: `${title(input.context)} — remediation`, body: sections(input, "pull-request") };
}

/* ───────────── Integration descriptor ───────────── */

export class GitHubIntegration implements Integration {
  readonly kind = "github" as const;
  readonly requestedPermissions = GITHUB_REQUESTED_PERMISSIONS;

  constructor(
    private readonly client: GitHubClient,
    private readonly now: () => number = Date.now,
  ) {}

  async status(): Promise<IntegrationStatus> {
    if (this.client.mode === "local-adapter") return { kind: "github", connected: false, mode: "local-adapter", detail: "Local adapter: repositories are seeded in memory; nothing is sent to GitHub.", checkedAt: this.now() };
    const check = await this.client.checkConnection();
    return check.ok ? { kind: "github", connected: true, mode: "live", checkedAt: this.now() } : { kind: "github", connected: false, mode: "live", detail: check.error.code, checkedAt: this.now() };
  }
}
