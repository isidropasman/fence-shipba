import { type Result, err, ok } from "@immune/shared-types";
import { z } from "zod";

export interface RepoRef {
  owner: string;
  repo: string;
}

export type GitHubApiError =
  | { code: "not-found" }
  | { code: "permission-denied" }
  | { code: "rate-limited"; retryAfterSeconds: number | null }
  | { code: "invalid-request"; message: string }
  | { code: "conflict"; message: string }
  | { code: "unavailable"; message: string };

export interface GitHubRepository extends RepoRef {
  defaultBranch: string;
  private: boolean;
  htmlUrl: string;
  archived: boolean;
}

export interface GitHubFile {
  path: string;
  sha: string;
  content: string;
}

export interface GitHubPullRequestRef {
  number: number;
  htmlUrl: string;
}

export interface GitHubConnection {
  permissions: { contents: "write" | "read" | "none"; pullRequests: "write" | "unknown" };
}

export interface GitHubTokenClient {
  getRepository(repo: RepoRef): Promise<Result<GitHubRepository, GitHubApiError>>;
  getBranchHead(repo: RepoRef, branch: string): Promise<Result<{ sha: string }, GitHubApiError>>;
  getFile(repo: RepoRef, path: string, ref?: string): Promise<Result<GitHubFile, GitHubApiError>>;
  createBranch(repo: RepoRef, name: string, fromSha: string): Promise<Result<{ ref: string }, GitHubApiError>>;
  /** `sha` is the blob being replaced; null creates the file. */
  putFile(
    repo: RepoRef,
    file: { branch: string; path: string; content: string; sha: string | null; message: string },
  ): Promise<Result<{ commitSha: string }, GitHubApiError>>;
  findOpenPullRequest(repo: RepoRef, headBranch: string): Promise<Result<GitHubPullRequestRef | null, GitHubApiError>>;
  createPullRequest(
    repo: RepoRef,
    pr: { title: string; body: string; head: string; base: string; draft: boolean },
  ): Promise<Result<GitHubPullRequestRef, GitHubApiError>>;
  checkConnection(repo: RepoRef): Promise<Result<GitHubConnection, GitHubApiError>>;
}

export interface GitHubTokenClientOptions {
  token: string;
  fetch?: typeof fetch;
  baseUrl?: string;
  timeoutMs?: number;
}

const DEFAULT_BASE_URL = "https://api.github.com";
const DEFAULT_TIMEOUT_MS = 10_000;
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_MESSAGE_LENGTH = 200;

const OWNER_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const REPO_PATTERN = /^[A-Za-z0-9._-]{1,100}$/;

export function parseRepository(value: string): Result<RepoRef, "invalid-repository"> {
  const trimmed = value.trim();
  const match =
    /^https:\/\/github\.com\/([^/\s]+)\/([^/\s]+?)(?:\.git)?\/?$/.exec(trimmed) ??
    /^([^/\s]+)\/([^/\s]+?)(?:\.git)?$/.exec(trimmed);
  const owner = match?.[1];
  const repo = match?.[2];
  if (owner === undefined || repo === undefined) return err("invalid-repository");
  if (!OWNER_PATTERN.test(owner) || owner.endsWith("-") || owner.includes("--")) return err("invalid-repository");
  if (!REPO_PATTERN.test(repo) || repo === "." || repo === "..") return err("invalid-repository");
  return ok({ owner, repo });
}

const SHA = z.string().regex(/^[0-9a-f]{40,64}$/);

const RepositorySchema = z.object({
  name: z.string().min(1),
  owner: z.object({ login: z.string().min(1) }),
  default_branch: z.string().min(1),
  private: z.boolean(),
  html_url: z.string().url(),
  archived: z.boolean(),
  permissions: z.object({ push: z.boolean().optional(), pull: z.boolean().optional() }).optional(),
});
const RefSchema = z.object({ ref: z.string().min(1), object: z.object({ sha: SHA }) });
const ContentSchema = z.object({
  type: z.string(),
  path: z.string().min(1),
  sha: SHA,
  size: z.number().int().nonnegative(),
  encoding: z.string().optional(),
  content: z.string().optional(),
});
const PutFileSchema = z.object({ commit: z.object({ sha: SHA }) });
const PullRequestSchema = z.object({ number: z.number().int().positive(), html_url: z.string().url() });
const ErrorBodySchema = z.object({
  message: z.string().optional(),
  errors: z.array(z.unknown()).optional(),
});

type Answer = { status: number; body: unknown; headers: Headers };

function encodeSegments(path: string): string | undefined {
  const segments = path.split("/");
  if (segments.some((segment) => segment === "" || segment === "." || segment === "..")) return undefined;
  return segments.map(encodeURIComponent).join("/");
}

function validationDetail(errors: readonly unknown[] | undefined): string | undefined {
  for (const entry of errors ?? []) {
    if (typeof entry === "string") return entry;
    if (typeof entry === "object" && entry !== null && "message" in entry && typeof entry.message === "string") {
      return entry.message;
    }
  }
  return undefined;
}

export function createGitHubTokenClient(options: GitHubTokenClientOptions): GitHubTokenClient {
  const { token } = options;
  const fetchImpl = options.fetch ?? fetch;
  const baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  // GitHub does not echo credentials, but a proxy in front of it might; the token never leaves through an error.
  const describe = (status: number, detail: string): string => {
    const clean = detail.split(token).join("[redacted]").replace(/\s+/g, " ").trim().slice(0, MAX_MESSAGE_LENGTH);
    return clean ? `GitHub answered ${status}: ${clean}` : `GitHub answered ${status}`;
  };

  const failure = (answer: Answer): GitHubApiError => {
    const { status, headers } = answer;
    const parsed = ErrorBodySchema.safeParse(answer.body);
    const top = parsed.success ? (parsed.data.message ?? "") : "";
    const detail = parsed.success ? validationDetail(parsed.data.errors) : undefined;
    const message = describe(status, detail ? `${top} (${detail})` : top);
    if (status === 404) return { code: "not-found" };
    const retryAfter = headers.get("retry-after");
    if (status === 429 || (status === 403 && (headers.get("x-ratelimit-remaining") === "0" || retryAfter !== null))) {
      const seconds = retryAfter === null ? Number.NaN : Number(retryAfter);
      const reset = Number(headers.get("x-ratelimit-reset") ?? Number.NaN);
      if (Number.isFinite(seconds) && seconds >= 0) return { code: "rate-limited", retryAfterSeconds: Math.ceil(seconds) };
      if (Number.isFinite(reset)) {
        return { code: "rate-limited", retryAfterSeconds: Math.max(0, Math.ceil(reset - Date.now() / 1000)) };
      }
      return { code: "rate-limited", retryAfterSeconds: null };
    }
    if (status === 401 || status === 403) return { code: "permission-denied" };
    if (status === 409) return { code: "conflict", message };
    if (status === 422 && /already exists/i.test(`${top} ${detail ?? ""}`)) return { code: "conflict", message };
    if (status >= 400 && status < 500) return { code: "invalid-request", message };
    return { code: "unavailable", message };
  };

  const request = async (
    method: "GET" | "POST" | "PUT",
    path: string,
    body?: Record<string, unknown>,
  ): Promise<Result<Answer, GitHubApiError>> => {
    let status: number;
    let headers: Headers;
    let text: string;
    try {
      const response = await fetchImpl(`${baseUrl}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          accept: "application/vnd.github+json",
          "x-github-api-version": "2022-11-28",
          "user-agent": "immune-control-plane",
          ...(body ? { "content-type": "application/json" } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(timeoutMs),
      });
      status = response.status;
      headers = response.headers;
      text = await response.text();
    } catch (cause) {
      const timedOut = cause instanceof Error && (cause.name === "TimeoutError" || cause.name === "AbortError");
      return err({
        code: "unavailable",
        message: timedOut ? `GitHub did not answer within ${timeoutMs} ms` : "GitHub could not be reached",
      });
    }
    let parsed: unknown = null;
    let malformed = false;
    if (text !== "") {
      try {
        parsed = JSON.parse(text);
      } catch {
        malformed = true;
      }
    }
    const answer: Answer = { status, body: parsed, headers };
    if (status < 200 || status >= 300) return err(failure(answer));
    if (malformed) return err({ code: "unavailable", message: `GitHub answered ${status} with a body that is not JSON` });
    return ok(answer);
  };

  const read = <T>(answer: Answer, schema: z.ZodType<T>): Result<T, GitHubApiError> => {
    const parsed = schema.safeParse(answer.body);
    if (parsed.success) return ok(parsed.data);
    return err({ code: "unavailable", message: `GitHub answered ${answer.status} with an unexpected body` });
  };

  const repoPath = (repo: RepoRef): string =>
    `/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}`;

  const invalidPath = (what: string): Result<never, GitHubApiError> =>
    err({ code: "invalid-request", message: `${what} is not a valid path` });

  const fetchRepository = async (
    repo: RepoRef,
  ): Promise<Result<{ data: z.infer<typeof RepositorySchema>; headers: Headers }, GitHubApiError>> => {
    const answer = await request("GET", repoPath(repo));
    if (!answer.ok) return answer;
    const data = read(answer.value, RepositorySchema);
    return data.ok ? ok({ data: data.value, headers: answer.value.headers }) : data;
  };

  return {
    async getRepository(repo) {
      const fetched = await fetchRepository(repo);
      if (!fetched.ok) return fetched;
      const { data } = fetched.value;
      return ok({
        owner: data.owner.login,
        repo: data.name,
        defaultBranch: data.default_branch,
        private: data.private,
        htmlUrl: data.html_url,
        archived: data.archived,
      });
    },

    async getBranchHead(repo, branch) {
      const encoded = encodeSegments(branch);
      if (encoded === undefined) return invalidPath("branch");
      const answer = await request("GET", `${repoPath(repo)}/git/ref/heads/${encoded}`);
      if (!answer.ok) return answer;
      const data = read(answer.value, RefSchema);
      return data.ok ? ok({ sha: data.value.object.sha }) : data;
    },

    async getFile(repo, path, ref) {
      const encoded = encodeSegments(path);
      if (encoded === undefined) return invalidPath("file");
      const query = ref === undefined ? "" : `?ref=${encodeURIComponent(ref)}`;
      const answer = await request("GET", `${repoPath(repo)}/contents/${encoded}${query}`);
      if (!answer.ok) return answer;
      if (Array.isArray(answer.value.body)) return err({ code: "invalid-request", message: "path is a directory" });
      const data = read(answer.value, ContentSchema);
      if (!data.ok) return data;
      const file = data.value;
      if (file.type !== "file") return err({ code: "invalid-request", message: `path is a ${file.type.slice(0, 20)}` });
      if (file.size > MAX_FILE_BYTES) {
        return err({ code: "invalid-request", message: `file is larger than ${MAX_FILE_BYTES} bytes` });
      }
      if (file.encoding !== "base64" || file.content === undefined) {
        return err({ code: "unavailable", message: "GitHub answered 200 without base64 content" });
      }
      return ok({ path: file.path, sha: file.sha, content: Buffer.from(file.content, "base64").toString("utf8") });
    },

    async createBranch(repo, name, fromSha) {
      if (encodeSegments(name) === undefined) return invalidPath("branch");
      const answer = await request("POST", `${repoPath(repo)}/git/refs`, { ref: `refs/heads/${name}`, sha: fromSha });
      if (!answer.ok) return answer;
      const data = read(answer.value, RefSchema);
      return data.ok ? ok({ ref: data.value.ref }) : data;
    },

    async putFile(repo, file) {
      const encoded = encodeSegments(file.path);
      if (encoded === undefined) return invalidPath("file");
      const answer = await request("PUT", `${repoPath(repo)}/contents/${encoded}`, {
        message: file.message,
        content: Buffer.from(file.content, "utf8").toString("base64"),
        branch: file.branch,
        ...(file.sha === null ? {} : { sha: file.sha }),
      });
      if (!answer.ok) return answer;
      const data = read(answer.value, PutFileSchema);
      return data.ok ? ok({ commitSha: data.value.commit.sha }) : data;
    },

    async findOpenPullRequest(repo, headBranch) {
      const head = encodeURIComponent(`${repo.owner}:${headBranch}`);
      const answer = await request("GET", `${repoPath(repo)}/pulls?head=${head}&state=open&per_page=1`);
      if (!answer.ok) return answer;
      const data = read(answer.value, z.array(PullRequestSchema));
      if (!data.ok) return data;
      const [first] = data.value;
      return ok(first ? { number: first.number, htmlUrl: first.html_url } : null);
    },

    async createPullRequest(repo, pr) {
      const answer = await request("POST", `${repoPath(repo)}/pulls`, {
        title: pr.title,
        body: pr.body,
        head: pr.head,
        base: pr.base,
        draft: pr.draft,
      });
      if (!answer.ok) return answer;
      const data = read(answer.value, PullRequestSchema);
      return data.ok ? ok({ number: data.value.number, htmlUrl: data.value.html_url }) : data;
    },

    async checkConnection(repo) {
      const fetched = await fetchRepository(repo);
      if (!fetched.ok) return fetched;
      const { data, headers } = fetched.value;
      const push = data.permissions?.push === true;
      const contents = push ? "write" : data.permissions?.pull === true ? "read" : "none";
      // Only classic tokens announce scopes, and only there does `repo` (or `public_repo` on a public
      // repository) plus push access imply pull-request write. Fine-grained tokens grant it separately and the
      // repository answer does not say.
      const scopes = (headers.get("x-oauth-scopes") ?? "").split(",").map((scope) => scope.trim());
      const scoped = scopes.includes("repo") || (!data.private && scopes.includes("public_repo"));
      return ok({ permissions: { contents, pullRequests: push && scoped ? "write" : "unknown" } });
    },
  };
}
