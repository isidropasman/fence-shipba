import { once } from "node:events";
import { type IncomingMessage, type Server, type ServerResponse, createServer } from "node:http";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { type GitHubApiError, type GitHubTokenClient, createGitHubTokenClient, parseRepository } from "../src/adapters/github";

const TOKEN = "ghp_test0000000000000000000000000000000000";
const REPO = { owner: "acme", repo: "ledgerly" };
const SHA_MAIN = "a".repeat(40);
const SHA_BLOB = "b".repeat(40);
const SHA_COMMIT = "c".repeat(40);

interface Recorded {
  method: string;
  url: string;
  headers: IncomingMessage["headers"];
  body: unknown;
}

type Reply = { status: number; body?: unknown; raw?: string; headers?: Record<string, string>; delayMs?: number };

const recorded: Recorded[] = [];
let respond: (request: Recorded) => Reply = () => ({ status: 500 });
let server: Server;
let baseUrl = "";
let client: GitHubTokenClient;

function send(res: ServerResponse, reply: Reply): void {
  res.writeHead(reply.status, { "content-type": "application/json", ...reply.headers });
  res.end(reply.raw ?? (reply.body === undefined ? "" : JSON.stringify(reply.body)));
}

beforeAll(async () => {
  server = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += String(chunk);
    const request: Recorded = {
      method: req.method ?? "",
      url: req.url ?? "",
      headers: req.headers,
      body: raw === "" ? null : JSON.parse(raw),
    };
    recorded.push(request);
    const reply = respond(request);
    if (reply.delayMs === undefined) send(res, reply);
    else setTimeout(() => send(res, reply), reply.delayMs);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("fake github: no port");
  baseUrl = `http://127.0.0.1:${address.port}`;
  client = createGitHubTokenClient({ token: TOKEN, baseUrl });
});

afterAll(() => {
  server.closeAllConnections();
  server.close();
});

beforeEach(() => {
  recorded.length = 0;
  respond = () => ({ status: 500 });
});

const repositoryBody = (overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: 1,
  name: "ledgerly",
  owner: { login: "acme" },
  default_branch: "main",
  private: true,
  html_url: "https://github.com/acme/ledgerly",
  archived: false,
  permissions: { admin: false, push: true, pull: true },
  ...overrides,
});

function last(): Recorded {
  const request = recorded.at(-1);
  if (!request) throw new Error("no request was recorded");
  return request;
}

describe("requests", () => {
  it("sends the token and the GitHub headers on every call", async () => {
    respond = () => ({ status: 200, body: repositoryBody() });
    await client.getRepository(REPO);
    expect(last().headers).toMatchObject({
      authorization: `Bearer ${TOKEN}`,
      accept: "application/vnd.github+json",
      "x-github-api-version": "2022-11-28",
      "user-agent": "immune-control-plane",
    });
  });

  it("getRepository", async () => {
    respond = () => ({ status: 200, body: repositoryBody() });
    expect(await client.getRepository(REPO)).toEqual({
      ok: true,
      value: {
        owner: "acme",
        repo: "ledgerly",
        defaultBranch: "main",
        private: true,
        htmlUrl: "https://github.com/acme/ledgerly",
        archived: false,
      },
    });
    expect(last()).toMatchObject({ method: "GET", url: "/repos/acme/ledgerly" });
  });

  it("getBranchHead", async () => {
    respond = () => ({ status: 200, body: { ref: "refs/heads/release/1.x", object: { sha: SHA_MAIN, type: "commit" } } });
    expect(await client.getBranchHead(REPO, "release/1.x")).toEqual({ ok: true, value: { sha: SHA_MAIN } });
    expect(last()).toMatchObject({ method: "GET", url: "/repos/acme/ledgerly/git/ref/heads/release/1.x" });
  });

  it("getFile decodes base64 as utf8", async () => {
    const text = '{\n  "name": "ledgerly",\n  "description": "facturación ñ"\n}\n';
    const wrapped = Buffer.from(text, "utf8").toString("base64").replace(/(.{20})/g, "$1\n");
    respond = () => ({
      status: 200,
      body: { type: "file", path: "apps/web/package.json", sha: SHA_BLOB, size: 60, encoding: "base64", content: wrapped },
    });
    expect(await client.getFile(REPO, "apps/web/package.json", "immune/fix-lodash-4.17.21")).toEqual({
      ok: true,
      value: { path: "apps/web/package.json", sha: SHA_BLOB, content: text },
    });
    expect(last().url).toBe("/repos/acme/ledgerly/contents/apps/web/package.json?ref=immune%2Ffix-lodash-4.17.21");
  });

  it("getFile refuses directories, oversized files and path traversal", async () => {
    respond = () => ({ status: 200, body: [{ type: "file", path: "src/a.ts", sha: SHA_BLOB, size: 1 }] });
    expect(await client.getFile(REPO, "src")).toEqual({
      ok: false,
      error: { code: "invalid-request", message: "path is a directory" },
    });
    respond = () => ({
      status: 200,
      body: { type: "file", path: "big.json", sha: SHA_BLOB, size: 1024 * 1024 + 1, encoding: "none", content: "" },
    });
    expect(await client.getFile(REPO, "big.json")).toMatchObject({ ok: false, error: { code: "invalid-request" } });
    recorded.length = 0;
    expect(await client.getFile(REPO, "../../user")).toMatchObject({ ok: false, error: { code: "invalid-request" } });
    expect(recorded).toHaveLength(0);
  });

  it("createBranch", async () => {
    respond = () => ({ status: 201, body: { ref: "refs/heads/immune/fix-lodash-4.17.21", object: { sha: SHA_MAIN } } });
    expect(await client.createBranch(REPO, "immune/fix-lodash-4.17.21", SHA_MAIN)).toEqual({
      ok: true,
      value: { ref: "refs/heads/immune/fix-lodash-4.17.21" },
    });
    expect(last()).toMatchObject({
      method: "POST",
      url: "/repos/acme/ledgerly/git/refs",
      body: { ref: "refs/heads/immune/fix-lodash-4.17.21", sha: SHA_MAIN },
    });
  });

  it("putFile encodes the content and names the blob it replaces", async () => {
    respond = () => ({ status: 200, body: { content: { path: "package.json" }, commit: { sha: SHA_COMMIT } } });
    const content = '{ "name": "ñandú" }\n';
    const result = await client.putFile(REPO, {
      branch: "immune/fix-lodash-4.17.21",
      path: "package.json",
      content,
      sha: SHA_BLOB,
      message: "Upgrade lodash to 4.17.21",
    });
    expect(result).toEqual({ ok: true, value: { commitSha: SHA_COMMIT } });
    expect(last()).toMatchObject({
      method: "PUT",
      url: "/repos/acme/ledgerly/contents/package.json",
      body: {
        branch: "immune/fix-lodash-4.17.21",
        sha: SHA_BLOB,
        message: "Upgrade lodash to 4.17.21",
        content: Buffer.from(content, "utf8").toString("base64"),
      },
    });
  });

  it("findOpenPullRequest returns the open one, or null", async () => {
    respond = () => ({ status: 200, body: [{ number: 7, html_url: "https://github.com/acme/ledgerly/pull/7" }] });
    expect(await client.findOpenPullRequest(REPO, "immune/fix-lodash-4.17.21")).toEqual({
      ok: true,
      value: { number: 7, htmlUrl: "https://github.com/acme/ledgerly/pull/7" },
    });
    const url = new URL(last().url, baseUrl);
    expect(url.pathname).toBe("/repos/acme/ledgerly/pulls");
    expect(url.searchParams.get("head")).toBe("acme:immune/fix-lodash-4.17.21");
    expect(url.searchParams.get("state")).toBe("open");

    respond = () => ({ status: 200, body: [] });
    expect(await client.findOpenPullRequest(REPO, "nothing")).toEqual({ ok: true, value: null });
  });

  it("createPullRequest", async () => {
    respond = () => ({ status: 201, body: { number: 8, html_url: "https://github.com/acme/ledgerly/pull/8" } });
    const pr = { title: "Upgrade lodash", body: "text", head: "immune/fix-lodash-4.17.21", base: "main", draft: true };
    expect(await client.createPullRequest(REPO, pr)).toEqual({
      ok: true,
      value: { number: 8, htmlUrl: "https://github.com/acme/ledgerly/pull/8" },
    });
    expect(last()).toMatchObject({ method: "POST", url: "/repos/acme/ledgerly/pulls", body: pr });
  });
});

describe("checkConnection", () => {
  it("reports contents write from push, and pull requests unknown when the API does not say", async () => {
    respond = () => ({ status: 200, body: repositoryBody() });
    expect(await client.checkConnection(REPO)).toEqual({
      ok: true,
      value: { permissions: { contents: "write", pullRequests: "unknown" } },
    });
  });

  it("reports pull requests write only for a classic token with the repo scope and push", async () => {
    respond = () => ({ status: 200, body: repositoryBody(), headers: { "x-oauth-scopes": "read:org, repo" } });
    expect(await client.checkConnection(REPO)).toMatchObject({
      value: { permissions: { contents: "write", pullRequests: "write" } },
    });
    respond = () => ({ status: 200, body: repositoryBody(), headers: { "x-oauth-scopes": "public_repo" } });
    expect(await client.checkConnection(REPO)).toMatchObject({ value: { permissions: { pullRequests: "unknown" } } });
    respond = () => ({
      status: 200,
      body: repositoryBody({ permissions: { push: false, pull: true } }),
      headers: { "x-oauth-scopes": "repo" },
    });
    expect(await client.checkConnection(REPO)).toMatchObject({
      value: { permissions: { contents: "read", pullRequests: "unknown" } },
    });
  });

  it("reports none when the answer carries no permissions", async () => {
    respond = () => ({ status: 200, body: repositoryBody({ permissions: undefined }) });
    expect(await client.checkConnection(REPO)).toMatchObject({
      value: { permissions: { contents: "none", pullRequests: "unknown" } },
    });
  });
});

describe("failures", () => {
  const errorOf = async (run: () => Promise<{ ok: boolean; error?: GitHubApiError }>): Promise<GitHubApiError> => {
    const result = await run();
    if (result.ok || !result.error) throw new Error("expected a failure");
    return result.error;
  };

  it("404 is not-found", async () => {
    respond = () => ({ status: 404, body: { message: "Not Found" } });
    expect(await errorOf(() => client.getFile(REPO, "package-lock.json"))).toEqual({ code: "not-found" });
    expect(await errorOf(() => client.getRepository(REPO))).toEqual({ code: "not-found" });
  });

  it("403 with an exhausted quota is rate-limited", async () => {
    const reset = Math.floor(Date.now() / 1000) + 120;
    respond = () => ({
      status: 403,
      body: { message: "API rate limit exceeded" },
      headers: { "x-ratelimit-remaining": "0", "x-ratelimit-reset": String(reset) },
    });
    const error = await errorOf(() => client.getRepository(REPO));
    expect(error.code).toBe("rate-limited");
    if (error.code !== "rate-limited") return;
    expect(error.retryAfterSeconds).toBeGreaterThan(110);
    expect(error.retryAfterSeconds).toBeLessThanOrEqual(120);

    respond = () => ({ status: 429, body: { message: "slow down" }, headers: { "retry-after": "30" } });
    expect(await errorOf(() => client.getRepository(REPO))).toEqual({ code: "rate-limited", retryAfterSeconds: 30 });
    respond = () => ({ status: 403, body: {}, headers: { "x-ratelimit-remaining": "0" } });
    expect(await errorOf(() => client.getRepository(REPO))).toEqual({ code: "rate-limited", retryAfterSeconds: null });
  });

  it("401 and a plain 403 are permission-denied", async () => {
    respond = () => ({ status: 401, body: { message: "Bad credentials" } });
    expect(await errorOf(() => client.getRepository(REPO))).toEqual({ code: "permission-denied" });
    respond = () => ({
      status: 403,
      body: { message: "Resource not accessible by personal access token" },
      headers: { "x-ratelimit-remaining": "4999" },
    });
    expect(await errorOf(() => client.createBranch(REPO, "x", SHA_MAIN))).toEqual({ code: "permission-denied" });
  });

  it("422 already exists is a conflict, other 422 are invalid-request", async () => {
    respond = () => ({ status: 422, body: { message: "Reference already exists" } });
    expect(await errorOf(() => client.createBranch(REPO, "immune/fix-lodash-4.17.21", SHA_MAIN))).toEqual({
      code: "conflict",
      message: "GitHub answered 422: Reference already exists",
    });
    respond = () => ({
      status: 422,
      body: {
        message: "Validation Failed",
        errors: [{ resource: "PullRequest", code: "custom", message: "A pull request already exists for acme:x." }],
      },
    });
    const pr = { title: "t", body: "b", head: "x", base: "main", draft: false };
    expect(await errorOf(() => client.createPullRequest(REPO, pr))).toEqual({
      code: "conflict",
      message: "GitHub answered 422: Validation Failed (A pull request already exists for acme:x.)",
    });
    respond = () => ({ status: 422, body: { message: "Validation Failed", errors: [{ code: "missing_field" }] } });
    expect(await errorOf(() => client.createPullRequest(REPO, pr))).toEqual({
      code: "invalid-request",
      message: "GitHub answered 422: Validation Failed",
    });
    respond = () => ({ status: 409, body: { message: "package.json does not match" } });
    const file = { branch: "x", path: "package.json", content: "{}", sha: SHA_BLOB, message: "m" };
    expect(await errorOf(() => client.putFile(REPO, file))).toMatchObject({ code: "conflict" });
  });

  it("5xx is unavailable and long messages are truncated", async () => {
    respond = () => ({ status: 502, body: { message: "x".repeat(1000) } });
    const error = await errorOf(() => client.getRepository(REPO));
    expect(error).toEqual({ code: "unavailable", message: `GitHub answered 502: ${"x".repeat(200)}` });
  });

  it("a slow answer is a timeout", async () => {
    const hasty = createGitHubTokenClient({ token: TOKEN, baseUrl, timeoutMs: 40 });
    respond = () => ({ status: 200, body: repositoryBody(), delayMs: 400 });
    expect(await errorOf(() => hasty.getRepository(REPO))).toEqual({
      code: "unavailable",
      message: "GitHub did not answer within 40 ms",
    });
  });

  it("an unreachable host is unavailable", async () => {
    const offline = createGitHubTokenClient({ token: TOKEN, baseUrl: "http://127.0.0.1:1" });
    expect(await errorOf(() => offline.getRepository(REPO))).toEqual({
      code: "unavailable",
      message: "GitHub could not be reached",
    });
  });

  it("malformed JSON and unexpected shapes are unavailable", async () => {
    respond = () => ({ status: 200, raw: "<html>gateway</html>" });
    expect(await errorOf(() => client.getRepository(REPO))).toEqual({
      code: "unavailable",
      message: "GitHub answered 200 with a body that is not JSON",
    });
    respond = () => ({ status: 200, body: { name: "ledgerly" } });
    expect(await errorOf(() => client.getRepository(REPO))).toEqual({
      code: "unavailable",
      message: "GitHub answered 200 with an unexpected body",
    });
    respond = () => ({ status: 200, body: { ref: "refs/heads/main", object: { sha: "not-a-sha" } } });
    expect(await errorOf(() => client.getBranchHead(REPO, "main"))).toMatchObject({ code: "unavailable" });
  });

  it("no error ever contains the token, even when the server echoes it", async () => {
    const replies: Reply[] = [
      { status: 400, body: { message: `Bad token ${TOKEN} in authorization: Bearer ${TOKEN}` } },
      { status: 401, body: { message: `Bad credentials ${TOKEN}` } },
      { status: 403, body: { message: TOKEN }, headers: { "x-ratelimit-remaining": "0" } },
      { status: 409, body: { message: TOKEN } },
      { status: 422, body: { message: "Validation Failed", errors: [{ message: `${TOKEN} already exists` }] } },
      { status: 500, body: { message: `upstream said ${TOKEN}` } },
      { status: 500, raw: `not json ${TOKEN}` },
      { status: 200, raw: `not json ${TOKEN}` },
      { status: 200, body: { unexpected: TOKEN } },
    ];
    const hasty = createGitHubTokenClient({ token: TOKEN, baseUrl, timeoutMs: 40 });
    const errors: GitHubApiError[] = [];
    for (const reply of replies) {
      respond = () => reply;
      errors.push(await errorOf(() => client.getRepository(REPO)));
      errors.push(await errorOf(() => client.createBranch(REPO, "x", SHA_MAIN)));
    }
    respond = () => ({ status: 200, body: repositoryBody(), delayMs: 400 });
    errors.push(await errorOf(() => hasty.getRepository(REPO)));
    const failing = createGitHubTokenClient({
      token: TOKEN,
      baseUrl,
      fetch: async (_url, init) => {
        throw new Error(`connect failed with headers ${JSON.stringify(init?.headers)}`);
      },
    });
    errors.push(await errorOf(() => failing.getRepository(REPO)));
    expect(errors).toHaveLength(replies.length * 2 + 2);
    expect(JSON.stringify(errors)).not.toContain(TOKEN);
    expect(JSON.stringify(errors)).not.toContain("Bearer gh");
    expect(errors[0]).toEqual({
      code: "invalid-request",
      message: "GitHub answered 400: Bad token [redacted] in authorization: Bearer [redacted]",
    });
  });
});

describe("parseRepository", () => {
  it("accepts owner/repo and github.com URLs", () => {
    expect(parseRepository("acme/ledgerly")).toEqual({ ok: true, value: { owner: "acme", repo: "ledgerly" } });
    expect(parseRepository("https://github.com/acme/ledgerly")).toEqual({ ok: true, value: REPO });
    expect(parseRepository("https://github.com/acme/ledgerly.git")).toEqual({ ok: true, value: REPO });
    expect(parseRepository(" https://github.com/Acme-Corp/ledgerly.js/ ")).toEqual({
      ok: true,
      value: { owner: "Acme-Corp", repo: "ledgerly.js" },
    });
  });

  it("rejects everything else", () => {
    const invalid = [
      "",
      "ledgerly",
      "acme/",
      "/ledgerly",
      "acme/ledgerly/extra",
      "acme/led gerly",
      "acme/..",
      "acme/.",
      "-acme/ledgerly",
      "acme-/ledgerly",
      "ac--me/ledgerly",
      "ac_me/ledgerly",
      "acme/ledgerly?x=1",
      "acme/ledgerly#readme",
      "acme/led%2Fgerly",
      `${"a".repeat(40)}/ledgerly`,
      "http://github.com/acme/ledgerly",
      "https://github.com.evil.test/acme/ledgerly",
      "https://evil.test/acme/ledgerly",
      "https://github.com/acme/ledgerly/tree/main",
      "https://user:pass@github.com/acme/ledgerly",
      "git@github.com:acme/ledgerly.git",
    ];
    for (const value of invalid) expect(parseRepository(value), value).toEqual({ ok: false, error: "invalid-repository" });
  });
});
