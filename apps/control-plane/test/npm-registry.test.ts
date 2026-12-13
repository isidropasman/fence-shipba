import { once } from "node:events";
import { type Server, createServer } from "node:http";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { fetchNpmVersion } from "../src/adapters/npm-registry";

const LODASH_INTEGRITY = "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==";

type Reply = { status: number; body?: unknown; raw?: string; delayMs?: number };

const requests: { method: string; url: string; userAgent: string | undefined }[] = [];
let respond: (url: string) => Reply = () => ({ status: 500 });
let server: Server;
let registryUrl = "";

beforeAll(async () => {
  server = createServer((req, res) => {
    requests.push({ method: req.method ?? "", url: req.url ?? "", userAgent: req.headers["user-agent"] });
    const reply = respond(req.url ?? "");
    const finish = (): void => {
      res.writeHead(reply.status, { "content-type": "application/json" });
      res.end(reply.raw ?? JSON.stringify(reply.body ?? {}));
    };
    if (reply.delayMs === undefined) finish();
    else setTimeout(finish, reply.delayMs);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("fake registry: no port");
  registryUrl = `http://127.0.0.1:${address.port}`;
});

afterAll(() => {
  server.closeAllConnections();
  server.close();
});

beforeEach(() => {
  requests.length = 0;
  respond = () => ({ status: 500 });
});

const lodash = (overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
  name: "lodash",
  version: "4.17.21",
  license: "MIT",
  dist: {
    shasum: "679591c564c3bffaae8454cf0b3df370c3d6911c",
    tarball: "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
    integrity: LODASH_INTEGRITY,
  },
  ...overrides,
});

describe("fetchNpmVersion", () => {
  it("reads one version and fills the absent dependency sets", async () => {
    respond = () => ({ status: 200, body: lodash() });
    expect(await fetchNpmVersion({ name: "lodash", version: "4.17.21", registryUrl })).toEqual({
      ok: true,
      value: {
        name: "lodash",
        version: "4.17.21",
        tarball: "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
        integrity: LODASH_INTEGRITY,
        dependencies: {},
        peerDependencies: {},
        optionalDependencies: {},
        engines: null,
        license: "MIT",
      },
    });
    expect(requests).toEqual([{ method: "GET", url: "/lodash/4.17.21", userAgent: "immune-control-plane" }]);
  });

  it("encodes the slash of a scoped name and keeps dependency sets and engines", async () => {
    respond = () => ({
      status: 200,
      body: lodash({
        name: "@acme/objects",
        version: "2.0.0",
        dependencies: { lodash: "^4.17.21", fsevents: "~2.3.2" },
        peerDependencies: { react: ">=18" },
        optionalDependencies: { fsevents: "~2.3.2" },
        engines: { node: ">=18" },
        license: { type: "Apache-2.0", url: "https://example.test/license" },
      }),
    });
    const result = await fetchNpmVersion({ name: "@acme/objects", version: "2.0.0", registryUrl: `${registryUrl}/` });
    expect(result).toMatchObject({
      ok: true,
      value: {
        name: "@acme/objects",
        dependencies: { lodash: "^4.17.21", fsevents: "~2.3.2" },
        peerDependencies: { react: ">=18" },
        optionalDependencies: { fsevents: "~2.3.2" },
        engines: { node: ">=18" },
        license: "Apache-2.0",
      },
    });
    expect(requests.map((request) => request.url)).toEqual(["/@acme%2fobjects/2.0.0"]);
  });

  it("reports engines and license as null when they are not in a usable shape", async () => {
    respond = () => ({ status: 200, body: lodash({ engines: ["node >= 0.8"], license: ["MIT"] }) });
    expect(await fetchNpmVersion({ name: "lodash", version: "4.17.21", registryUrl })).toMatchObject({
      value: { engines: null, license: null },
    });
  });

  it("rejects names and versions that are not strict before any request", async () => {
    const names = ["", "../../etc/passwd", "lodash/../x", "lodash?x=1", "lodash#x", "@acme", "@acme/a/b", " lodash", "a".repeat(215)];
    for (const name of names) {
      expect(await fetchNpmVersion({ name, version: "1.0.0", registryUrl }), name).toMatchObject({
        ok: false,
        error: { code: "not-found" },
      });
    }
    for (const version of ["", "latest", "^4.17.21", "4.17", "4.17.21/../x", "4.17.21?x", "v4.17.21"]) {
      expect(await fetchNpmVersion({ name: "lodash", version, registryUrl }), version).toMatchObject({
        ok: false,
        error: { code: "not-found" },
      });
    }
    expect(requests).toEqual([]);
  });

  it("404 is not-found, other statuses are unavailable", async () => {
    respond = () => ({ status: 404, body: "version not found: 9.9.9" });
    expect(await fetchNpmVersion({ name: "lodash", version: "9.9.9", registryUrl })).toEqual({
      ok: false,
      error: { code: "not-found", message: "lodash@9.9.9 is not in the registry" },
    });
    respond = () => ({ status: 503, raw: "maintenance" });
    expect(await fetchNpmVersion({ name: "lodash", version: "4.17.21", registryUrl })).toEqual({
      ok: false,
      error: { code: "unavailable", message: "registry answered 503" },
    });
  });

  it("a slow or unreachable registry is unavailable", async () => {
    respond = () => ({ status: 200, body: lodash(), delayMs: 400 });
    expect(await fetchNpmVersion({ name: "lodash", version: "4.17.21", registryUrl, timeoutMs: 40 })).toEqual({
      ok: false,
      error: { code: "unavailable", message: "registry did not answer within 40 ms" },
    });
    const offline = await fetchNpmVersion({ name: "lodash", version: "4.17.21", registryUrl: "http://127.0.0.1:1" });
    expect(offline).toEqual({ ok: false, error: { code: "unavailable", message: "registry could not be reached" } });
  });

  it("answers that cannot be trusted are invalid-response", async () => {
    const invalid = async (reply: Reply): Promise<string> => {
      respond = () => reply;
      const result = await fetchNpmVersion({ name: "lodash", version: "4.17.21", registryUrl });
      if (result.ok || result.error.code !== "invalid-response") throw new Error("expected invalid-response");
      return result.error.message;
    };
    expect(await invalid({ status: 200, raw: "<html>" })).toBe("registry answer is not JSON");
    expect(await invalid({ status: 200, body: lodash({ dist: { tarball: "https://registry.npmjs.org/x.tgz" } }) })).toBe(
      "registry answer has an unexpected dist.integrity",
    );
    expect(await invalid({ status: 200, body: lodash({ dist: { tarball: "file:///x.tgz", integrity: LODASH_INTEGRITY } }) })).toBe(
      "registry answer has an unexpected dist.tarball",
    );
    expect(await invalid({ status: 200, body: lodash({ dependencies: { a: 1 } }) })).toBe(
      "registry answer has an unexpected dependencies.a",
    );
    expect(await invalid({ status: 200, body: lodash({ version: "4.17.20" }) })).toBe(
      "registry answered for a different package or version",
    );
    expect(await invalid({ status: 200, body: lodash({ name: "lodahs" }) })).toBe(
      "registry answered for a different package or version",
    );
  });
});
