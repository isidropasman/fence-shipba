import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { type Endpoint, type Manifest, ManifestSchema } from "../src/contract";
import { scanRepository } from "../src/index";

const here = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string): string => join(here, "fixtures", name);

function scan(root: string, options: Parameters<typeof scanRepository>[1] = {}): Manifest {
  const result = scanRepository(root, options);
  if (!result.ok) throw new Error(result.error);
  return result.value;
}

function find(manifest: Manifest, method: string, route: string): Endpoint {
  const endpoint = manifest.endpoints.find((candidate) => candidate.method === method && candidate.route === route);
  if (!endpoint) throw new Error(`${method} ${route} is not in the manifest`);
  return endpoint;
}

const signatures = (manifest: Manifest): string[] => manifest.endpoints.map((endpoint) => `${endpoint.method} ${endpoint.route}`);

const scratch = mkdtempSync(join(tmpdir(), "repo-inventory-scan-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

function tree(name: string, files: Record<string, string>): string {
  const root = join(scratch, name);
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, file)), { recursive: true });
    writeFileSync(join(root, file), text);
  }
  return root;
}

describe("express", () => {
  const manifest = scan(fixture("express-app"));

  it("lists every statically declared route with its composed prefix", () => {
    expect(signatures(manifest)).toEqual([
      "PUT /admin/flags/:name",
      "GET /admin/stats",
      "POST /api/v1/uploads/avatar",
      "POST /api/v1/uploads/document",
      "GET /api/v1/users",
      "POST /api/v1/users",
      "DELETE /api/v1/users/:id",
      "GET /api/v1/users/:id",
      "PATCH /api/v1/users/:id",
      "GET /api/v1/users/public-profile/:handle",
      "GET /healthz",
      "POST /hooks/github",
      "GET /items",
      "POST /items",
      "POST /login",
      "GET /orphan",
      "GET /reports",
      "GET /search",
      "POST /session",
    ]);
    expect(manifest.endpoints.every((endpoint) => endpoint.framework === "express")).toBe(true);
    expect(ManifestSchema.safeParse(manifest).success).toBe(true);
  });

  it("points at the file and line of the registration", () => {
    expect(find(manifest, "POST", "/login").source).toEqual({ file: "src/app.ts", line: 20 });
    expect(find(manifest, "DELETE", "/api/v1/users/:id").source).toEqual({ file: "src/routes/users.ts", line: 27 });
  });

  it("marks auth required only with nameable evidence", () => {
    const inline = find(manifest, "GET", "/api/v1/users");
    expect(inline.auth).toBe("required");
    expect(inline.authEvidence).toBe("middleware requireAuth (src/routes/users.ts:11)");

    const mounted = find(manifest, "POST", "/api/v1/uploads/avatar");
    expect(mounted.auth).toBe("required");
    expect(mounted.authEvidence).toBe("middleware requireAuth (src/app.ts:26)");

    const routerLevel = find(manifest, "GET", "/admin/stats");
    expect(routerLevel.auth).toBe("required");
    expect(routerLevel.authEvidence).toContain("verifyToken()");

    expect(find(manifest, "GET", "/items").authEvidence).toContain("passport.authenticate");
  });

  it("never reports auth none because evidence is absent", () => {
    for (const [method, route] of [
      ["PATCH", "/api/v1/users/:id"],
      ["POST", "/login"],
      ["GET", "/search"],
      ["POST", "/hooks/github"],
    ] as const) {
      const endpoint = find(manifest, method, route);
      expect(endpoint.auth).toBe("unknown");
      expect(endpoint.authEvidence).toBeUndefined();
    }
    const explicit = manifest.endpoints.filter((endpoint) => endpoint.auth === "none");
    expect(explicit.map((endpoint) => endpoint.route)).toEqual(["/api/v1/users/public-profile/:handle", "/healthz"]);
    expect(explicit.every((endpoint) => endpoint.authEvidence !== undefined)).toBe(true);
  });

  it("derives body kinds from the mounted parsers and the handler's use of req.body", () => {
    expect(find(manifest, "POST", "/login").bodyKinds).toEqual(["json", "form"]);
    expect(find(manifest, "POST", "/api/v1/uploads/avatar").bodyKinds).toEqual(["multipart"]);
    expect(find(manifest, "POST", "/api/v1/uploads/document").bodyKinds).toEqual(["json", "form", "multipart"]);
    expect(find(manifest, "POST", "/items").bodyKinds).toEqual(["json"]);
    expect(find(manifest, "GET", "/search").bodyKinds).toEqual(["none"]);
    expect(find(manifest, "PUT", "/admin/flags/:name").bodyKinds).toEqual(["unknown"]);
  });

  it("collects body keys and query params from literal access, destructuring and zod schemas", () => {
    expect(find(manifest, "POST", "/login").bodyKeys).toEqual(["email", "password"]);
    expect(find(manifest, "POST", "/api/v1/users").bodyKeys).toEqual(["email", "name", "role"]);
    expect(find(manifest, "PATCH", "/api/v1/users/:id").bodyKeys).toEqual(["avatarUrl", "name"]);
    expect(find(manifest, "GET", "/search").queryParams).toEqual(["page", "q", "sort"]);
    expect(find(manifest, "GET", "/api/v1/users").queryParams).toEqual(["cursor", "limit"]);
    expect(find(manifest, "GET", "/healthz").bodyKeys).toBeUndefined();
  });

  it("reports what it could not resolve and lowers confidence where a prefix is missing", () => {
    expect(manifest.unresolved.map((entry) => `${entry.file}:${entry.line}`)).toEqual([
      "src/app.ts:28",
      "src/app.ts:32",
      "src/app.ts:37",
      "src/routes/webhooks.ts:7",
      "src/routes/webhooks.ts:15",
    ]);
    expect(manifest.unresolved[0]?.reason).toContain("not a static string");
    expect(manifest.unresolved[1]?.reason).toContain("computed method name");
    expect(manifest.unresolved[2]?.reason).toContain("regular expression");
    expect(find(manifest, "GET", "/reports").confidence).toBe("low");
    expect(find(manifest, "GET", "/orphan").confidence).toBe("medium");
    expect(find(manifest, "GET", "/api/v1/users").confidence).toBe("high");
  });

  it("ignores build output", () => {
    expect(manifest.endpoints.some((endpoint) => endpoint.source.file.startsWith("dist/"))).toBe(false);
  });

  it("accepts a custom list of auth identifiers", () => {
    const custom = scan(fixture("express-app"), { authIdentifiers: ["sessionGuard"] });
    expect(find(custom, "GET", "/api/v1/users").auth).toBe("unknown");
    expect(find(custom, "GET", "/admin/stats").authEvidence).toBe("middleware sessionGuard (src/routes/admin.ts:6)");
  });
});

describe("next", () => {
  const manifest = scan(fixture("next-app"));

  it("maps app router files and pages/api files to routes", () => {
    expect(signatures(manifest)).toEqual([
      "GET /api/auth/*",
      "POST /api/auth/*",
      "GET /api/files/*",
      "GET /api/health",
      "POST /api/newsletter",
      "PUT /api/raw",
      "POST /api/reports",
      "ALL /api/reports/:id",
      "POST /api/upload",
      "PUT /api/upload",
      "DELETE /api/users/:id",
      "GET /api/users/:id",
      "PATCH /api/users/:id",
    ]);
    expect(find(manifest, "POST", "/api/newsletter").source.file).toBe("app/(marketing)/api/newsletter/route.ts");
    expect(find(manifest, "GET", "/api/users/:id").framework).toBe("next-app-router");
    expect(find(manifest, "POST", "/api/reports").framework).toBe("next-pages-api");
  });

  it("takes auth from session helpers at the top of the handler and from wrappers", () => {
    expect(find(manifest, "GET", "/api/users/:id").authEvidence).toBe(
      "call to getServerSession() (app/api/users/[id]/route.ts:6)",
    );
    expect(find(manifest, "PATCH", "/api/users/:id").auth).toBe("required");
    expect(find(manifest, "DELETE", "/api/users/:id").auth).toBe("unknown");
    expect(find(manifest, "GET", "/api/files/*").authEvidence).toContain("withAuth");
    expect(find(manifest, "GET", "/api/health").auth).toBe("none");
    expect(find(manifest, "GET", "/api/auth/*").auth).toBe("unknown");
  });

  it("derives body kinds from request.json() and request.formData()", () => {
    expect(find(manifest, "PATCH", "/api/users/:id").bodyKinds).toEqual(["json"]);
    expect(find(manifest, "PATCH", "/api/users/:id").bodyKeys).toEqual(["locale", "name"]);
    expect(find(manifest, "POST", "/api/newsletter").bodyKinds).toEqual(["form", "multipart"]);
    expect(find(manifest, "POST", "/api/newsletter").bodyKeys).toEqual(["email", "source"]);
    expect(find(manifest, "GET", "/api/users/:id").queryParams).toEqual(["expand"]);
    expect(find(manifest, "GET", "/api/health").bodyKinds).toEqual(["none"]);
  });

  it("keeps pages/api methods inferred from comparisons at low confidence", () => {
    const reports = find(manifest, "POST", "/api/reports");
    expect(reports.confidence).toBe("low");
    expect(reports.bodyKinds).toEqual(["json", "form"]);
    expect(reports.bodyKeys).toEqual(["from", "to"]);
    expect(find(manifest, "PUT", "/api/raw").bodyKinds).toEqual(["unknown"]);
    expect(find(manifest, "ALL", "/api/reports/:id").confidence).toBe("high");
  });
});

describe("fastify", () => {
  const manifest = scan(fixture("fastify-app"));

  it("lists shorthand routes, route() and registered plugins with their prefixes", () => {
    expect(signatures(manifest)).toEqual([
      "GET /api/accounts",
      "POST /api/accounts",
      "GET /api/accounts/:accountId/invoices",
      "DELETE /api/accounts/:accountId/members/:memberId",
      "GET /api/orders",
      "POST /api/orders",
      "POST /api/orders/:id/attachments",
      "GET /detached",
      "GET /healthz",
      "GET /metrics",
      "GET /version",
      "HEAD /version",
    ]);
  });

  it("takes auth from preHandler/onRequest route options and addHook", () => {
    expect(find(manifest, "GET", "/api/accounts").authEvidence).toBe(
      "middleware fastify.authenticate (src/routes/accounts.ts:13)",
    );
    expect(find(manifest, "POST", "/api/accounts").auth).toBe("required");
    expect(find(manifest, "GET", "/api/orders").authEvidence).toContain("jwtVerify()");
    expect(find(manifest, "GET", "/api/accounts/:accountId/invoices").auth).toBe("unknown");
    expect(find(manifest, "GET", "/healthz").auth).toBe("none");
  });

  it("reads body and query keys from literal schemas", () => {
    const create = find(manifest, "POST", "/api/accounts");
    expect(create.bodyKinds).toEqual(["json", "form"]);
    expect(create.bodyKeys).toEqual(["email", "plan"]);
    expect(find(manifest, "GET", "/api/accounts/:accountId/invoices").queryParams).toEqual(["paid", "year"]);
    expect(find(manifest, "POST", "/api/orders/:id/attachments").bodyKinds).toEqual(["multipart"]);
  });

  it("reports dynamic prefixes, methods, paths and unresolvable plugins", () => {
    expect(manifest.unresolved.map((entry) => `${entry.file}:${entry.line}`)).toEqual([
      "src/routes/detached.ts:3",
      "src/routes/orders.js:18",
      "src/server.ts:15",
      "src/server.ts:16",
      "src/server.ts:24",
    ]);
    expect(find(manifest, "GET", "/metrics").confidence).toBe("low");
    expect(find(manifest, "GET", "/detached").confidence).toBe("medium");
    expect(signatures(manifest)).not.toContain("GET /dynamic-method");
  });
});

describe("vercel functions", () => {
  const manifest = scan(fixture("vercel-app"));

  it("maps files under api/ to routes and skips underscore helpers", () => {
    expect(signatures(manifest)).toEqual([
      "ALL /api/*",
      "GET /api/health",
      "GET /api/items",
      "POST /api/items",
      "DELETE /api/items/:id",
      "GET /api/session",
      "POST /api/session",
    ]);
    expect(manifest.endpoints.every((endpoint) => endpoint.framework === "vercel-functions")).toBe(true);
  });

  it("trusts a literal method list on a wrapper more than a comparison inside the handler", () => {
    expect(find(manifest, "POST", "/api/items").confidence).toBe("medium");
    expect(find(manifest, "POST", "/api/items").bodyKinds).toEqual(["json", "form"]);
    expect(find(manifest, "POST", "/api/items").bodyKeys).toEqual(["quantity", "sku"]);
    expect(find(manifest, "DELETE", "/api/items/:id").confidence).toBe("low");
    expect(find(manifest, "ALL", "/api/*").confidence).toBe("high");
  });

  it("reads web-standard method exports", () => {
    expect(find(manifest, "GET", "/api/session").auth).toBe("required");
    expect(find(manifest, "POST", "/api/session").bodyKinds).toEqual(["json"]);
    expect(find(manifest, "POST", "/api/session").bodyKeys).toEqual(["email"]);
  });

  it("reports a default export it cannot resolve", () => {
    expect(manifest.unresolved).toEqual([
      { file: "api/generated.js", line: 3, reason: expect.stringContaining("does not resolve to a handler function") },
    ]);
  });
});

describe("file collection", () => {
  it("fails with a Result when the root is not a directory", () => {
    expect(scanRepository(join(scratch, "does-not-exist"))).toEqual({ ok: false, error: "scan root cannot be read" });
  });

  it("skips ignored and hidden directories", () => {
    const route = 'import express from "express";\nconst app = express();\napp.get("/NAME", (_req, res) => res.end());\n';
    const files: Record<string, string> = { "package.json": "{}", "src/app.ts": route.replace("NAME", "kept") };
    for (const directory of ["node_modules/pkg", "dist", ".next/server", "build", "coverage"]) {
      files[`${directory}/app.js`] = route.replace("NAME", "ignored");
    }
    expect(signatures(scan(tree("ignored", files)))).toEqual(["GET /kept"]);
  });

  it("stops at the file cap and says so", () => {
    const root = tree("capped", { "a.ts": "export {};", "b.ts": "export {};", "c.ts": "export {};" });
    const manifest = scan(root, { maxFiles: 2 });
    expect(manifest.stats).toEqual({ filesScanned: 2, filesSkipped: 1, truncated: true });
    expect(manifest.unresolved[0]?.reason).toContain("file cap of 2 reached");
  });

  it("does not parse files over the size cap", () => {
    const root = tree("oversized", {
      "big.ts": `import express from "express";\nconst app = express();\napp.get("/big", (_req, res) => res.end());\n${"// padding\n".repeat(200)}`,
    });
    const manifest = scan(root, { maxFileBytes: 512 });
    expect(manifest.endpoints).toEqual([]);
    expect(manifest.unresolved).toEqual([{ file: "big.ts", line: 0, reason: "file is larger than 512 bytes; not parsed" }]);
  });

  it("does not follow symlinks that leave the root", () => {
    const outside = tree("outside", {
      "secret.ts": 'import express from "express";\nconst app = express();\napp.get("/outside", (_req, res) => res.end());\n',
    });
    const root = tree("linked", { "src/app.ts": "export {};" });
    symlinkSync(outside, join(root, "src", "escape"));
    symlinkSync(join(outside, "secret.ts"), join(root, "src", "secret.ts"));
    const manifest = scan(root);
    expect(manifest.endpoints).toEqual([]);
    expect(manifest.unresolved.map((entry) => entry.file)).toEqual(["src/escape", "src/secret.ts"]);
    expect(manifest.unresolved.every((entry) => entry.reason.includes("symlink leaves the scan root"))).toBe(true);
  });

  it("never executes the scanned code", () => {
    const marker = join(scratch, "executed.marker");
    const root = tree("hostile", {
      "src/app.js": `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "x");\nconst express = require("express");\nconst app = express();\napp.get("/a", (_req, res) => res.end());\n`,
    });
    expect(signatures(scan(root))).toEqual(["GET /a"]);
    expect(() => readFileSync(marker)).toThrow();
  });
});

describe("apps/demo-app (Ledgerly)", () => {
  const root = join(here, "..", "..", "..", "apps", "demo-app");
  const manifest = scan(root);

  it("finds exactly the routes the app declares with a literal path", () => {
    const declared: string[] = [];
    for (const file of ["src/app.ts", "src/control.ts"]) {
      const text = readFileSync(join(root, file), "utf8");
      for (const match of text.matchAll(/\b(?:app|control)\.(get|post|put|patch|delete)\(\s*"([^"]+)"/g)) {
        declared.push(`${(match[1] ?? "").toUpperCase()} ${match[2]}`);
      }
    }
    expect(declared.length).toBeGreaterThan(10);
    expect(signatures(manifest).sort()).toEqual(declared.sort());
  });

  it("reports the scenario routes built from a template string as unresolved", () => {
    expect(manifest.unresolved).toEqual([
      { file: "src/control.ts", line: expect.any(Number), reason: "POST route path is not a static string" },
    ]);
  });

  it("sees the authenticate middleware and the JSON parser", () => {
    expect(find(manifest, "GET", "/invoices/:id").authEvidence).toContain("middleware authenticate");
    expect(find(manifest, "POST", "/login").auth).toBe("unknown");
    expect(find(manifest, "POST", "/login").bodyKinds).toEqual(["json"]);
    expect(find(manifest, "POST", "/login").bodyKeys).toEqual(["email", "password"]);
    expect(find(manifest, "POST", "/invoices/export").bodyKeys).toEqual(["tenantId"]);
  });
});
