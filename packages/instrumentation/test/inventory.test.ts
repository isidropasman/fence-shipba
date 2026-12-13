import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it } from "vitest";
import { inventory } from "../src/inventory";

let app: string;
async function install(name: string, manifest: Record<string, unknown>) {
  const dir = join(app, "node_modules", name);
  await mkdir(join(dir, "dist", "bin"), { recursive: true });
  await writeFile(join(dir, "package.json"), JSON.stringify(manifest));
  await writeFile(join(dir, "dist", "bin", name), "");
  return join(dir, "dist", "bin", name);
}
beforeEach(async () => {
  app = await mkdtemp(join(tmpdir(), "immune-inventory-"));
  await writeFile(
    join(app, "package.json"),
    JSON.stringify({
      name: "shop",
      version: "3.2.1",
      type: "module",
      dependencies: { next: "*", fastify: "*" },
    }),
  );
});
afterEach(() => rm(app, { recursive: true, force: true }));

it("inventories the application, not the launcher, when argv[1] is a dependency binary", async () => {
  const bin = await install("next", { name: "next", version: "15.1.0", dependencies: { styled: "*" } });
  const tree = await inventory(bin, app);
  expect(tree.frameworks).toEqual([{ name: "next", version: "15.1.0" }]);
  expect(tree.appVersion).toBe("3.2.1");
  expect(tree.moduleSystem).toBe("esm");
  expect(tree.dependencies).toContainEqual(
    expect.objectContaining({ name: "next", version: "15.1.0", direct: true }),
  );
});

it("keeps resolving from the entry script when it belongs to the application", async () => {
  await install("fastify", { name: "fastify", version: "5.0.0" });
  await mkdir(join(app, "dist"));
  const tree = await inventory(join(app, "dist", "server.cjs"), tmpdir());
  expect(tree.frameworks).toEqual([{ name: "fastify", version: "5.0.0" }]);
  expect(tree.moduleSystem).toBe("commonjs");
  expect(tree.appVersion).toBe("3.2.1");
});

it("reports a framework whose version cannot be read as unknown instead of dropping it", async () => {
  await install("fastify", { name: "fastify" });
  const tree = await inventory(join(app, "server.js"), app);
  expect(tree.frameworks).toEqual([{ name: "fastify", version: "unknown" }]);
  expect(tree.dependencies).toEqual([]);
});
