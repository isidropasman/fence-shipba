import { it, expect } from "vitest";
import { parseInventory, mergeInventory, applicationDNA } from "../src/index";
it.each([2, 3])("reads package-lock v%i", (lockfileVersion) => {
  const r = parseInventory("package-lock.json", {
    lockfileVersion,
    packages: {
      "": { dependencies: { foo: "1" } },
      "node_modules/foo": { version: "1.0.0" },
      "node_modules/foo/node_modules/foo": { version: "2.0.0" },
    },
  });
  expect(r).toMatchObject({
    ok: true,
    value: [
      { name: "foo", direct: true },
      { name: "foo", direct: false },
    ],
  });
});
it("reads scoped pnpm packages and peer suffixes", () => {
  expect(
    parseInventory(
      "pnpm-lock.yaml",
      `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      '@org/x': {version: 1.0.0}
packages:
  '@org/x@1.0.0(peer@1.0.0)': {}
  /y/2.3.0: {}`,
    ),
  ).toMatchObject({
    ok: true,
    value: [
      { name: "@org/x", version: "1.0.0", direct: true },
      { name: "y", direct: false },
    ],
  });
});
it("reads classic and berry yarn, does not infer unknown roots", () => {
  expect(
    parseInventory("yarn.lock", '"@a/b@^1":\n  version "1.1.0"\n\n"foo@npm:^1":\n  version: 1.0.0'),
  ).toMatchObject({ ok: true, value: [{ name: "@a/b", direct: undefined }, { name: "foo" }] });
});
it("links CycloneDX root and prefers runtime evidence", () => {
  const parsed = parseInventory("cyclonedx", {
    bomFormat: "CycloneDX",
    metadata: { component: { "bom-ref": "app" } },
    dependencies: [{ ref: "app", dependsOn: ["one"] }],
    components: [{ "bom-ref": "one", name: "x", version: "1.0.0", purl: "pkg:npm/%40a/x@1.0.0" }],
  });
  if (!parsed.ok) throw Error(parsed.error);
  expect(parsed.value).toMatchObject([{ name: "@a/x", direct: true, source: "sbom" }]);
  const rows = mergeInventory(
    parsed.value.map((d) => ({ ...d, source: "runtime" })),
    parsed.value,
  );
  expect(applicationDNA(rows)).toMatchObject({
    dependencyCounts: { runtime: 1, total: 1 },
    unknowns: ["runtime", "frameworks", "instrumentationCoverage"],
  });
});
it("rejects malformed documents", () => expect(parseInventory("package-lock.json", "{").ok).toBe(false));
it("distinguishes transitive copies of a direct pnpm dependency", () => {
  expect(
    parseInventory("pnpm-lock.yaml", {
      lockfileVersion: "9",
      importers: { ".": { dependencies: { foo: { version: "2.0.0(peer@1)" } } } },
      packages: { "foo@1.0.0": {}, "foo@2.0.0": {} },
    }),
  ).toMatchObject({ ok: true, value: [{ direct: false }, { direct: true }] });
});
