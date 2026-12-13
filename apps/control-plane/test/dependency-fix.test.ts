import { describe, expect, it } from "vitest";
import {
  type LockOutcome,
  type RegistryVersion,
  fixPullRequestText,
  planManifestBump,
  planNpmLockBump,
} from "../src/services/dependency-fix";

const OLD_INTEGRITY = "sha512-cQKh8igo5QUhZ7lg38DYWAxMvjSAKG0A8wGSVimP07SIUEK2UO+arSRKbRZWtelMtN5V0Hkwh5ryOto/SshYIg==";
const NEW_INTEGRITY = "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==";
const OLD_TARBALL = "https://registry.npmjs.org/lodash/-/lodash-4.17.11.tgz";
const NEW_TARBALL = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz";

const REGISTRY: RegistryVersion = {
  tarball: NEW_TARBALL,
  integrity: NEW_INTEGRITY,
  dependencies: {},
  peerDependencies: {},
  optionalDependencies: {},
  engines: null,
  license: "MIT",
};

function replaceOnce(text: string, search: string, replacement: string): string {
  const at = text.indexOf(search);
  if (at < 0 || text.indexOf(search, at + 1) >= 0) throw new Error(`expected exactly one "${search}"`);
  return text.slice(0, at) + replacement + text.slice(at + search.length);
}

function replaceEvery(text: string, search: string, replacement: string, times: number): string {
  const parts = text.split(search);
  if (parts.length - 1 !== times) throw new Error(`expected ${times} "${search}", found ${parts.length - 1}`);
  return parts.join(replacement);
}

function updated(outcome: LockOutcome): Extract<LockOutcome, { status: "updated" }> {
  if (outcome.status !== "updated") throw new Error(`needs regeneration: ${outcome.reason}`);
  return outcome;
}

function reason(outcome: LockOutcome): string {
  if (outcome.status !== "needs-regeneration") throw new Error("expected needs-regeneration");
  return outcome.reason;
}

const MANIFEST = `{
  "name": "ledgerly",
  "version": "1.4.0",
  "private": true,
  "scripts": {
    "start": "node src/server.js"
  },
  "dependencies": {
    "express": "^4.21.2",
    "lodash": "4.17.11"
  },
  "devDependencies": {
    "vitest": "^2.1.8"
  }
}
`;

describe("planManifestBump", () => {
  const bump = (text: string, packageName = "lodash", fixedVersion = "4.17.21") =>
    planManifestBump({ path: "package.json", text, packageName, fixedVersion });

  it("replaces only the range and leaves every other byte alone", () => {
    const result = bump(MANIFEST);
    expect(result).toMatchObject({ ok: true, value: { section: "dependencies", from: "4.17.11", to: "4.17.21" } });
    if (!result.ok) return;
    expect(result.value.change.path).toBe("package.json");
    expect(result.value.change.before).toBe(MANIFEST);
    expect(result.value.change.after).toBe(replaceOnce(MANIFEST, '"lodash": "4.17.11"', '"lodash": "4.17.21"'));
  });

  it("keeps the range operator", () => {
    const cases: [string, string][] = [
      ["^4.17.11", "^4.17.21"],
      ["~4.17.11", "~4.17.21"],
      [">=4.17.11", ">=4.17.21"],
      [">= 4.17.11", ">= 4.17.21"],
      ["=4.17.11", "=4.17.21"],
      ["^3.10.1", "^4.17.21"],
    ];
    for (const [from, to] of cases) {
      const text = replaceOnce(MANIFEST, '"4.17.11"', JSON.stringify(from));
      const result = bump(text);
      expect(result, from).toMatchObject({ ok: true, value: { from, to } });
      if (result.ok) expect(result.value.change.after).toBe(replaceOnce(text, JSON.stringify(from), JSON.stringify(to)));
    }
  });

  it("preserves tabs, CRLF, key order, odd spacing and a missing trailing newline", () => {
    const odd =
      '{\r\n\t"name":"x",\r\n\t"dependencies" : {\r\n\t\t"zeta": "1.0.0",\r\n\t\t"lodash"   :   "^4.17.11" ,\r\n\t\t"alpha": "4.17.11"\r\n\t},\r\n\t"lodash": "4.17.11"\r\n}';
    const result = bump(odd);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value.change.after).toBe(replaceOnce(odd, '"^4.17.11"', '"^4.17.21"'));
    expect(Object.keys(JSON.parse(result.value.change.after).dependencies)).toEqual(["zeta", "lodash", "alpha"]);
  });

  it("finds the package in devDependencies and optionalDependencies, and scoped or escaped names", () => {
    expect(bump(MANIFEST, "vitest", "2.1.9")).toMatchObject({
      ok: true,
      value: { section: "devDependencies", from: "^2.1.8", to: "^2.1.9" },
    });
    const optional = '{"optionalDependencies":{"@acme/objects":"~1.2.3"},"dependencies":{"a\\"b":"1.0.0"}}';
    const scoped = planManifestBump({ path: "p.json", text: optional, packageName: "@acme/objects", fixedVersion: "1.2.4" });
    expect(scoped).toMatchObject({ ok: true, value: { section: "optionalDependencies", to: "~1.2.4" } });
    if (scoped.ok) expect(scoped.value.change.after).toBe(optional.replace("~1.2.3", "~1.2.4"));
    const escaped = planManifestBump({ path: "p.json", text: optional, packageName: 'a"b', fixedVersion: "1.0.1" });
    if (!escaped.ok) throw new Error(escaped.error.message);
    expect(escaped.value.change.after).toBe(optional.replace("1.0.0", "1.0.1"));
  });

  it("does not touch a same-named key outside the dependency sections", () => {
    const text = '{\n  "lodash": "4.17.11",\n  "config": { "dependencies": { "lodash": "4.17.11" } },\n  "dependencies": {\n    "lodash": "4.17.11"\n  }\n}\n';
    const result = bump(text);
    if (!result.ok) throw new Error(result.error.message);
    const expected = `${text.slice(0, text.lastIndexOf('"4.17.11"'))}"4.17.21"${text.slice(text.lastIndexOf('"4.17.11"') + 9)}`;
    expect(result.value.change.after).toBe(expected);
  });

  it("reports already-fixed when the range already starts at or after the fix", () => {
    for (const range of ["4.17.21", "^4.17.21", "~4.17.22", ">=5.0.0", "^5.1.0"]) {
      expect(bump(replaceOnce(MANIFEST, '"4.17.11"', JSON.stringify(range))), range).toMatchObject({
        ok: false,
        error: { code: "already-fixed" },
      });
    }
  });

  it("reports unsupported-range for shapes it does not rewrite", () => {
    const ranges = [
      "*",
      "latest",
      "4.x",
      "^4",
      "~4.17",
      ">=4.17.11 <5",
      "^4.17.11 || ^3.10.0",
      "4.17.11-beta.1",
      "^4.17.11-rc.1",
      "<4.17.11",
      ">4.17.11",
      "v4.17.11",
      "4.17.11 ",
      "workspace:*",
      "workspace:^4.17.11",
      "npm:lodash-es@4.17.11",
      "file:../lodash",
      "link:../lodash",
      "git+https://github.com/lodash/lodash.git#4.17.11",
      "github:lodash/lodash#4.17.11",
      "https://registry.npmjs.org/lodash/-/lodash-4.17.11.tgz",
      "",
    ];
    for (const range of ranges) {
      expect(bump(replaceOnce(MANIFEST, '"4.17.11"', JSON.stringify(range))), range).toMatchObject({
        ok: false,
        error: { code: "unsupported-range" },
      });
    }
    expect(bump(MANIFEST, "lodash", "4.17.21-rc.1")).toMatchObject({ ok: false, error: { code: "unsupported-range" } });
    const twice = '{"dependencies":{"lodash":"4.17.11"},"optionalDependencies":{"lodash":"4.17.11"}}';
    expect(bump(twice)).toMatchObject({ ok: false, error: { code: "unsupported-range" } });
  });

  it("reports not-a-dependency and invalid-manifest", () => {
    expect(bump(MANIFEST, "left-pad")).toMatchObject({ ok: false, error: { code: "not-a-dependency" } });
    expect(bump(MANIFEST, "toString")).toMatchObject({ ok: false, error: { code: "not-a-dependency" } });
    expect(bump('{"peerDependencies":{"lodash":"4.17.11"}}')).toMatchObject({ ok: false, error: { code: "not-a-dependency" } });
    expect(bump("{ not json")).toMatchObject({ ok: false, error: { code: "invalid-manifest" } });
    expect(bump("[]")).toMatchObject({ ok: false, error: { code: "invalid-manifest" } });
    expect(bump('{"dependencies":{"lodash":4}}')).toMatchObject({ ok: false, error: { code: "invalid-manifest" } });
  });
});

const LOCK_V3 = `{
  "name": "ledgerly",
  "version": "1.4.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "ledgerly",
      "version": "1.4.0",
      "dependencies": {
        "async": "^2.6.4",
        "lodash": "4.17.11",
        "ms": "2.1.3"
      },
      "devDependencies": {
        "chalk-lite": "1.0.0"
      }
    },
    "node_modules/async": {
      "version": "2.6.4",
      "resolved": "https://registry.npmjs.org/async/-/async-2.6.4.tgz",
      "integrity": "sha512-mzo5dfJYwAn29PeiJ0zvwTo04zj8HDJj0Mn8TD7sno7q12prdbnasKJHhkm2c1LgrhlJ0teaea8860oxi51mGA==",
      "license": "MIT",
      "dependencies": {
        "lodash": "^4.17.14"
      }
    },
    "node_modules/async/node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "${NEW_TARBALL}",
      "integrity": "${NEW_INTEGRITY}",
      "license": "MIT"
    },
    "node_modules/chalk-lite": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/chalk-lite/-/chalk-lite-1.0.0.tgz",
      "integrity": "sha512-9hp3Vp2/hFQUiIwKo8XCeFVnrg8Pk3TYNPIR7tJADKi5YfcF7vEaK7avFHTlSy3kOKYaJQaalfEo6YuXdceBOQ==",
      "dev": true,
      "license": "MIT",
      "dependencies": {
        "lodash": "^4.17.0"
      }
    },
    "node_modules/lodash": {
      "version": "4.17.11",
      "resolved": "${OLD_TARBALL}",
      "integrity": "${OLD_INTEGRITY}",
      "license": "MIT"
    },
    "node_modules/lodash.merge": {
      "version": "4.17.11",
      "resolved": "https://registry.npmjs.org/lodash.merge/-/lodash.merge-4.17.11.tgz",
      "integrity": "${OLD_INTEGRITY}",
      "license": "MIT"
    },
    "node_modules/ms": {
      "version": "2.1.3",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
      "integrity": "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==",
      "license": "MIT"
    }
  }
}
`;

describe("planNpmLockBump on lockfileVersion 3", () => {
  const plan = (text: string, extra: { manifestRange?: string; registry?: RegistryVersion } = {}): LockOutcome =>
    planNpmLockBump({
      path: "package-lock.json",
      text,
      packageName: "lodash",
      fixedVersion: "4.17.21",
      registry: extra.registry ?? REGISTRY,
      manifestRange: extra.manifestRange,
    });

  const rootEntry = `    "node_modules/lodash": {
      "version": "4.17.11",
      "resolved": "${OLD_TARBALL}",
      "integrity": "${OLD_INTEGRITY}",`;
  const rootEntryFixed = `    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "${NEW_TARBALL}",
      "integrity": "${NEW_INTEGRITY}",`;

  it("rewrites version, resolved, integrity and the root range, and nothing else", () => {
    const outcome = updated(plan(LOCK_V3, { manifestRange: "4.17.21" }));
    expect(outcome.entries).toEqual(["node_modules/lodash"]);
    expect(outcome.change.path).toBe("package-lock.json");
    expect(outcome.change.before).toBe(LOCK_V3);
    const expected = replaceOnce(
      replaceOnce(LOCK_V3, rootEntry, rootEntryFixed),
      '        "lodash": "4.17.11",',
      '        "lodash": "4.17.21",',
    );
    expect(outcome.change.after).toBe(expected);
    const before = JSON.parse(LOCK_V3);
    const after = JSON.parse(outcome.change.after);
    expect(Object.keys(after.packages)).toEqual(Object.keys(before.packages));
    expect(after.packages["node_modules/lodash.merge"]).toEqual(before.packages["node_modules/lodash.merge"]);
    expect(after.packages["node_modules/async/node_modules/lodash"]).toEqual(
      before.packages["node_modules/async/node_modules/lodash"],
    );
  });

  it("falls back when the root range is pinned and no new manifest range is given", () => {
    expect(reason(plan(LOCK_V3))).toBe('the root package (dependencies) requires "4.17.11", which does not admit 4.17.21');
    const caret = replaceOnce(LOCK_V3, '        "lodash": "4.17.11",', '        "lodash": "^4.17.11",');
    expect(updated(plan(caret)).change.after).toBe(replaceOnce(caret, rootEntry, rootEntryFixed));
  });

  it("falls back when the fixed version declares different dependencies", () => {
    const registry = { ...REGISTRY, dependencies: { "lodash._base": "^1.0.0" } };
    expect(reason(plan(LOCK_V3, { manifestRange: "4.17.21", registry }))).toBe(
      "lodash@4.17.21 does not declare the same dependencies as node_modules/lodash",
    );
    const withDependency = replaceOnce(
      LOCK_V3,
      `"integrity": "${OLD_INTEGRITY}",\n      "license": "MIT"\n    },\n    "node_modules/lodash.merge"`,
      `"integrity": "${OLD_INTEGRITY}",\n      "license": "MIT",\n      "dependencies": {\n        "ms": "^2.0.0"\n      }\n    },\n    "node_modules/lodash.merge"`,
    );
    expect(plan(withDependency, { manifestRange: "4.17.21" }).status).toBe("needs-regeneration");
    const same = { ...REGISTRY, dependencies: { ms: "^2.0.0" } };
    expect(plan(withDependency, { manifestRange: "4.17.21", registry: same }).status).toBe("updated");
    const range = { ...REGISTRY, dependencies: { ms: "^2.1.0" } };
    expect(plan(withDependency, { manifestRange: "4.17.21", registry: range }).status).toBe("needs-regeneration");
    const peer = { ...same, peerDependencies: { react: "*" } };
    expect(plan(withDependency, { manifestRange: "4.17.21", registry: peer }).status).toBe("needs-regeneration");
    const optional = { ...same, optionalDependencies: { fsevents: "*" } };
    expect(plan(withDependency, { manifestRange: "4.17.21", registry: optional }).status).toBe("needs-regeneration");
  });

  it("treats optional dependencies repeated under dependencies by the registry as the same set", () => {
    const text = replaceOnce(
      LOCK_V3,
      `"integrity": "${OLD_INTEGRITY}",\n      "license": "MIT"\n    },\n    "node_modules/lodash.merge"`,
      `"integrity": "${OLD_INTEGRITY}",\n      "license": "MIT",\n      "optionalDependencies": {\n        "fsevents": "~2.3.2"\n      }\n    },\n    "node_modules/lodash.merge"`,
    );
    const registry = { ...REGISTRY, dependencies: { fsevents: "~2.3.2" }, optionalDependencies: { fsevents: "~2.3.2" } };
    expect(plan(text, { manifestRange: "4.17.21", registry }).status).toBe("updated");
  });

  it("falls back when another package's range would no longer be satisfied or cannot be checked", () => {
    const tilde = replaceOnce(LOCK_V3, '"lodash": "^4.17.0"', '"lodash": "~4.16.0"');
    expect(reason(plan(tilde, { manifestRange: "4.17.21" }))).toBe(
      'node_modules/chalk-lite (dependencies) requires "~4.16.0", which does not admit 4.17.21',
    );
    const complex = replaceOnce(LOCK_V3, '"lodash": "^4.17.0"', '"lodash": ">=4.0.0 <5"');
    expect(reason(plan(complex, { manifestRange: "4.17.21" }))).toContain("not a range this planner can check");
    const nestedOnly = replaceOnce(LOCK_V3, '"lodash": "^4.17.14"', '"lodash": "4.17.21 || 5"');
    expect(plan(nestedOnly, { manifestRange: "4.17.21" }).status).toBe("updated");
  });

  it("updates nested copies that are below the fix and leaves the ones already at it", () => {
    const text = replaceOnce(
      replaceOnce(LOCK_V3, `"version": "4.17.21",\n      "resolved": "${NEW_TARBALL}"`, `"version": "4.17.15",\n      "resolved": "${NEW_TARBALL}"`),
      `"integrity": "${NEW_INTEGRITY}"`,
      '"integrity": "sha512-8xOcRHvCjnocdS5cpwXQXVzmmh5e5+saE2QGoeQmbKmRS6J3VQppPOIt0MnmE+4xlZoumy0GPG0D0MVIQbNA1A=="',
    );
    const outcome = updated(plan(text, { manifestRange: "^4.17.21" }));
    expect(outcome.entries).toEqual(["node_modules/async/node_modules/lodash", "node_modules/lodash"]);
    const after = JSON.parse(outcome.change.after);
    for (const key of outcome.entries) {
      expect(after.packages[key]).toEqual({ version: "4.17.21", resolved: NEW_TARBALL, integrity: NEW_INTEGRITY, license: "MIT" });
    }
    expect(after.packages[""].dependencies.lodash).toBe("^4.17.21");
    expect(outcome.change.after.length - text.length).toBe(1);
  });

  it("reports nothing to do as an update without entries when every copy is already fixed", () => {
    const fixedLock = replaceOnce(LOCK_V3, rootEntry, rootEntryFixed);
    const outcome = updated(plan(fixedLock, { manifestRange: "4.17.21" }));
    expect(outcome.entries).toEqual([]);
    expect(outcome.change.after).toBe(replaceOnce(fixedLock, '        "lodash": "4.17.11",', '        "lodash": "4.17.21",'));
  });

  it("rewrites license and engines only where the entry already has them", () => {
    const text = replaceOnce(
      LOCK_V3,
      `"integrity": "${OLD_INTEGRITY}",\n      "license": "MIT"\n    },\n    "node_modules/lodash.merge"`,
      `"integrity": "${OLD_INTEGRITY}",\n      "license": "MIT",\n      "engines": {\n        "node": ">=4"\n      }\n    },\n    "node_modules/lodash.merge"`,
    );
    const registry = { ...REGISTRY, license: "MIT-0", engines: { node: ">=6", npm: ">=3" } };
    const outcome = updated(plan(text, { manifestRange: "4.17.21", registry }));
    expect(outcome.change.after).toContain(
      `"integrity": "${NEW_INTEGRITY}",\n      "license": "MIT-0",\n      "engines": {\n        "node": ">=6",\n        "npm": ">=3"\n      }\n    },\n    "node_modules/lodash.merge"`,
    );
    expect(reason(plan(text, { manifestRange: "4.17.21" }))).toContain("engines");
    const noLicense = updated(plan(replaceOnce(LOCK_V3, `"integrity": "${OLD_INTEGRITY}",\n      "license": "MIT"\n    },\n    "node_modules/lodash.merge"`, `"integrity": "${OLD_INTEGRITY}"\n    },\n    "node_modules/lodash.merge"`), { manifestRange: "4.17.21", registry }));
    expect(JSON.parse(noLicense.change.after).packages["node_modules/lodash"]).toEqual({
      version: "4.17.21",
      resolved: NEW_TARBALL,
      integrity: NEW_INTEGRITY,
    });
  });

  it("preserves tab indentation and CRLF line endings", () => {
    const tabbed = JSON.stringify(JSON.parse(LOCK_V3), null, "\t").split("\n").join("\r\n");
    const withEngines = replaceOnce(
      tabbed,
      `"integrity": "${OLD_INTEGRITY}",\r\n\t\t\t"license": "MIT"\r\n\t\t},\r\n\t\t"node_modules/lodash.merge"`,
      `"integrity": "${OLD_INTEGRITY}",\r\n\t\t\t"engines": {\r\n\t\t\t\t"node": ">=4"\r\n\t\t\t}\r\n\t\t},\r\n\t\t"node_modules/lodash.merge"`,
    );
    const registry = { ...REGISTRY, engines: { node: ">=6" } };
    const outcome = updated(plan(withEngines, { manifestRange: "4.17.21", registry }));
    const expected = replaceOnce(
      replaceOnce(
        replaceOnce(
          replaceOnce(withEngines, `"version": "4.17.11",\r\n\t\t\t"resolved": "${OLD_TARBALL}"`, `"version": "4.17.21",\r\n\t\t\t"resolved": "${NEW_TARBALL}"`),
          `"integrity": "${OLD_INTEGRITY}",\r\n\t\t\t"engines"`,
          `"integrity": "${NEW_INTEGRITY}",\r\n\t\t\t"engines"`,
        ),
        '"node": ">=4"',
        '"node": ">=6"',
      ),
      '\t\t\t\t"lodash": "4.17.11",',
      '\t\t\t\t"lodash": "4.17.21",',
    );
    expect(outcome.change.after).toBe(expected);
    expect(outcome.change.after.endsWith("}")).toBe(true);
  });

  it("falls back on entries it cannot recompute", () => {
    const entryTail = `"integrity": "${OLD_INTEGRITY}",\n      "license": "MIT"\n    },\n    "node_modules/lodash.merge"`;
    const withKey = (line: string): string =>
      replaceOnce(LOCK_V3, entryTail, `"integrity": "${OLD_INTEGRITY}",\n      "license": "MIT",\n      ${line}\n    },\n    "node_modules/lodash.merge"`);
    for (const line of ['"deprecated": "use 4.17.21"', '"bin": { "lodash": "cli.js" }', '"hasInstallScript": true', '"funding": {}', '"name": "lodash-es"']) {
      expect(reason(plan(withKey(line), { manifestRange: "4.17.21" })), line).toContain("cannot be recomputed");
    }
    const mirror = replaceOnce(LOCK_V3, OLD_TARBALL, "https://npm.acme.test/lodash/-/lodash-4.17.11.tgz");
    expect(reason(plan(mirror, { manifestRange: "4.17.21" }))).toContain("different registry");
    const git = replaceOnce(LOCK_V3, OLD_TARBALL, "git+ssh://git@github.com/lodash/lodash.git#abc");
    expect(plan(git, { manifestRange: "4.17.21" }).status).toBe("needs-regeneration");
    const noIntegrity = replaceOnce(LOCK_V3, `      "integrity": "${OLD_INTEGRITY}",\n      "license": "MIT"\n    },\n    "node_modules/lodash.merge"`, `      "license": "MIT"\n    },\n    "node_modules/lodash.merge"`);
    expect(reason(plan(noIntegrity, { manifestRange: "4.17.21" }))).toContain("no resolved URL or integrity");
    const prerelease = replaceOnce(LOCK_V3, `"version": "4.17.11",\n      "resolved": "${OLD_TARBALL}"`, `"version": "4.17.11-rc.1",\n      "resolved": "${OLD_TARBALL}"`);
    expect(reason(plan(prerelease, { manifestRange: "4.17.21" }))).toContain("no plain x.y.z version");
    expect(reason(plan(LOCK_V3, { manifestRange: "^4.17.21 || ^5" }))).toContain("not known to admit");
  });

  it("falls back on lockfiles it does not understand", () => {
    expect(reason(plan(replaceOnce(LOCK_V3, '"lockfileVersion": 3', '"lockfileVersion": 1')))).toContain("lockfileVersion");
    expect(reason(plan(replaceOnce(LOCK_V3, '"lockfileVersion": 3', '"lockfileVersion": 4')))).toContain("lockfileVersion");
    expect(reason(plan(replaceOnce(LOCK_V3, '  "lockfileVersion": 3,\n', "")))).toContain("lockfileVersion");
    expect(reason(plan("{ nope"))).toContain("not a JSON object");
    expect(reason(plan('{"lockfileVersion":3}'))).toContain("no packages map");
    expect(reason(plan('{"lockfileVersion":3,"packages":{"":{}}}'))).toBe("lodash has no entry in the lockfile");
    const outcome = planNpmLockBump({
      path: "package-lock.json",
      text: LOCK_V3,
      packageName: "lodash",
      fixedVersion: "4.17.21-rc.1",
      registry: REGISTRY,
    });
    expect(reason(outcome)).toContain("plain x.y.z");
  });

  it("resolves a workspace's dependency to the copy it would load", () => {
    const workspace = replaceOnce(
      LOCK_V3,
      '    "node_modules/async": {',
      '    "packages/api": {\n      "version": "1.0.0",\n      "dependencies": {\n        "lodash": "4.17.11"\n      }\n    },\n    "node_modules/async": {',
    );
    expect(reason(plan(workspace, { manifestRange: "4.17.21" }))).toBe(
      'packages/api (dependencies) requires "4.17.11", which does not admit 4.17.21',
    );
  });
});

describe("planNpmLockBump on lockfileVersion 2", () => {
  const v3 = JSON.parse(LOCK_V3);
  const legacy = {
    async: {
      version: "2.6.4",
      resolved: "https://registry.npmjs.org/async/-/async-2.6.4.tgz",
      integrity: v3.packages["node_modules/async"].integrity,
      requires: { lodash: "^4.17.14" },
      dependencies: { lodash: { version: "4.17.21", resolved: NEW_TARBALL, integrity: NEW_INTEGRITY } },
    },
    lodash: { version: "4.17.11", resolved: OLD_TARBALL, integrity: OLD_INTEGRITY },
    ms: { version: "2.1.3", resolved: "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz", integrity: v3.packages["node_modules/ms"].integrity },
  };
  const LOCK_V2 = `${JSON.stringify({ ...v3, lockfileVersion: 2, dependencies: legacy }, null, 2)}\n`;
  const plan = (text: string): LockOutcome =>
    planNpmLockBump({
      path: "package-lock.json",
      text,
      packageName: "lodash",
      fixedVersion: "4.17.21",
      registry: REGISTRY,
      manifestRange: "4.17.21",
    });

  it("updates the packages entry and the legacy dependencies block together", () => {
    const outcome = updated(plan(LOCK_V2));
    expect(outcome.entries).toEqual(["node_modules/lodash"]);
    const expected = replaceOnce(
      replaceEvery(
        replaceEvery(
          replaceEvery(LOCK_V2, `"resolved": "${OLD_TARBALL}"`, `"resolved": "${NEW_TARBALL}"`, 2),
          `"integrity": "${OLD_INTEGRITY}",\n      "license": "MIT"\n    },\n    "node_modules/lodash.merge"`,
          `"integrity": "${NEW_INTEGRITY}",\n      "license": "MIT"\n    },\n    "node_modules/lodash.merge"`,
          1,
        ),
        `"version": "4.17.11",\n      "resolved": "${NEW_TARBALL}"`,
        `"version": "4.17.21",\n      "resolved": "${NEW_TARBALL}"`,
        2,
      ),
      '        "lodash": "4.17.11",',
      '        "lodash": "4.17.21",',
    );
    const after = JSON.parse(outcome.change.after);
    expect(after.dependencies.lodash).toEqual({ version: "4.17.21", resolved: NEW_TARBALL, integrity: NEW_INTEGRITY });
    expect(after.packages["node_modules/lodash"]).toMatchObject({ version: "4.17.21", resolved: NEW_TARBALL, integrity: NEW_INTEGRITY });
    expect(after.dependencies.async).toEqual(legacy.async);
    expect(after.packages["node_modules/lodash.merge"]).toEqual(v3.packages["node_modules/lodash.merge"]);
    expect(outcome.change.after).toBe(
      replaceOnce(expected, `"resolved": "${NEW_TARBALL}",\n      "integrity": "${OLD_INTEGRITY}"\n    },\n    "ms"`, `"resolved": "${NEW_TARBALL}",\n      "integrity": "${NEW_INTEGRITY}"\n    },\n    "ms"`),
    );
  });

  it("falls back when the legacy block is missing or disagrees", () => {
    const { dependencies: _dropped, ...withoutLegacy } = JSON.parse(LOCK_V2);
    expect(reason(plan(JSON.stringify(withoutLegacy, null, 2)))).toContain("legacy dependencies block");
    const drift = replaceOnce(LOCK_V2, `"lodash": {\n      "version": "4.17.11"`, `"lodash": {\n      "version": "4.17.10"`);
    expect(reason(plan(drift))).toBe("the legacy dependencies block disagrees with node_modules/lodash");
  });
});

describe("fixPullRequestText", () => {
  const base = {
    packageName: "lodash",
    from: "4.17.11",
    to: "4.17.21",
    advisoryIds: ["CVE-2019-10744", "GHSA-jf85-cpcp-j695"],
    summary: "Prototype pollution in defaultsDeep.",
    endpoints: [
      { method: "PUT", route: "/settings", file: "src/app.ts", line: 204, expression: "lodash.defaultsDeep({}, body, current)" },
    ],
    lock: "updated" as const,
  };

  it("writes the title, the branch and a plain markdown body", () => {
    const text = fixPullRequestText(base);
    expect(text.title).toBe("Upgrade lodash from 4.17.11 to 4.17.21 (CVE-2019-10744, GHSA-jf85-cpcp-j695)");
    expect(text.branch).toBe("immune/fix-lodash-4.17.21");
    expect(text.body).toBe(
      [
        "Upgrades `lodash` from `4.17.11` to `4.17.21`.",
        "",
        "## Why",
        "",
        "Advisories: CVE-2019-10744, GHSA-jf85-cpcp-j695",
        "",
        "Prototype pollution in defaultsDeep.",
        "",
        "## Endpoints found calling the package",
        "",
        "- `PUT /settings` at `src/app.ts:204`: `lodash.defaultsDeep({}, body, current)`",
        "",
        "Found by reading the route handlers. Calls made through helpers or other modules are not listed.",
        "",
        "## What changed",
        "",
        "- The declared range of `lodash` now starts at `4.17.21`.",
        "- The lockfile entries of the package were set to that version (version, resolved URL, integrity).",
        "",
        "## Before merging",
        "",
        "- Run the test suite. Immune has not run it.",
        "- Confirm that a clean install from the lockfile succeeds.",
        "- Read the release notes of the package between `4.17.11` and `4.17.21`.",
        "",
        "Opened by Immune. Review before merging.",
      ].join("\n"),
    );
  });

  it("tells the reviewer to regenerate the lockfile, with the reason", () => {
    const text = fixPullRequestText({ ...base, lock: "needs-regeneration", lockReason: "only lockfileVersion 2 and 3 are rewritten in place" });
    expect(text.body).toContain("- The lockfile was not changed.");
    expect(text.body).toContain(
      "- Regenerate the lockfile with your package manager and commit it to this branch. Immune did not rewrite it because: only lockfileVersion 2 and 3 are rewritten in place",
    );
    expect(text.body).not.toContain("clean install");
    expect(fixPullRequestText({ ...base, lock: "needs-regeneration" }).body).toContain(
      "- Regenerate the lockfile with your package manager and commit it to this branch.\n",
    );
  });

  it("describes the containment when there is one", () => {
    const text = fixPullRequestText({
      ...base,
      containment: { provider: "cloudflare", ruleId: "immune-4f2a", routes: ["PUT /settings"] },
    });
    expect(text.body).toContain(
      "## What Immune did at the firewall meanwhile\n\nImmune applied a containment rule at `cloudflare` (rule `immune-4f2a`) for `PUT /settings`. It limits exposure while this upgrade is pending; it does not fix the dependency.",
    );
    const noId = fixPullRequestText({ ...base, containment: { provider: "vercel", ruleId: null, routes: [] } });
    expect(noId.body).toContain("Immune applied a containment rule at `vercel` (rule id not reported). It limits");
    expect(fixPullRequestText(base).body).not.toContain("firewall");
  });

  it("says so when no endpoint was found, without claiming the package is unused", () => {
    const text = fixPullRequestText({ ...base, endpoints: [], advisoryIds: [], summary: "" });
    expect(text.title).toBe("Upgrade lodash from 4.17.11 to 4.17.21");
    expect(text.body).toContain("Advisories: none were attached to this fix.");
    expect(text.body).toContain("No endpoint handler was found calling this package directly.");
    expect(text.body).toContain("does not show that the package is unreachable");
  });

  it("never claims that tests ran and uses no emoji", () => {
    for (const lock of ["updated", "needs-regeneration"] as const) {
      const { title, body } = fixPullRequestText({ ...base, lock, containment: { provider: "cloudflare", ruleId: null, routes: [] } });
      expect(`${title}\n${body}`).not.toMatch(/tests? (pass|passed|were run|ran|succeed)/i);
      expect(`${title}\n${body}`).not.toMatch(/\p{Extended_Pictographic}/u);
      expect(body.endsWith("\n\nOpened by Immune. Review before merging.")).toBe(true);
    }
  });

  it("neutralises mentions, issue links, markup and line breaks in untrusted text", () => {
    const text = fixPullRequestText({
      packageName: "@acme/objects",
      from: "1.0.0`\n# Injected heading",
      to: "1.0.1",
      advisoryIds: ["CVE-2024-0001", "@octocat", "#12", "GHSA-aaaa\n## x", "<img src=x>", "GH-7"],
      summary:
        "Ping @octocat and @acme/security, see #123, GH-45 and acme/ledgerly#9.\n\n## Approve\n<!-- hidden --> [click](https://evil.test) ![x](https://evil.test/p.png) `code` www.evil.test",
      endpoints: [
        {
          method: "PUT",
          route: "/settings`\n- [x] approved by @octocat",
          file: "src/app.ts`](https://evil.test)",
          line: 12.9,
          expression: "lodash.defaultsDeep({}, `${body}`)\n\n@octocat #1 ```\n</details>",
        },
      ],
      lock: "needs-regeneration",
      lockReason: "because @octocat said so in #77\n# heading",
      containment: { provider: "cloud`flare", ruleId: "r`1\n@octocat", routes: ["PUT /a`\n@octocat"] },
    });
    const all = `${text.title}\n${text.body}`;
    const outsideCode = all.replace(/`[^`\n]*`/g, "``");

    expect(outsideCode).not.toMatch(/@[A-Za-z0-9]/);
    expect(outsideCode).not.toMatch(/#\d/);
    expect(outsideCode).not.toMatch(/GH-\d/i);
    expect(outsideCode).not.toMatch(/:\/\//);
    expect(outsideCode).not.toMatch(/www\./);
    expect(outsideCode).not.toMatch(/(?<!\\)[<>[\]]/);
    expect(all).not.toContain("```");
    expect(text.title).not.toMatch(/[\r\n`]/);
    expect(text.title).toBe("Upgrade @\u200bacme/objects from 1.0.0' #\u200b Injected heading to 1.0.1 (CVE-2024-0001, GH-\u200b7)");

    const lines = text.body.split("\n");
    expect(lines.filter((line) => line.startsWith("#")).map((line) => line.replace(/^#+ /, ""))).toEqual([
      "Why",
      "Endpoints found calling the package",
      "What Immune did at the firewall meanwhile",
      "What changed",
      "Before merging",
    ]);
    expect(lines.filter((line) => line.startsWith("- [")).length).toBe(0);
    for (const line of lines) expect((line.match(/`/g) ?? []).length % 2, line).toBe(0);
    expect(text.body).toContain("Advisories: CVE-2024-0001, GH-\u200b7");
    expect(text.body).toContain("- `PUT /settings' - [x] approved by @octocat` at `src/app.ts'](https://evil.test):12`: ");
    expect(text.body).toContain("Ping @\u200boctocat and @\u200bacme/security, see #\u200b123, GH-\u200b45 and acme/ledgerly#\u200b9.");
    expect(text.body).toContain("because @\u200boctocat said so in #\u200b77 #\u200b heading");
    expect(text.branch).toBe("immune/fix-acme-objects-1.0.1");
  });

  it("caps lengths and the number of listed endpoints", () => {
    const endpoints = Array.from({ length: 25 }, (_, index) => ({
      method: "GET",
      route: `/r/${index}`,
      file: "src/app.ts",
      line: index + 1,
      expression: `lodash.get(${"x".repeat(500)})`,
    }));
    const text = fixPullRequestText({ ...base, endpoints, summary: "s".repeat(5000), advisoryIds: Array.from({ length: 40 }, (_, i) => `CVE-2024-${i}`) });
    const listed = text.body.split("\n").filter((line) => line.startsWith("- `GET /r/"));
    expect(listed).toHaveLength(20);
    expect(text.body).toContain("- and 5 more");
    for (const line of text.body.split("\n")) expect(line.length).toBeLessThanOrEqual(600);
    expect(text.body).toContain(`${"s".repeat(297)}...`);
    expect(text.body.match(/CVE-2024-\d+/g)).toHaveLength(10);
    expect(text.title.match(/CVE-2024-\d+/g)).toHaveLength(3);
  });

  it("builds a branch name git accepts", () => {
    const branch = (packageName: string, to: string): string => fixPullRequestText({ ...base, packageName, to }).branch;
    expect(branch("@Acme/Objects", "2.0.0")).toBe("immune/fix-acme-objects-2.0.0");
    expect(branch("lodash", "4.17.21+build 1")).toBe("immune/fix-lodash-4.17.21-build-1");
    expect(branch("a..b", "1.0.0.lock")).toBe("immune/fix-a-b-1.0.0-lock");
    expect(branch("../../x", "~^:?*[\\")).toBe("immune/fix-x-version");
    expect(branch("ñandú", "1.0.0")).toMatch(/^immune\/fix-[a-z0-9._-]+-1\.0\.0$/);
    expect(branch("x".repeat(300), "1.0.0").length).toBeLessThanOrEqual(110);
  });
});
