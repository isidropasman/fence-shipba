import { describe, expect, it } from "vitest";
import type { Endpoint } from "../src/contract";
import { scanSources } from "../src/index";
import { type PackageUsage, endpointsUsingPackage } from "../src/usage";

function analyse(
  sources: Record<string, string>,
  packageName: string,
  members?: readonly string[],
): { endpoints: Endpoint[]; usages: PackageUsage[] } {
  const entries = Object.entries(sources);
  const { endpoints } = scanSources(entries.map(([file, text]) => ({ file, text })));
  const usages = endpointsUsingPackage({ files: new Map(entries), endpoints, packageName, members });
  return { endpoints, usages };
}

const signature = (usage: PackageUsage): string => `${usage.endpoint.method} ${usage.endpoint.route}`;

const LEDGER = `import express from "express";
import lodash from "lodash";

const app = express();
app.use(express.json());

const authenticate = (req, res, next) => next();

app.get("/settings", authenticate, (_req, res) => {
  res.json({});
});

app.put("/settings", authenticate, (req, res) => {
  const body = req.body ?? {};
  const merged = lodash.defaultsDeep({}, body, { theme: "light" });
  res.json(merged);
});

app.get("/invoices", authenticate, (_req, res) => {
  res.json([]);
});
`;

describe("the demo application shape", () => {
  const { endpoints, usages } = analyse({ "src/app.ts": LEDGER }, "lodash");

  it("reports only the route whose handler calls the package", () => {
    expect(endpoints.map((endpoint) => `${endpoint.method} ${endpoint.route}`)).toEqual([
      "GET /invoices",
      "GET /settings",
      "PUT /settings",
    ]);
    expect(usages.map(signature)).toEqual(["PUT /settings"]);
  });

  it("gives the 1-based line and the source text of the call", () => {
    const [usage] = usages;
    expect(usage?.endpoint.source).toEqual({ file: "src/app.ts", line: 13 });
    expect(usage).toMatchObject({
      file: "src/app.ts",
      line: 15,
      member: "defaultsDeep",
      expression: 'lodash.defaultsDeep({}, body, { theme: "light" })',
    });
    expect(LEDGER.split("\n")[14]).toContain("lodash.defaultsDeep(");
  });

  it("does not confuse a package with another whose name starts the same", () => {
    expect(analyse({ "src/app.ts": LEDGER.replace('"lodash"', '"lodash-es"') }, "lodash").usages).toEqual([]);
    expect(analyse({ "src/app.ts": LEDGER }, "lod").usages).toEqual([]);
  });
});

describe("import forms", () => {
  const app = (importLine: string, call: string, file = "src/app.ts"): Record<string, string> => ({
    [file]: `${importLine}
const express = require("express");
const app = express();
app.post("/merge", (req, res) => {
  res.json(${call});
});
app.get("/health", (_req, res) => res.json({ ok: true }));
`,
  });

  const cases: { name: string; importLine: string; call: string; expression: string; file?: string }[] = [
    {
      name: "default import",
      importLine: 'import lodash from "lodash";',
      call: "lodash.defaultsDeep({}, req.body)",
      expression: "lodash.defaultsDeep({}, req.body)",
    },
    {
      name: "namespace import",
      importLine: 'import * as _ from "lodash";',
      call: "_.defaultsDeep({}, req.body)",
      expression: "_.defaultsDeep({}, req.body)",
    },
    {
      name: "named import",
      importLine: 'import { defaultsDeep } from "lodash";',
      call: "defaultsDeep({}, req.body)",
      expression: "defaultsDeep({}, req.body)",
    },
    {
      name: "named import with alias",
      importLine: 'import { defaultsDeep as deep } from "lodash";',
      call: "deep({}, req.body)",
      expression: "deep({}, req.body)",
    },
    {
      name: "subpath default import",
      importLine: 'import defaultsDeep from "lodash/defaultsDeep";',
      call: "defaultsDeep({}, req.body)",
      expression: "defaultsDeep({}, req.body)",
    },
    {
      name: "require",
      importLine: 'const _ = require("lodash");',
      call: "_.defaultsDeep({}, req.body)",
      expression: "_.defaultsDeep({}, req.body)",
      file: "src/app.cjs",
    },
    {
      name: "destructured require",
      importLine: 'const { defaultsDeep } = require("lodash");',
      call: "defaultsDeep({}, req.body)",
      expression: "defaultsDeep({}, req.body)",
      file: "src/app.js",
    },
    {
      name: "subpath require in an .mjs file",
      importLine: 'const deep = require("lodash/defaultsDeep.js");',
      call: "deep({}, req.body)",
      expression: "deep({}, req.body)",
      file: "src/app.mjs",
    },
    {
      name: "tsx file",
      importLine: 'import lodash from "lodash";',
      call: "lodash.defaultsDeep({}, req.body)",
      expression: "lodash.defaultsDeep({}, req.body)",
      file: "src/app.tsx",
    },
  ];

  for (const testCase of cases) {
    it(testCase.name, () => {
      const file = testCase.file ?? "src/app.ts";
      const { usages } = analyse(app(testCase.importLine, testCase.call, file), "lodash");
      expect(usages.map(signature)).toEqual(["POST /merge"]);
      expect(usages[0]).toMatchObject({ file, line: 5, member: "defaultsDeep", expression: testCase.expression });
    });
  }

  it("matches a scoped package exactly, including its subpaths", () => {
    const sources = app('import { merge } from "@acme/objects/deep";', "merge({}, req.body)");
    expect(analyse(sources, "@acme/objects").usages.map(signature)).toEqual(["POST /merge"]);
    expect(analyse(sources, "@acme/obj").usages).toEqual([]);
    expect(analyse(sources, "objects").usages).toEqual([]);
  });

  it("reports member null when the binding is used without a readable member", () => {
    const { usages } = analyse(app('import lodash from "lodash";', "lodash(req.body).value()"), "lodash");
    expect(usages[0]).toMatchObject({ member: null, expression: "lodash(req.body)" });
  });

  it("truncates long expressions to 200 characters", () => {
    const long = `lodash.defaultsDeep({}, req.body, ${JSON.stringify("x".repeat(400))})`;
    const { usages } = analyse(app('import lodash from "lodash";', long), "lodash");
    expect(usages[0]?.expression).toHaveLength(200);
    expect(long.startsWith(usages[0]?.expression ?? "?")).toBe(true);
  });
});

describe("members filter", () => {
  const source = `import express from "express";
import _ from "lodash";
import pick from "lodash/pick";
import { template, defaultsDeep as deep } from "lodash";
const app = express();
app.get("/a", (req, res) => res.json(_.pick(req.query, ["a"])));
app.get("/b", (req, res) => res.json(pick(req.query, ["b"])));
app.get("/c", (req, res) => res.send(template(req.query.t)({})));
app.post("/d", (req, res) => res.json(deep({}, req.body)));
app.post("/e", (req, res) => {
  const safe = _.pick(req.body, ["x"]);
  res.json(_.defaultsDeep({}, safe));
});
app.post("/f", (req, res) => res.json(_(req.body).defaultsDeep({}).value()));
`;

  it("without members every reference counts", () => {
    expect(analyse({ "app.ts": source }, "lodash").usages.map(signature)).toEqual([
      "GET /a",
      "GET /b",
      "GET /c",
      "POST /d",
      "POST /e",
      "POST /f",
    ]);
  });

  it("with members only those exported members count, past earlier references to other members", () => {
    const { usages } = analyse({ "app.ts": source }, "lodash", ["defaultsDeep"]);
    expect(usages.map(signature)).toEqual(["POST /d", "POST /e"]);
    expect(usages[1]).toMatchObject({ line: 12, member: "defaultsDeep", expression: "_.defaultsDeep({}, safe)" });
    expect(analyse({ "app.ts": source }, "lodash", ["pick", "template"]).usages.map(signature)).toEqual([
      "GET /a",
      "GET /b",
      "GET /c",
      "POST /e",
    ]);
  });
});

describe("handlers", () => {
  const source = `import express from "express";
import lodash from "lodash";
import { imported } from "./handlers";
import { deepHelper } from "./helpers";

const app = express();

function saveSettings(req, res) {
  res.json(lodash.defaultsDeep({}, req.body));
}

const savePrefs = async (req, res) => {
  res.json(lodash.merge({}, req.body));
};

function viaHelper(req, res) {
  res.json(deepHelper(req.body));
}

const audit = (req, _res, next) => {
  lodash.noop(req);
  next();
};

app.put("/settings", saveSettings);
app.put("/prefs", [audit], savePrefs);
app.put("/imported", imported);
app.put("/helper", viaHelper);
app.get("/plain", (_req, res) => res.json({}));
app
  .route("/chained")
  .get((_req, res) => res.json({}))
  .post((req, res) => res.json(lodash.defaultsDeep({}, req.body)));
`;
  const helpers = `import lodash from "lodash";
export const deepHelper = (value) => lodash.defaultsDeep({}, value);
`;
  const handlers = `import lodash from "lodash";
export const imported = (req, res) => res.json(lodash.defaultsDeep({}, req.body));
`;
  const { endpoints, usages } = analyse(
    { "src/app.js": source, "src/helpers.js": helpers, "src/handlers.js": handlers },
    "lodash",
  );

  it("follows a named handler declared in the same file, one level", () => {
    expect(endpoints.map((endpoint) => `${endpoint.method} ${endpoint.route}`)).toEqual([
      "GET /chained",
      "POST /chained",
      "PUT /helper",
      "PUT /imported",
      "GET /plain",
      "PUT /prefs",
      "PUT /settings",
    ]);
    expect(usages.map(signature)).toEqual(["POST /chained", "PUT /prefs", "PUT /settings"]);
    expect(usages.find((usage) => signature(usage) === "PUT /settings")).toMatchObject({
      line: 9,
      expression: "lodash.defaultsDeep({}, req.body)",
    });
  });

  it("reports the first matching handler in argument order", () => {
    expect(usages.find((usage) => signature(usage) === "PUT /prefs")).toMatchObject({
      line: 21,
      member: "noop",
      expression: "lodash.noop(req)",
    });
  });

  it("reads the registration of a chained route from the line of its method", () => {
    expect(usages.find((usage) => signature(usage) === "POST /chained")).toMatchObject({ line: 33 });
  });

  it("does not follow imported handlers or helper calls", () => {
    expect(usages.map(signature)).not.toContain("PUT /imported");
    expect(usages.map(signature)).not.toContain("PUT /helper");
  });

  it("keeps the order of the endpoints it was given", () => {
    const reversed = [...endpoints].reverse();
    const files = new Map([["src/app.js", source]]);
    expect(endpointsUsingPackage({ files, endpoints: reversed, packageName: "lodash" }).map(signature)).toEqual([
      "PUT /settings",
      "PUT /prefs",
      "POST /chained",
    ]);
  });
});

describe("shadowing and non-references", () => {
  const source = `import express from "express";
import lodash from "lodash";
import type { LoDashStatic } from "lodash";
const app = express();
app.post("/param", (req, res, lodash) => res.json(lodash.defaultsDeep({}, req.body)));
app.post("/local", (req, res) => {
  const lodash = { defaultsDeep: (a: unknown, b: unknown) => b };
  res.json(lodash.defaultsDeep({}, req.body));
});
app.post("/loop", (req, res) => {
  for (const lodash of req.body.items) res.write(lodash.defaultsDeep);
  res.end();
});
app.post("/catch", (req, res) => {
  try {
    res.json(JSON.parse(req.body));
  } catch (lodash) {
    res.json(lodash.defaultsDeep);
  }
});
app.post("/property", (req, res) => res.json({ lodash: req.body.lodash, x: req.lodash.defaultsDeep }));
app.post("/type", (req, res) => {
  const value = req.body as LoDashStatic;
  res.json(value);
});
app.post("/inner-scope", (req, res) => {
  {
    const lodash = req.body;
    res.write(lodash.defaultsDeep);
  }
  res.json(lodash.defaultsDeep({}, req.body));
});
app.post("/real", (req, res) => res.json(lodash.defaultsDeep({}, req.body)));
`;

  it("ignores parameters, locals, loop and catch bindings, property names and types", () => {
    const { endpoints, usages } = analyse({ "src/app.ts": source }, "lodash");
    expect(endpoints).toHaveLength(8);
    expect(usages.map(signature)).toEqual(["POST /inner-scope", "POST /real"]);
    expect(usages[0]).toMatchObject({ line: 31 });
  });
});

describe("inputs that cannot be analysed", () => {
  const endpoint: Endpoint = {
    method: "PUT",
    route: "/settings",
    source: { file: "src/app.ts", line: 13 },
    framework: "express",
    bodyKinds: ["json"],
    auth: "unknown",
    confidence: "high",
  };

  it("skips an endpoint whose file is not in the map", () => {
    expect(endpointsUsingPackage({ files: new Map(), endpoints: [endpoint], packageName: "lodash" })).toEqual([]);
    const other = { ...endpoint, source: { file: "src/other.ts", line: 13 } };
    const files = new Map([["src/app.ts", LEDGER]]);
    expect(
      endpointsUsingPackage({ files, endpoints: [other, endpoint], packageName: "lodash" }).map(signature),
    ).toEqual(["PUT /settings"]);
  });

  it("skips a file that does not parse", () => {
    const broken = LEDGER.replace("const app = express();", "const app = express(;;{");
    expect(broken).not.toBe(LEDGER);
    const files = new Map([["src/app.ts", broken]]);
    expect(endpointsUsingPackage({ files, endpoints: [endpoint], packageName: "lodash" })).toEqual([]);
  });

  it("skips an endpoint whose line does not hold its registration", () => {
    const files = new Map([["src/app.ts", LEDGER]]);
    const moved = { ...endpoint, source: { file: "src/app.ts", line: 14 } };
    const wrongMethod: Endpoint = { ...endpoint, method: "POST" };
    expect(endpointsUsingPackage({ files, endpoints: [moved, wrongMethod], packageName: "lodash" })).toEqual([]);
  });
});
