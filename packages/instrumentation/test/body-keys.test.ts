import { expect, it } from "vitest";
import { collectKeys, parseBodyKeys } from "../src/index";

it("collects key names at every depth, through arrays, and after a BOM", () => {
  const nested = Buffer.from('\ufeff{"a":[{"b":{"constructor":{"prototype":{"x":1}}}}],"__proto__":{"y":1}}');
  expect(parseBodyKeys(nested)?.sort()).toEqual(["__proto__", "a", "b", "constructor", "prototype", "x", "y"]);
});

it("reports unparsable or over-cap bodies as uninspected instead of empty", () => {
  expect(parseBodyKeys(Buffer.from("{not json"))).toBeUndefined();
  let deep: unknown = {};
  for (let i = 0; i < 40; i++) deep = { k: deep };
  expect(collectKeys(deep)).toBeUndefined();
  expect(collectKeys(Object.fromEntries(Array.from({ length: 10_001 }, (_, i) => [`k${i}`, 1])))).toBeUndefined();
  expect(collectKeys("scalar")).toEqual([]);
});
