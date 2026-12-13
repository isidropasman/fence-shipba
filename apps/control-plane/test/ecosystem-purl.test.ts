import { expect, it } from "vitest";
import { ecosystemFromPurl } from "../src/routes/apps";

it("derives the lowercase OSV-adjacent ecosystem from a CycloneDX purl", () => {
  expect(ecosystemFromPurl("pkg:nuget/Castle.Core/13.0.2.5")).toBe("nuget");
  expect(ecosystemFromPurl("pkg:composer/jet-appointment@2.5.3")).toBe("composer");
  expect(ecosystemFromPurl("pkg:golang/github.com/x/y@v1.2.3")).toBe("golang");
  expect(ecosystemFromPurl("pkg:npm/lodash@4.17.11")).toBe("npm");
});

it("falls back to npm and survives hostile shapes", () => {
  expect(ecosystemFromPurl(undefined)).toBe("npm");
  expect(ecosystemFromPurl("not-a-purl")).toBe("npm");
  expect(ecosystemFromPurl("pkg:")).toBe("npm");
  // No unbounded growth: the ecosystem slug is clamped.
  expect(ecosystemFromPurl(`pkg:${"x".repeat(5000)}/y`)).toHaveLength(40);
});
