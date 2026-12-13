import { describe, expect, it } from "vitest";
import { normalizeRoute } from "../src/index";

describe("normalizeRoute", () => {
  it("keeps ordinary routes and parameter ids unchanged", () => {
    expect(normalizeRoute("/api/products/42")).toBe("/api/products/:id");
    expect(normalizeRoute("/rest/user/login")).toBe("/rest/user/login");
    expect(normalizeRoute("/a/b?q=1")).toBe("/a/b");
    expect(normalizeRoute("/")).toBe("/");
  });

  it("collapses dot segments", () => {
    expect(normalizeRoute("/a/./b")).toBe("/a/b");
    expect(normalizeRoute("/a/b/../c")).toBe("/a/c");
  });

  it("clamps traversal at the root instead of rewriting the path", () => {
    expect(normalizeRoute("/../../../../etc/passwd")).toBe("/etc/passwd");
    expect(normalizeRoute("/..")).toBe("/");
    expect(normalizeRoute("/../..//x")).toBe("/x");
    expect(normalizeRoute("/a/..")).toBe("/");
  });

  it("collapses interior duplicate slashes and keeps a trailing slash", () => {
    expect(normalizeRoute("/a//b")).toBe("/a/b");
    expect(normalizeRoute("/a/b/")).toBe("/a/b/");
  });

  it("decodes encoded traversal before collapsing so exact-match rules cannot be dodged", () => {
    expect(normalizeRoute("/ftp/%2e%2e%2fetc/passwd")).toBe("/etc/passwd");
    expect(normalizeRoute("/..%2f..%2fetc/passwd")).toBe("/etc/passwd");
    expect(normalizeRoute("/static/%2e/config.yml")).toBe("/static/config.yml");
  });

  it("does not decode unrelated escape sequences", () => {
    expect(normalizeRoute("/search/%20query%252f")).toBe("/search/%20query%252f");
  });
});
