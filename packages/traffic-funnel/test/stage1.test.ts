import { describe, expect, it } from "vitest";
import { DEFAULT_BAN_CONFIG, activeBans, bannedUntil, createBanState, recordFailure } from "../src/ban";
import { MAX_INSPECTED_LENGTH, canonicalPath, canonicalText, percentDecode } from "../src/canonical";
import { STATIC_SIGNATURES, matchSignatures } from "../src/signatures";
import { CHROME, T0 } from "./fixtures";

function idFor(path: string, query?: string, userAgent: string = CHROME): string | undefined {
  return matchSignatures({ path, query, userAgent })?.id;
}

describe("canonical forms", () => {
  it("decodes twice and leaves malformed escapes alone", () => {
    expect(percentDecode("%2e%2E%2f")).toBe("../");
    expect(percentDecode("100%")).toBe("100%");
    expect(percentDecode("%zz%4")).toBe("%zz%4");
    expect(canonicalPath("/a/%252e%252e/%252e%252e/etc/passwd")).toBe("/a/../../etc/passwd");
    expect(canonicalPath("/A\\..\\b//c")).toBe("/a/../b/c");
  });

  it("collapses spacing, plus signs and empty comments in free text", () => {
    expect(canonicalText("q=%27+OR+1+%3D+1--")).toBe("q=' or 1=1--");
    expect(canonicalText("q=1'/**/UNION/**/SELECT\t\n1")).toBe("q=1' union select 1");
  });

  it("cuts the input before doing any work", () => {
    expect(canonicalText("a".repeat(MAX_INSPECTED_LENGTH * 4)).length).toBe(MAX_INSPECTED_LENGTH);
  });
});

describe("static signatures", () => {
  it("has unique ids and lowercase needles", () => {
    const ids = STATIC_SIGNATURES.map((signature) => signature.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const signature of STATIC_SIGNATURES) {
      const needles =
        signature.match.kind === "contains"
          ? signature.match.needles
          : signature.match.kind === "phrase"
            ? signature.match.phrases
            : signature.match.kind === "suffix"
              ? signature.match.suffixes
              : [...signature.match.equals, ...signature.match.startsWith];
      for (const needle of needles) expect(needle).toBe(needle.toLowerCase());
    }
  });

  it.each([
    ["/static/../../etc/passwd", undefined, "traversal.dot-dot"],
    ["/static/%2e%2e%2f%2e%2e%2fsecret", undefined, "traversal.dot-dot"],
    ["/static/%252e%252e%252fsecret", undefined, "traversal.dot-dot"],
    ["/static/..\\..\\secret", undefined, "traversal.dot-dot"],
    ["/files/..", undefined, "traversal.dot-dot-segment"],
    ["/download", "file=/etc/passwd", "traversal.system-file"],
    ["/static/%c0%ae%c0%ae/secret", undefined, "evasion.overlong-utf8"],
    ["/ftp/package.json.bak%2500.md", undefined, "null-byte"],
    ["/ftp/notes%00.md", undefined, "null-byte"],
    ["/.env", undefined, "probe.dotfile"],
    ["/app/.env.production", undefined, "probe.dotfile"],
    ["/.git/config", undefined, "probe.dotfile"],
    ["/WP-LOGIN.php", undefined, "probe.foreign-stack"],
    ["/blog/wp-admin/install.php", undefined, "probe.foreign-stack"],
    ["/dump.sql", undefined, "probe.backup-file"],
    ["/search", "q=%27%20OR%201%3D1--", "sqli.tautology"],
    ["/search", "q=x'))+UNION+SELECT+email,password+FROM+users--", "sqli.union-select"],
    ["/search", "q=x%27))--", "sqli.comment-terminator"],
    ["/search", "q=1%27%3B%20DROP%20TABLE%20users", "sqli.stacked-query"],
    ["/search", "id=1%20AND%20SLEEP(5)", "sqli.time-based"],
    ["/search", "id=1'UNION/**/SELECT(1)", "sqli.union-select"],
    ["/search", "q=<script>alert(1)</script>", "xss.script-markup"],
    ["/search", "q=%3Ciframe%20src%3D%22javascript:alert(1)%22%3E", "xss.script-markup"],
    ["/search", "q=<img src=x onerror = alert(1)>", "xss.event-handler"],
  ])("flags %s ?%s as %s", (path, query, expected) => {
    expect(idFor(path, query)).toBe(expected);
  });

  it("flags scanner user agents", () => {
    expect(idFor("/", undefined, "sqlmap/1.8.4#stable (https://sqlmap.org)")).toBe("scanner.user-agent");
    expect(idFor("/", undefined, "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None)")).toBe("scanner.user-agent");
  });

  it("reads a query string left inside the path", () => {
    expect(idFor("/search?q=1' union select 1")).toBe("sqli.union-select");
  });

  it.each([
    ["/", undefined],
    ["/products/42", "sort=price&order=desc"],
    ["/search", "q=men%27s+shoes"],
    ["/search", "q=rock+%26+roll+or+jazz"],
    ["/search", "q=reunion+selection+2024"],
    ["/search", "q=50%25+off"],
    ["/search", "q=how+to+fall+asleep(fast)"],
    ["/blog/select-the-best-union-rep", undefined],
    ["/.well-known/security.txt", undefined],
    ["/docs/environment", undefined],
    ["/assets/app.3f9a.js", undefined],
    ["/files/report..final.pdf", undefined],
  ])("does not flag ordinary request %s ?%s", (path, query) => {
    expect(idFor(path, query)).toBeUndefined();
  });

  it("stays fast on hostile input because only a bounded prefix is inspected", () => {
    const hostile = `${"%25".repeat(50_000)}${"' ".repeat(50_000)}${"<".repeat(50_000)}`;
    const startedAt = performance.now();
    for (let i = 0; i < 200; i++)
      matchSignatures({ path: `/${hostile}`, query: hostile, userAgent: hostile });
    expect(performance.now() - startedAt).toBeLessThan(2000);
  });
});

describe("ban counter", () => {
  const config = { ...DEFAULT_BAN_CONFIG, maxFailures: 3, windowMs: 10_000, banMs: 60_000 };

  it("bans on the Nth failure inside the window and expires", () => {
    const state = createBanState();
    expect(recordFailure(state, "1.1.1.1", T0, config)).toBeUndefined();
    expect(recordFailure(state, "1.1.1.1", T0 + 1000, config)).toBeUndefined();
    expect(recordFailure(state, "1.1.1.1", T0 + 2000, config)).toBe(T0 + 62_000);
    expect(bannedUntil(state, "1.1.1.1", T0 + 30_000)).toBe(T0 + 62_000);
    expect(activeBans(state, T0 + 30_000)).toEqual([{ ip: "1.1.1.1", until: T0 + 62_000 }]);
    expect(bannedUntil(state, "1.1.1.1", T0 + 62_000)).toBeUndefined();
    expect(state.bans.size).toBe(0);
  });

  it("does not ban when the failures are spread wider than the window", () => {
    const state = createBanState();
    for (let i = 0; i < 10; i++) {
      expect(recordFailure(state, "1.1.1.1", T0 + i * 6000, config)).toBeUndefined();
    }
  });

  it("keeps a bounded number of IPs and of timestamps per IP", () => {
    const state = createBanState();
    const bounded = { ...config, maxTrackedIps: 100 };
    for (let i = 0; i < 1000; i++) recordFailure(state, `10.0.${i >> 8}.${i & 255}`, T0 + i, bounded);
    expect(state.failures.size).toBe(100);
    for (let i = 0; i < 1000; i++) {
      const ip = `10.1.${i >> 8}.${i & 255}`;
      for (let n = 0; n < 3; n++) recordFailure(state, ip, T0 + i, bounded);
    }
    expect(state.bans.size).toBe(100);
    for (const timestamps of state.failures.values()) expect(timestamps.length).toBeLessThan(3);
  });
});
