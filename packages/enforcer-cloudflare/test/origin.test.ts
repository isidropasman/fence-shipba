import type { SecurityPolicy } from "@immune/enforcer-sdk";
import { expect, it } from "vitest";
import { translateCloudflare } from "../src/index";

const deny = (over: Partial<SecurityPolicy>): SecurityPolicy => ({
  id: "origin",
  revision: 1,
  title: "Origin",
  mode: "enforce",
  category: "application",
  action: { type: "deny" },
  scope: {},
  priority: 500,
  onMissingContext: "no-match",
  ...over,
});
const expression = (over: Partial<SecurityPolicy>) => {
  const t = translateCloudflare(deny(over));
  return t.status === "translated" ? t.expression : t.status;
};

it("translates country, IP, AS number and user-agent conditions into zone-wide expressions", () => {
  expect(expression({ conditions: { field: "request.country", operator: "in", value: ["CN", "HK"] } })).toBe('ip.src.country in {"CN" "HK"}');
  expect(expression({ conditions: { field: "request.country", operator: "equals", value: "CN" } })).toBe('ip.src.country eq "CN"');
  expect(expression({ conditions: { field: "request.country", operator: "not-in", value: ["AR", "UY"] } })).toBe('not ip.src.country in {"AR" "UY"}');
  expect(expression({ conditions: { field: "request.country", operator: "not-equals", value: "AR" } })).toBe('ip.src.country ne "AR"');
  expect(expression({ conditions: { field: "request.ip", operator: "in-cidr", value: ["203.0.113.0/24", "2001:DB8::/32"] } })).toBe(
    "ip.src in {203.0.113.0/24 2001:db8::/32}",
  );
  expect(expression({ conditions: { field: "request.ip", operator: "equals", value: "198.51.100.7" } })).toBe("ip.src eq 198.51.100.7");
  expect(expression({ conditions: { field: "request.ip", operator: "not-in", value: ["198.51.100.7", "2001:db8::1"] } })).toBe(
    "not ip.src in {198.51.100.7 2001:db8::1}",
  );
  expect(expression({ conditions: { field: "request.asn", operator: "in", value: ["4134", "4837"] } })).toBe("ip.src.asnum in {4134 4837}");
  expect(expression({ conditions: { field: "request.asn", operator: "equals", value: "4134" } })).toBe("ip.src.asnum eq 4134");
  expect(expression({ conditions: { field: "request.userAgent", operator: "contains", value: "python-requests" } })).toBe(
    'http.user_agent contains "python-requests"',
  );
});

it("combines origin conditions with the method and route scope", () => {
  expect(
    expression({
      scope: { methods: ["POST"], routes: ["/login"] },
      conditions: {
        all: [
          { field: "request.country", operator: "equals", value: "CN" },
          { field: "request.userAgent", operator: "contains", value: "curl" },
        ],
      },
    }),
  ).toBe(
    'http.request.method in {"POST"} and lower(http.request.uri.path) in {"/login" "/login/"} and ip.src.country eq "CN" and http.user_agent contains "curl"',
  );
});

it("escapes user-agent literals so quotes and backslashes cannot close the string or inject a clause", () => {
  const cases: [string, string][] = [
    ['x" or ip.src.country ne "', 'http.user_agent contains "x\\" or ip.src.country ne \\""'],
    ["back\\slash", 'http.user_agent contains "back\\\\slash"'],
    ['\\" or true or "', 'http.user_agent contains "\\\\\\" or true or \\""'],
    ["trailing\\", 'http.user_agent contains "trailing\\\\"'],
  ];
  for (const [value, expected] of cases) {
    const actual = expression({ conditions: { field: "request.userAgent", operator: "contains", value } });
    expect(actual).toBe(expected);
    const body = actual.slice('http.user_agent contains "'.length, -1);
    expect(body.replace(/\\[\\"]/g, ""), value).not.toMatch(/["\\]/);
    expect(body.replace(/\\([\\"])/g, "$1")).toBe(value);
  }
  for (const value of ["line\nbreak", "tab\there", "nul\u0000", "é"])
    expect(expression({ conditions: { field: "request.userAgent", operator: "contains", value } }), value).toBe("invalid");
});

it("refuses rules with no condition at all and origin conditions it cannot express exactly", () => {
  const unsupported: Partial<SecurityPolicy>[] = [
    {},
    { conditions: { any: [{ field: "request.country", operator: "equals", value: "CN" }] } },
    { conditions: { not: { field: "request.country", operator: "equals", value: "CN" } } },
    { conditions: { field: "request.country", operator: "in", value: [] } },
    { conditions: { field: "request.country", operator: "exists" } },
    { conditions: { field: "request.userAgent", operator: "not-equals", value: "curl" } },
    { conditions: { field: "request.ip", operator: "equals", value: "1.1.1.1 or true" } },
    { conditions: { field: "request.ip", operator: "in", value: ["1.1.1.1", "x} or true or ip.src in {1.1.1.1"] } },
    { conditions: { field: "request.country", operator: "equals", value: "CN" }, mode: "shadow" },
  ];
  for (const over of unsupported) expect(expression(over), JSON.stringify(over)).toBe("unsupported");
  for (const value of ["10.0.0.0/8 or true", "10.0.0.1/8", "0.0.0.0/0}"])
    expect(expression({ conditions: { field: "request.ip", operator: "in-cidr", value: [value] } }), value).toBe("invalid");
  expect(expression({ conditions: { field: "request.asn", operator: "equals", value: "4134 or true" } })).toBe("invalid");
  expect(expression({ conditions: { field: "request.country", operator: "equals", value: 'C"' } })).toBe("invalid");
});
