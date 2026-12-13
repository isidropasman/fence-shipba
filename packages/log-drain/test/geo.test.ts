import { describe, expect, it } from "vitest";
import { enrichWithGeo } from "../src/geo";
import { createLocalRangeGeoResolver } from "../src/geo.local-adapter";
import { networkCidr, parseIp } from "../src/ip";

function mustParse(ip: string) {
  const parsed = parseIp(ip);
  if (parsed === undefined) throw new Error(`unparseable ${ip}`);
  return parsed;
}

describe("ip helpers", () => {
  it("buckets IPv4 by /24 and IPv6 by /48", () => {
    expect(networkCidr(mustParse("190.2.3.77"), 24)).toBe("190.2.3.0/24");
    expect(networkCidr(mustParse("2001:db8:abcd:12:1::9"), 48)).toBe("2001:db8:abcd::/48");
    expect(networkCidr(mustParse("2001:0:0:1::1"), 128)).toBe("2001:0:0:1::1/128");
  });

  it("treats IPv4-mapped IPv6 as IPv4", () => {
    expect(networkCidr(mustParse("::ffff:190.2.3.77"), 24)).toBe("190.2.3.0/24");
  });

  it("rejects malformed addresses", () => {
    for (const bad of [
      "",
      "1.2.3",
      "1.2.3.256",
      "01.2.3.4",
      "1::2::3",
      "gggg::1",
      "1:2:3:4:5:6:7:8:9",
      "a.b.c.d",
    ]) {
      expect(parseIp(bad)).toBeUndefined();
    }
  });
});

describe("local range geo resolver", () => {
  const built = createLocalRangeGeoResolver([
    { cidr: "190.0.0.0/8", country: "ar", asn: 7303 },
    { cidr: "190.5.5.0/24", country: "BR", asn: 28573 },
    { cidr: "2001:db8::/32", country: "UY" },
  ]);
  if (!built.ok) throw new Error("fixture ranges must be valid");
  const resolver = built.value;

  it("resolves by the most specific range and leaves unknown addresses unresolved", () => {
    expect(resolver.resolve("190.1.2.3")).toEqual({ country: "AR", asn: 7303 });
    expect(resolver.resolve("190.5.5.9")).toEqual({ country: "BR", asn: 28573 });
    expect(resolver.resolve("2001:db8:1::1")).toEqual({ country: "UY", asn: undefined });
    expect(resolver.resolve("8.8.8.8")).toBeUndefined();
    expect(resolver.resolve("not-an-ip")).toBeUndefined();
  });

  it("reports an invalid range instead of throwing", () => {
    expect(createLocalRangeGeoResolver([{ cidr: "190.0.0.0/33", country: "AR" }])).toEqual({
      ok: false,
      error: { code: "invalid_cidr", cidr: "190.0.0.0/33" },
    });
  });

  it("enriches only the fields the entry lacks", () => {
    const base = { timestamp: 1, method: "GET", path: "/", status: 200 };
    const enriched = enrichWithGeo(
      [
        { ...base, ip: "190.5.5.9" },
        { ...base, ip: "190.5.5.9", country: "CL" },
        { ...base, ip: "8.8.8.8" },
      ],
      resolver,
    );
    expect(enriched.map((e) => [e.country, e.asn])).toEqual([
      ["BR", 28573],
      ["CL", 28573],
      [undefined, undefined],
    ]);
  });
});
