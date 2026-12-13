import type { GeoInfo, GeoResolver } from "./geo";
import { type ParsedCidr, cidrContains, parseCidr, parseIp } from "./ip";
import type { Result } from "./result";

/**
 * LOCAL ADAPTER — not a geolocation database. It answers only from the ranges the caller passes in, so
 * anything outside them resolves to undefined. See README.md for wiring a real resolver.
 */
export interface LocalGeoRange {
  cidr: string;
  country?: string;
  asn?: number;
}

export interface LocalGeoRangeError {
  code: "invalid_cidr";
  cidr: string;
}

export function createLocalRangeGeoResolver(
  ranges: readonly LocalGeoRange[],
): Result<GeoResolver, LocalGeoRangeError> {
  const table: { cidr: ParsedCidr; info: GeoInfo }[] = [];
  for (const range of ranges) {
    const cidr = parseCidr(range.cidr);
    if (cidr === undefined) return { ok: false, error: { code: "invalid_cidr", cidr: range.cidr } };
    table.push({ cidr, info: { country: range.country?.toUpperCase(), asn: range.asn } });
  }
  // Most specific first, so an overlapping /24 wins over the /8 that contains it.
  table.sort((a, b) => b.cidr.bits - a.cidr.bits);
  return {
    ok: true,
    value: {
      resolve(ip) {
        const parsed = parseIp(ip);
        if (parsed === undefined) return undefined;
        return table.find((row) => cidrContains(row.cidr, parsed))?.info;
      },
    },
  };
}
