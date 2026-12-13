import { readFileSync } from "node:fs";
import type { GeoResolver } from "@immune/log-drain/geo";
import { createLocalRangeGeoResolver } from "@immune/log-drain/geo-local";
import type { Result } from "@immune/shared-types";
import { z } from "zod";
import type { Config } from "../core";

const RangesSchema = z.array(z.object({ cidr: z.string().max(64), country: z.string().regex(/^[A-Za-z]{2}$/).optional(), asn: z.number().int().positive().optional() }).strict()).max(100_000);

/**
 * LOCAL ADAPTER — not a geolocation database. Country and ASN come only from the operator's own table
 * (`IMMUNE_GEO_RANGES` inline, or `IMMUNE_GEO_RANGES_FILE`), so an address outside it has no country.
 * A real resolver (see packages/log-drain/README.md) replaces this by setting `ctx.geo`.
 */
export function loadLocalGeoResolver(config: Config["logDrain"]): Result<GeoResolver | null, string> {
  let text = config.geoRanges;
  if (text === null && config.geoRangesFile !== null) {
    try {
      text = readFileSync(config.geoRangesFile, "utf8");
    } catch (cause) {
      return { ok: false, error: `IMMUNE_GEO_RANGES_FILE cannot be read: ${cause instanceof Error ? cause.message : "unknown error"}` };
    }
  }
  if (text === null) return { ok: true, value: null };
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    return { ok: false, error: "geo ranges are not valid JSON" };
  }
  const ranges = RangesSchema.safeParse(json);
  if (!ranges.success) return { ok: false, error: `geo ranges must be an array of { cidr, country?, asn? }: ${ranges.error.issues[0]?.message ?? "invalid"}` };
  const resolver = createLocalRangeGeoResolver(ranges.data);
  return resolver.ok ? resolver : { ok: false, error: `geo range "${resolver.error.cidr}" is not a valid CIDR` };
}
