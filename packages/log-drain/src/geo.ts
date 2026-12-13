import type { NormalizedLogEntry } from "./vercel";

export interface GeoInfo {
  /** ISO 3166-1 alpha-2, uppercase. */
  country?: string;
  asn?: number;
}

/**
 * Synchronous on purpose: the detector runs per batch on the ingest path, so a resolver has to answer
 * from memory (an mmdb reader, a preloaded table), never from the network.
 */
export interface GeoResolver {
  resolve(ip: string): GeoInfo | undefined;
}

export function enrichWithGeo(
  entries: readonly NormalizedLogEntry[],
  resolver: GeoResolver,
): NormalizedLogEntry[] {
  return entries.map((entry) => {
    if (entry.country !== undefined && entry.asn !== undefined) return entry;
    const geo = resolver.resolve(entry.ip);
    if (geo === undefined) return entry;
    return {
      ...entry,
      country: entry.country ?? geo.country?.toUpperCase(),
      asn: entry.asn ?? geo.asn,
    };
  });
}
