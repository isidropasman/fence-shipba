import { networkCidr, parseIp } from "@fence/log-drain/ip";
import { normalizeRoute } from "@fence/traffic-funnel/profile";
import type { AlarmConfig, AlarmEntry, AlarmWindow } from "./types";

/** An entry with the keys every trigger groups by, computed once. */
export interface Item {
  e: AlarmEntry;
  /** Came in the batch being evaluated: only these can trigger, older ones are context. */
  fresh: boolean;
  network: string;
  route: string;
}

export function networkOf(ip: string, config: Pick<AlarmConfig, "ipv4PrefixBits" | "ipv6PrefixBits">): string {
  const parsed = parseIp(ip);
  if (!parsed) return ip;
  return networkCidr(parsed, parsed.version === 4 ? config.ipv4PrefixBits : config.ipv6PrefixBits);
}

/** Merges the buffered history and the new batch in event-time order. Stable: equal timestamps keep arrival order. */
export function toItems(history: readonly AlarmEntry[], fresh: readonly AlarmEntry[], config: AlarmConfig): Item[] {
  const items: Item[] = [];
  const add = (e: AlarmEntry, isFresh: boolean) => items.push({ e, fresh: isFresh, network: networkOf(e.ip, config), route: normalizeRoute(e.path) });
  for (const e of history) add(e, false);
  for (const e of fresh) add(e, true);
  return items.sort((a, b) => a.e.timestamp - b.e.timestamp);
}

/** Index of the first item with timestamp >= ts in a time-sorted list. */
export function lowerBound(items: readonly Item[], ts: number): number {
  let lo = 0;
  let hi = items.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if ((items[mid]?.e.timestamp ?? Number.POSITIVE_INFINITY) < ts) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** Index after the last item with timestamp <= ts. */
export function upperBound(items: readonly Item[], ts: number): number {
  let lo = 0;
  let hi = items.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if ((items[mid]?.e.timestamp ?? Number.POSITIVE_INFINITY) <= ts) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/**
 * The evidence handed to the agent: the key's entries from max(minLookback, time since the key's first entry in
 * the last maxLookback) before the triggering entry up to it, newest `maxEntries` kept. Anchored on event time,
 * so a batch delivered late gets the same window it would have had on time.
 */
export function buildWindow(keyItems: readonly Item[], anchor: Item, config: AlarmConfig["window"]): AlarmWindow {
  const to = anchor.e.timestamp;
  const earliest = to - config.maxLookbackMs;
  const startIndex = lowerBound(keyItems, earliest);
  const endIndex = upperBound(keyItems, to);
  const first = keyItems[startIndex];
  const sinceFirst = first && startIndex < endIndex ? to - first.e.timestamp : 0;
  const lookback = Math.min(config.maxLookbackMs, Math.max(config.minLookbackMs, sinceFirst));
  const from = to - lookback;
  const inWindow = keyItems.slice(lowerBound(keyItems, from), endIndex);
  const kept = inWindow.slice(-config.maxEntries);
  return { from, to, entries: kept.map((i) => i.e), truncated: inWindow.length - kept.length };
}
