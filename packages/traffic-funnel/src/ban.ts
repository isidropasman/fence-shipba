export interface BanConfig {
  /** Failures from one IP inside `windowMs` that start a ban. */
  maxFailures: number;
  windowMs: number;
  banMs: number;
  /** Upper bound for IPs with pending failures and for active bans, each. The oldest entry is dropped first. */
  maxTrackedIps: number;
}

export const DEFAULT_BAN_CONFIG: BanConfig = {
  maxFailures: 10,
  windowMs: 60_000,
  banMs: 10 * 60_000,
  maxTrackedIps: 50_000,
};

export interface BanState {
  /** Failure timestamps inside the window, at most `maxFailures` per IP. */
  failures: Map<string, number[]>;
  /** IP → epoch ms the ban ends. */
  bans: Map<string, number>;
}

export function createBanState(): BanState {
  return { failures: new Map(), bans: new Map() };
}

/** 4xx only: a 5xx is the application failing, not the client probing. */
export function isFailureStatus(status: number | undefined): boolean {
  return status !== undefined && status >= 400 && status < 500;
}

export function bannedUntil(state: BanState, ip: string, now: number): number | undefined {
  const until = state.bans.get(ip);
  if (until === undefined) return undefined;
  if (until <= now) {
    state.bans.delete(ip);
    return undefined;
  }
  return until;
}

function dropOldest<V>(map: Map<string, V>): void {
  const oldest = map.keys().next();
  if (oldest.done !== true) map.delete(oldest.value);
}

/** Returns the end of the ban when this failure starts one. Mutates `state`. */
export function recordFailure(
  state: BanState,
  ip: string,
  now: number,
  config: BanConfig = DEFAULT_BAN_CONFIG,
): number | undefined {
  // A failure without a usable time cannot be placed in the window, and storing it would make the state
  // impossible to snapshot (JSON has no NaN or Infinity).
  if (!Number.isFinite(now)) return undefined;
  const recent = (state.failures.get(ip) ?? []).filter((at) => at > now - config.windowMs);
  recent.push(now);
  if (recent.length < config.maxFailures) {
    if (!state.failures.has(ip) && state.failures.size >= config.maxTrackedIps) dropOldest(state.failures);
    state.failures.set(ip, recent);
    return undefined;
  }
  state.failures.delete(ip);
  if (!state.bans.has(ip) && state.bans.size >= config.maxTrackedIps) {
    for (const [bannedIp, until] of state.bans) if (until <= now) state.bans.delete(bannedIp);
    if (state.bans.size >= config.maxTrackedIps) dropOldest(state.bans);
  }
  const until = now + config.banMs;
  state.bans.set(ip, until);
  return until;
}

export function activeBans(state: BanState, now: number): { ip: string; until: number }[] {
  const active: { ip: string; until: number }[] = [];
  for (const [ip, until] of state.bans) if (until > now) active.push({ ip, until });
  return active;
}
