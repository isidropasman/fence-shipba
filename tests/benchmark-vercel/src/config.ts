import type { Result } from "./result";
import type { RunConfig } from "./run";
import { SCANNER_USER_AGENT_TOKEN } from "./traffic";

type Env = Readonly<Record<string, string | undefined>>;

// Hard ceilings: the target is a real project on a shared platform, this is a measurement and not a load test.
export const MAX_REQUESTS_PER_ARM = 1000;
export const MAX_REQUESTS_PER_SECOND = 10;

function numberFrom(env: Env, name: string, fallback: number, min: number, max: number, integer: boolean): Result<number> {
  const raw = env[name];
  if (raw === undefined || raw === "") return { ok: true, value: fallback };
  const value = Number(raw);
  if (!Number.isFinite(value) || (integer && !Number.isInteger(value)) || value < min || value > max)
    return { ok: false, error: `${name} must be ${integer ? "an integer" : "a number"} between ${min} and ${max}` };
  return { ok: true, value };
}

export function parseConfig(env: Env): Result<RunConfig> {
  const seed = numberFrom(env, "BENCH_SEED", 1307, 0, 0xffffffff, true);
  if (!seed.ok) return seed;
  const requests = numberFrom(env, "BENCH_REQUESTS", 300, 1, MAX_REQUESTS_PER_ARM, true);
  if (!requests.ok) return requests;
  const rps = numberFrom(env, "BENCH_RPS", 4, 0.1, MAX_REQUESTS_PER_SECOND, false);
  if (!rps.ok) return rps;
  const timeout = numberFrom(env, "BENCH_PROPAGATION_TIMEOUT_MS", 90_000, 1000, 600_000, true);
  if (!timeout.ok) return timeout;
  const maxRules = numberFrom(env, "BENCH_MAX_RULES", 0, 1, 1000, true);
  if (!maxRules.ok) return maxRules;
  return {
    ok: true,
    value: {
      seed: seed.value,
      requests: requests.value,
      minIntervalMs: Math.ceil(1000 / rps.value),
      propagationTimeoutMs: timeout.value,
      pollIntervalMs: 1500,
      maxRules: maxRules.value === 0 ? null : maxRules.value,
      scannerUserAgents: [SCANNER_USER_AGENT_TOKEN],
    },
  };
}
