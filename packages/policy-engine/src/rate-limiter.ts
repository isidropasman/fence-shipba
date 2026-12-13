export interface RateLimiter {
  hit(key: string, limit: number, windowSeconds: number, now: number): { allowed: boolean; retryAfterSeconds?: number };
  size(): number;
}

/** Fixed-window counters with a hard cap on tracked keys; oldest keys are evicted first (Map insertion order). */
export function createRateLimiter(maxKeys = 50_000): RateLimiter {
  const windows = new Map<string, { start: number; count: number }>();
  return {
    hit(key, limit, windowSeconds, now) {
      const windowMs = windowSeconds * 1000;
      let w = windows.get(key);
      if (!w || now - w.start >= windowMs) {
        if (w) windows.delete(key);
        else if (windows.size >= maxKeys) {
          const oldest = windows.keys().next().value;
          if (oldest !== undefined) windows.delete(oldest);
        }
        w = { start: now, count: 0 };
        windows.set(key, w);
      }
      w.count++;
      if (w.count <= limit) return { allowed: true };
      return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((w.start + windowMs - now) / 1000)) };
    },
    size: () => windows.size,
  };
}
