import { pseudonymize } from "@immune/security";
import type { BehavioralEvent } from "@immune/shared-types";

const ID_SEGMENT = /^(?:\d+|[a-f\d]{8,}|[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12})$/i;

/**
 * The path as a router that does not resolve dot segments sees it (Express, Fastify, Node's http). Enforcement checks
 * this form next to the canonical one, because which of the two reaches a handler depends on the handler.
 */
export function literalRoute(path: string) {
  return path
    .split(/[?#]/, 1)[0]!
    .split("/")
    .map((s) => (ID_SEGMENT.test(s) ? ":id" : s))
    .join("/");
}

export function normalizeRoute(path: string) {
  // %2e/%2f must be decoded before splitting: routers treat them as "." and "/", and an
  // encoded traversal that survives normalization would fragment endpoint identity and
  // let each variant escape exact-match rules.
  const raw = path
    .split(/[?#]/, 1)[0]!
    .replace(/%2e/gi, ".")
    .replace(/%2f/gi, "/");
  const parts = raw.split("/");
  const segments: string[] = [];
  for (const [i, segment] of parts.entries()) {
    if (segment === "") {
      // Keep the leading separator and a trailing slash (route identity in most routers),
      // collapse interior duplicates so variant spacing cannot fragment endpoints.
      if (i === 0 || i === parts.length - 1) segments.push(segment);
      continue;
    }
    if (segment === ".") continue;
    if (segment === "..") {
      const last = segments.at(-1);
      // Clamped at the root: popping the leading empty segment or an unsatisfied
      // parent would rewrite the path instead of resolving it.
      if (last !== undefined && last !== "" && last !== "..") segments.pop();
      continue;
    }
    segments.push(segment);
  }
  const out = segments
    .map((s) => (ID_SEGMENT.test(s) ? ":id" : s))
    .join("/");
  return out === "" ? "/" : out;
}

type Identifiers = Pick<BehavioralEvent, "userId" | "sessionId" | "appTenantId" | "resourceId">;
export function privateIds(input: Identifiers, key: string): Identifiers {
  const out: Identifiers = {};
  for (const name of ["userId", "sessionId", "appTenantId", "resourceId"] as const) {
    const value = input[name];
    if (typeof value === "string") out[name] = pseudonymize(value, key, name);
  }
  return out;
}

export class RingBuffer<T> {
  private readonly slots: (T | undefined)[];
  private head = 0;
  size = 0;
  dropped = 0;
  constructor(readonly capacity: number) {
    if (!Number.isSafeInteger(capacity) || capacity < 1) throw new RangeError("Invalid capacity");
    this.slots = new Array(capacity);
  }
  push(item: T) {
    if (this.size === this.capacity) {
      this.discard(1);
      this.dropped++;
    }
    this.slots[(this.head + this.size++) % this.capacity] = item;
  }
  peek(limit: number): T[] {
    return Array.from(
      { length: Math.min(this.size, limit) },
      (_, i) => this.slots[(this.head + i) % this.capacity]!,
    );
  }
  discard(n: number) {
    for (let i = 0; i < n && this.size; i++) {
      this.slots[this.head] = undefined;
      this.head = (this.head + 1) % this.capacity;
      this.size--;
    }
  }
}
interface Options {
  capacity?: number;
  batchSize?: number;
  timeoutMs?: number;
  threshold?: number;
  backoffMs?: number;
  cooldownMs?: number;
  now?: () => number;
}
export class BatchExporter<T> {
  readonly queue: RingBuffer<T>;
  private busy = false;
  private failures = 0;
  private retryAt = 0;
  private reported = 0;
  constructor(
    private send: (items: T[], dropped: number, signal: AbortSignal) => Promise<boolean>,
    private opts: Options = {},
  ) {
    this.queue = new RingBuffer(opts.capacity ?? 8192);
  }
  push(item: T) {
    this.queue.push(item);
  }
  async flush() {
    const now = this.opts.now ?? Date.now;
    if (this.busy || now() < this.retryAt || !this.queue.size) return false;
    this.busy = true;
    const batch = this.queue.peek(this.opts.batchSize ?? 500);
    const drops = this.queue.dropped;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.opts.timeoutMs ?? 3000);
    let ok = false;
    try {
      const timeout = new Promise<false>((resolve) =>
        controller.signal.addEventListener("abort", () => resolve(false), { once: true }),
      );
      ok = await Promise.race([this.send(batch, drops - this.reported, controller.signal), timeout]);
    } catch {
      ok = false;
    } finally {
      clearTimeout(timer);
      this.busy = false;
    }
    if (ok) {
      // A full queue may have evicted part of the batch while the transport was in flight.
      this.queue.discard(batch.length - (this.queue.dropped - drops));
      this.reported = drops;
      this.retryAt = this.failures = 0;
    } else {
      this.failures++;
      const cooldown = this.opts.cooldownMs ?? 30000;
      this.retryAt =
        now() +
        (this.failures >= (this.opts.threshold ?? 5)
          ? cooldown
          : Math.min(cooldown, (this.opts.backoffMs ?? 500) * 2 ** (this.failures - 1)));
    }
    return ok;
  }
}
