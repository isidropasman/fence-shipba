import { EventEmitter } from "node:events";
import { newId } from "@fence/db";
import type { Redis } from "ioredis";
import type { Logger } from "pino";
import { z } from "zod";

export const SECURITY_EVENT_TYPES = [
  "enforcement",
  "incident.created",
  "incident.updated",
  "quarantine.updated",
  "policy.updated",
  "policy.external",
  "bundle.published",
  "bundle.ack",
  "approval.created",
  "approval.decided",
  "agent.registered",
  "log-drain.batch",
  "log-drain.finding",
  "code-inventory.received",
  "alarm.fired",
  "alarm.agent",
] as const;

export const SecurityEventSchema = z.object({
  id: z.string(),
  type: z.enum(SECURITY_EVENT_TYPES),
  tenantId: z.string(),
  applicationId: z.string().nullable(),
  at: z.number(),
  data: z.record(z.unknown()),
});
export type SecurityEvent = z.infer<typeof SecurityEventSchema>;
export type SecurityEventInput = Omit<SecurityEvent, "id" | "at"> & { at?: number };

export interface EventBus {
  publish(event: SecurityEventInput): void;
  subscribe(listener: (event: SecurityEvent) => void): () => void;
  close(): Promise<void>;
}

const CHANNEL = "fence:security-events";

/**
 * Redis pub/sub when available so several control-plane instances share one stream; in-process otherwise.
 * Publishing never fails a request: the stream is best-effort, the database is the record.
 */
export function createEventBus(log: Logger, pub: Redis | null, sub: Redis | null): EventBus {
  const emitter = new EventEmitter();
  emitter.setMaxListeners(0);
  const deliver = (event: SecurityEvent) => emitter.emit("event", event);

  // Only route through Redis once this process is actually subscribed, otherwise its own listeners would miss events.
  let subscribed = false;
  if (sub) {
    const subscribe = () => {
      sub.subscribe(CHANNEL).then(
        () => {
          subscribed = true;
        },
        (e: unknown) => log.warn({ err: e }, "event bus: redis subscribe failed, using in-process delivery"),
      );
    };
    if (sub.status === "ready") subscribe();
    sub.on("ready", subscribe);
    sub.on("close", () => {
      subscribed = false;
    });
    sub.on("message", (_channel, raw) => {
      let json: unknown;
      try {
        json = JSON.parse(raw);
      } catch {
        return;
      }
      const parsed = SecurityEventSchema.safeParse(json);
      if (parsed.success) deliver(parsed.data);
    });
  }

  return {
    publish(input) {
      const event: SecurityEvent = { ...input, id: newId("evt"), at: input.at ?? Date.now() };
      if (pub && subscribed && pub.status === "ready") {
        pub.publish(CHANNEL, JSON.stringify(event)).catch(() => deliver(event));
        return;
      }
      deliver(event);
    },
    subscribe(listener) {
      emitter.on("event", listener);
      return () => emitter.off("event", listener);
    },
    async close() {
      emitter.removeAllListeners();
    },
  };
}
