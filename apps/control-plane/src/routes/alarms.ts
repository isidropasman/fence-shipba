import { ALARM_IDS } from "@fence/alarms/types";
import { ok } from "@fence/shared-types";
import { z } from "zod";
import type { Ctx } from "../core";
import { PageQuerySchema, type RouteFn } from "../http";
import { AGENT_STATUSES, getAlarm, listAlarms } from "../services/alarms";

export function alarmRoutes(route: RouteFn, ctx: Ctx): void {
  route({
    method: "GET", path: "/v1/alarms", auth: "user", scope: "read", summary: "Alarm firings over drained request logs, newest first, with the agent outcome (window entries only on the item)",
    query: PageQuerySchema.extend({ applicationId: z.string().max(128).optional(), alarm: z.enum(ALARM_IDS).optional(), status: z.enum(AGENT_STATUSES as [string, ...string[]]).optional() }),
    handler: async ({ p, query }) => {
      const page = await listAlarms(ctx, p, { limit: query.limit, cursor: query.cursor, applicationId: query.applicationId, alarm: query.alarm, status: query.status as (typeof AGENT_STATUSES)[number] | undefined });
      return page.ok ? ok({ body: page.value }) : page;
    },
  });

  route({
    method: "GET", path: "/v1/alarms/:id", auth: "user", scope: "read", summary: "One alarm firing with its redacted log window and candidate proposals",
    params: z.object({ id: z.string().max(128) }),
    handler: async ({ p, params }) => {
      const alarm = await getAlarm(ctx, p, params.id);
      return alarm.ok ? ok({ body: alarm.value }) : alarm;
    },
  });
}
