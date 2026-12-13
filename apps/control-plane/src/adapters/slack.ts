import type { Db } from "@fence/db";
import { integrations } from "@fence/db/schema";
import type { Result } from "@fence/shared-types";
import { err, ok } from "@fence/shared-types";
import { and, eq, sql } from "drizzle-orm";
import { postToLocalOutbox } from "./slack.local-adapter";

/** Structural subset of `SlackOutgoingMessage` from @fence/integration-slack. */
export interface SlackMessage {
  text: string;
  blocks: unknown[];
  incidentId?: string;
  approvalId?: string;
}

export type SlackSendError = { code: "slack-api-error"; slackError: string } | { code: "transport-error"; message: string };

export interface SlackNotifier {
  /** Routes to the tenant's real Slack workspace when a bot token is configured, otherwise to the local outbox. */
  postMessage(tenantId: string, message: SlackMessage): Promise<Result<{ mode: "web-api" | "local-outbox"; channel: string }, SlackSendError>>;
  /** Replaces the message an interaction came from, through the `response_url` Slack sent with it. Without a bot token it lands in the local outbox. */
  respond(tenantId: string, responseUrl: string | null, message: SlackMessage): Promise<Result<{ mode: "web-api" | "local-outbox" }, SlackSendError>>;
}

/** The only host Slack issues response URLs on; anything else in an interaction payload is not followed. */
const RESPONSE_URL = /^https:\/\/hooks\.slack\.com\/[A-Za-z0-9/_-]+$/;

export interface SlackSettings {
  mode: "web-api" | "local-outbox";
  channel: string;
  botToken: string | null;
  signingSecret: string | null;
  approverSlackUserIds: string[];
  /** Outcome of the last Web API post, so a broken token shows on the integration instead of only in incident timelines. */
  lastDelivery: { at: number; error: string | null } | null;
}

export async function slackSettings(db: Db, tenantId: string, env: NodeJS.ProcessEnv = process.env): Promise<SlackSettings> {
  const [row] = await db.select().from(integrations).where(and(eq(integrations.tenantId, tenantId), eq(integrations.provider, "slack"))).limit(1);
  const cfg = row?.connected ? row.config : {};
  const botToken = cfg.botToken || env.SLACK_BOT_TOKEN || null;
  return {
    mode: botToken ? "web-api" : "local-outbox",
    channel: cfg.channel || env.SLACK_CHANNEL || "#fence-security",
    botToken,
    signingSecret: cfg.signingSecret || env.SLACK_SIGNING_SECRET || null,
    approverSlackUserIds: (cfg.approverSlackUserIds ?? "").split(",").map((s) => s.trim()).filter(Boolean),
    lastDelivery: cfg.lastDeliveryAt ? { at: Number(cfg.lastDeliveryAt), error: cfg.lastDeliveryError || null } : null,
  };
}

/** Connect-time check of a bot token with auth.test; chat:write alone cannot inspect the channel, so only the token is vouched for. */
export async function probeSlackToken(botToken: string, fetchImpl: typeof fetch = fetch): Promise<Result<string, string>> {
  try {
    const res = await fetchImpl("https://slack.com/api/auth.test", { method: "POST", headers: { authorization: `Bearer ${botToken}` }, signal: AbortSignal.timeout(5000) });
    const body: unknown = await res.json();
    if (typeof body !== "object" || body === null) return err(`http_${res.status}`);
    if ("ok" in body && body.ok === true) return ok("team" in body && typeof body.team === "string" ? `token valid for workspace ${body.team}` : "token valid");
    return err("error" in body && typeof body.error === "string" ? body.error : `http_${res.status}`);
  } catch (e) {
    return err(e instanceof Error ? e.message : "unknown error");
  }
}

// ponytail: stored as config keys instead of a column to avoid a migration; move to its own column if more delivery state is needed.
async function recordDelivery(db: Db, tenantId: string, error: string | null): Promise<void> {
  const patch = { lastDeliveryAt: String(Date.now()), lastDeliveryError: error ?? "" };
  await db.update(integrations).set({ config: sql`${integrations.config} || ${JSON.stringify(patch)}::jsonb` }).where(and(eq(integrations.tenantId, tenantId), eq(integrations.provider, "slack"), eq(integrations.connected, true)));
}

export function createSlackNotifier(db: Db, fetchImpl: typeof fetch = fetch): SlackNotifier {
  return {
    async postMessage(tenantId, message) {
      const settings = await slackSettings(db, tenantId);
      if (!settings.botToken) {
        await postToLocalOutbox(db, tenantId, settings.channel, message);
        return ok({ mode: "local-outbox", channel: settings.channel });
      }
      try {
        const res = await fetchImpl("https://slack.com/api/chat.postMessage", {
          method: "POST",
          headers: { "content-type": "application/json; charset=utf-8", authorization: `Bearer ${settings.botToken}` },
          body: JSON.stringify({ channel: settings.channel, text: message.text, blocks: message.blocks }),
          signal: AbortSignal.timeout(5000),
        });
        const body: unknown = await res.json();
        if (typeof body === "object" && body !== null && "ok" in body && body.ok === true) {
          await recordDelivery(db, tenantId, null).catch(() => undefined);
          return ok({ mode: "web-api", channel: settings.channel });
        }
        const slackError = typeof body === "object" && body !== null && "error" in body && typeof body.error === "string" ? body.error : `http_${res.status}`;
        await recordDelivery(db, tenantId, slackError).catch(() => undefined);
        return err({ code: "slack-api-error", slackError });
      } catch (e) {
        const message = e instanceof Error ? e.message : "unknown error";
        await recordDelivery(db, tenantId, message).catch(() => undefined);
        return err({ code: "transport-error", message });
      }
    },
    async respond(tenantId, responseUrl, message) {
      const settings = await slackSettings(db, tenantId);
      if (!settings.botToken) {
        await postToLocalOutbox(db, tenantId, settings.channel, message);
        return ok({ mode: "local-outbox" });
      }
      if (!responseUrl || !RESPONSE_URL.test(responseUrl)) return err({ code: "transport-error", message: "interaction carried no usable response url" });
      try {
        const res = await fetchImpl(responseUrl, {
          method: "POST",
          headers: { "content-type": "application/json; charset=utf-8" },
          body: JSON.stringify({ replace_original: true, text: message.text, blocks: message.blocks }),
          signal: AbortSignal.timeout(5000),
        });
        return res.ok ? ok({ mode: "web-api" }) : err({ code: "slack-api-error", slackError: `http_${res.status}` });
      } catch (e) {
        return err({ code: "transport-error", message: e instanceof Error ? e.message : "unknown error" });
      }
    },
  };
}
