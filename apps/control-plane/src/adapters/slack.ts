import type { Db } from "@immune/db";
import { integrations } from "@immune/db/schema";
import type { Result } from "@immune/shared-types";
import { err, ok } from "@immune/shared-types";
import { and, eq } from "drizzle-orm";
import { postToLocalOutbox } from "./slack.local-adapter";

/** Structural subset of `SlackOutgoingMessage` from @immune/integration-slack. */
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
}

export async function slackSettings(db: Db, tenantId: string, env: NodeJS.ProcessEnv = process.env): Promise<SlackSettings> {
  const [row] = await db.select().from(integrations).where(and(eq(integrations.tenantId, tenantId), eq(integrations.provider, "slack"))).limit(1);
  const cfg = row?.connected ? row.config : {};
  const botToken = cfg.botToken || env.SLACK_BOT_TOKEN || null;
  return {
    mode: botToken ? "web-api" : "local-outbox",
    channel: cfg.channel || env.SLACK_CHANNEL || "#immune-security",
    botToken,
    signingSecret: cfg.signingSecret || env.SLACK_SIGNING_SECRET || null,
    approverSlackUserIds: (cfg.approverSlackUserIds ?? "").split(",").map((s) => s.trim()).filter(Boolean),
  };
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
        if (typeof body === "object" && body !== null && "ok" in body && body.ok === true) return ok({ mode: "web-api", channel: settings.channel });
        const slackError = typeof body === "object" && body !== null && "error" in body && typeof body.error === "string" ? body.error : `http_${res.status}`;
        return err({ code: "slack-api-error", slackError });
      } catch (e) {
        return err({ code: "transport-error", message: e instanceof Error ? e.message : "unknown error" });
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
