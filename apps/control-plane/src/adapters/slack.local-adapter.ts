import type { Db } from "@immune/db";
import { newId } from "@immune/db";
import { slackOutbox } from "@immune/db/schema";
import type { SlackMessage } from "./slack";

/**
 * LOCAL ADAPTER — not Slack. Captures outgoing messages in Postgres so they can be read back through
 * GET /v1/integrations/slack/local-outbox. Used whenever no bot token is configured. To use real Slack, set
 * SLACK_BOT_TOKEN / SLACK_SIGNING_SECRET / SLACK_CHANNEL or POST /v1/integrations/slack/connect.
 */
export async function postToLocalOutbox(db: Db, tenantId: string, channel: string, message: SlackMessage): Promise<void> {
  await db.insert(slackOutbox).values({
    id: newId("lo"),
    tenantId,
    at: Date.now(),
    channel,
    text: message.text,
    blocks: message.blocks,
    incidentId: message.incidentId ?? null,
    approvalId: message.approvalId ?? null,
  });
}
