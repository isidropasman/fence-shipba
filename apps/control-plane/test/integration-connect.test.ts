import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createHarness, type Harness } from "./harness";

const GOOD_BOT = "xoxb-good-token";
let h: Harness;

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
// Slack answers 200 with ok:false on auth errors; Cloudflare refuses every token here.
const externalFetch: typeof fetch = async (input, init) => {
  const url = String(input);
  const auth = new Headers(init?.headers).get("authorization");
  if (url === "https://slack.com/api/auth.test") return json(auth === `Bearer ${GOOD_BOT}` ? { ok: true, team: "Acme" } : { ok: false, error: "invalid_auth" });
  if (url === "https://slack.com/api/chat.postMessage") return json({ ok: false, error: "channel_not_found" });
  if (url.startsWith("https://api.cloudflare.com/")) return json({ success: false, errors: [{ code: 10000, message: "Authentication error" }] }, 403);
  return json({}, 404);
};

beforeAll(async () => {
  h = await createHarness({ externalFetch });
});
afterAll(async () => {
  await h.close();
});

const user = () => h.a.FENCE_USER_TOKEN;

describe("integration connect checks", () => {
  it("names the offending field when the config shape is wrong", async () => {
    const res = await h.call(user(), "POST", "/v1/integrations/cloudflare/connect", { config: { apiToken: "x", zoneId: "z" } });
    expect(res.status).toBe(400);
    expect(JSON.stringify(res.body)).toContain('"path":"token"');
  });

  it("refuses a Cloudflare token that cannot read the zone and stores nothing", async () => {
    const res = await h.call(user(), "POST", "/v1/integrations/cloudflare/connect", { config: { token: "garbage", zoneId: "not-a-zone" } });
    expect(res.status).toBe(400);
    expect(JSON.stringify(res.body)).toContain("could not read the firewall");
    expect(((await h.call(user(), "GET", "/v1/integrations/cloudflare/status")).body as { connected: boolean }).connected).toBe(false);
  });

  it("checks the Slack bot token with auth.test before storing it", async () => {
    const bad = await h.call(user(), "POST", "/v1/integrations/slack/connect", { config: { botToken: "xoxb-bad", channel: "C123" } });
    expect(bad.status).toBe(400);
    expect(JSON.stringify(bad.body)).toContain("invalid_auth");
    expect(((await h.call(user(), "GET", "/v1/integrations/slack/status")).body as { mode: string }).mode).toBe("local-outbox");

    const good = await h.call(user(), "POST", "/v1/integrations/slack/connect", { config: { botToken: GOOD_BOT, channel: "C123" } });
    expect(good.status).toBe(200);
    expect((good.body as { verified: string }).verified).toContain("Acme");
  });

  it("refuses a GitHub token that cannot read the repository", async () => {
    expect((await h.call(user(), "POST", "/v1/integrations/github/connect", { config: { token: "x", repository: "not a repo" } })).status).toBe(400);
    const res = await h.call(user(), "POST", "/v1/integrations/github/connect", { config: { token: "github_pat_bad", repository: "acme/ledgerly" } });
    expect(res.status).toBe(400);
    expect(JSON.stringify(res.body)).toContain("GitHub refused the token");
    expect(((await h.call(user(), "GET", "/v1/integrations/github/status")).body as { connected: boolean }).connected).toBe(false);
  });

  it("shows a failed Slack post on the integration status", async () => {
    const sent = await h.cp.ctx.slack.postMessage(h.a.FENCE_TENANT_ID, { text: "test", blocks: [] });
    expect(sent.ok).toBe(false);
    const status = (await h.call(user(), "GET", "/v1/integrations/slack/status")).body as { lastDelivery: { error: string | null } | null; detail: string };
    expect(status.lastDelivery?.error).toBe("channel_not_found");
    expect(status.detail).toContain("failed");

    // Reconnecting clears the stale failure.
    await h.call(user(), "POST", "/v1/integrations/slack/connect", { config: { botToken: GOOD_BOT, channel: "C456" } });
    expect(((await h.call(user(), "GET", "/v1/integrations/slack/status")).body as { lastDelivery: unknown }).lastDelivery).toBeNull();
  });
});
