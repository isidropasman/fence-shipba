import { INTEGRATIONS } from "@/lib/integration-catalog";
import type { Integrations } from "@/lib/types";
import { ConnectIntegration } from "./app-client";
import { Badge } from "./ui";

export function adapterStatus(key: (typeof INTEGRATIONS)[number]["key"], state: Integrations): { label: string; tone: "ok" | "warn" | "neutral" | "danger" } {
  if (key === "slack") {
    if (state.slack.mode === "web-api" && state.slack.lastDelivery?.error) return { label: `last post failed · ${state.slack.lastDelivery.error}`, tone: "danger" };
    if (state.slack.mode === "web-api" && state.slack.connected) return { label: "live · Slack Web API", tone: "ok" };
    return { label: "local adapter · outbox only", tone: "warn" };
  }
  return state[key].connected ? { label: "live · connected", tone: "ok" } : { label: "not configured", tone: "neutral" };
}

export function IntegrationList({ state, controlPlaneUrl }: { state: Integrations; controlPlaneUrl: string }) {
  return (
    <div className="stack">
      {INTEGRATIONS.map((info) => {
        const status = adapterStatus(info.key, state);
        const connected = info.key === "slack" ? state.slack.mode === "web-api" && state.slack.connected : state[info.key].connected;
        return (
          <div key={info.key} className="panel">
            <div className="panel-head">
              <div className="row"><h3>{info.name}</h3><Badge tone={status.tone}>{status.label}</Badge>{info.key === "slack" && state.slack.channel ? <Badge mono>{state.slack.channel}</Badge> : null}</div>
            </div>
            <div className="panel-body grid g2">
              <div className="stack sm">
                <div className="faint small">What it enables</div>
                <span>{info.enables}</span>
                <span className="dim small">{info.activation}</span>
                {info.key === "slack" ? (
                  <div className="stack sm">
                    <div className="faint small">Slack app settings (both URLs must be reachable from Slack over HTTPS)</div>
                    <span className="small">Interactivity &amp; Shortcuts, Request URL: <span className="mono">{controlPlaneUrl}/v1/integrations/slack/interactions</span></span>
                    <span className="small">Event Subscriptions, Request URL: <span className="mono">{controlPlaneUrl}/v1/integrations/slack/events</span></span>
                    <span className="faint small">Invite the bot to the channel (/invite @your-app) before connecting.</span>
                  </div>
                ) : null}
              </div>
              <div className="stack sm">
                <div className="faint small">Exact permissions requested</div>
                {info.permissions === null ? <span className="dim">The integration package has not declared its permission list yet, so none is shown here. Review the token you supply.</span> : (
                  info.permissions.map((p) => (
                    <div key={p.name}><Badge mono tone={p.access === "write" ? "warn" : "neutral"}>{p.name}</Badge> <span className="faint small">{p.access}{p.optional ? " · optional" : ""}</span> <span className="dim">— {p.reason}</span></div>
                  ))
                )}
                <ConnectIntegration info={{ key: info.key, name: info.name, configFields: info.configFields }} connected={connected} />
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}
