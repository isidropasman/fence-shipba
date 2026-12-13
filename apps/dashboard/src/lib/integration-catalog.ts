export interface IntegrationInfo {
  key: "slack" | "github" | "cloudflare" | "vercel";
  name: string;
  enables: string;
  /** null = the owning package has not declared its permission list; the UI says so instead of guessing. */
  permissions: { name: string; access: "read" | "write"; reason: string; optional?: boolean }[] | null;
  configFields: { key: string; label: string; secret: boolean; placeholder?: string }[];
  activation: string;
}

// Permission rows mirror what the owning packages declare (integration-slack SLACK_REQUESTED_PERMISSIONS,
// enforcer-cloudflare / enforcer-vercel capability discovery). Keep them in sync when those change.
export const INTEGRATIONS: IntegrationInfo[] = [
  {
    key: "slack",
    name: "Slack",
    enables: "Incident notifications, interactive approval requests and the learning digest in one channel.",
    permissions: [{ name: "chat:write", access: "write", reason: "Post incident notifications, approval requests and digests to the channel Fence is invited to, and edit its own messages." }],
    configFields: [
      { key: "botToken", label: "Bot token", secret: true, placeholder: "xoxb-…" },
      { key: "signingSecret", label: "Signing secret", secret: true },
      { key: "channel", label: "Channel", secret: false, placeholder: "#security" },
    ],
    activation: "Without a bot token Fence uses the local outbox adapter: messages are captured by the control plane and shown below, never sent to Slack.",
  },
  {
    key: "github",
    name: "GitHub",
    enables: "Remediation pull requests and linking fixed deployments to commits. Pull requests are never created unless the authority matrix allows “Create pull requests”.",
    permissions: null,
    configFields: [{ key: "token", label: "Installation token", secret: true }, { key: "repository", label: "Repository", secret: false, placeholder: "owner/name" }],
    activation: "Not connected means remediation context is still available in the dashboard and through MCP; no pull request is opened.",
  },
  {
    key: "cloudflare",
    name: "Cloudflare WAF",
    enables: "Mirrors edge-representable deny policies into Fence-owned custom rules (ref prefix fence:). Policies that need identity or session context stay in the runtime agent.",
    permissions: [
      { name: "rulesets:read", access: "read", reason: "Discover capabilities and reconcile Fence-owned rules." },
      { name: "rulesets:write", access: "write", reason: "Create, update and roll back Fence-owned custom rules only.", optional: true },
    ],
    configFields: [{ key: "token", label: "API token", secret: true }, { key: "zoneId", label: "Zone ID", secret: false }, { key: "hostnames", label: "Hostnames (optional, comma-separated, for shared zones)", secret: false, placeholder: "app.example.com" }],
    activation: "Read-only tokens are accepted: Fence then reports what it would deploy without writing.",
  },
  {
    key: "vercel",
    name: "Vercel Firewall",
    enables: "Mirrors edge-representable deny policies into Vercel Firewall rules for the project.",
    permissions: [
      { name: "firewall:read", access: "read", reason: "Discover capabilities and reconcile Fence-owned rules." },
      { name: "firewall:write", access: "write", reason: "Create, update and roll back Fence-owned rules only.", optional: true },
    ],
    configFields: [{ key: "token", label: "Access token", secret: true }, { key: "projectId", label: "Project ID", secret: false }, { key: "teamId", label: "Team ID (optional)", secret: false }],
    activation: "Read-only tokens are accepted: Fence then reports what it would deploy without writing.",
  },
];
