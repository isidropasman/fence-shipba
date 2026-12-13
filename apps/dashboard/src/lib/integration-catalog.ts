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
      { key: "channel", label: "Channel ID", secret: false, placeholder: "C0123ABCDEF (channel details > About)" },
    ],
    activation: "Without a bot token Fence uses the local outbox adapter: messages are captured by the control plane and shown below, never sent to Slack.",
  },
  {
    key: "github",
    name: "GitHub",
    enables: "Remediation pull requests and linking fixed deployments to commits. Pull requests are never created unless the authority matrix allows “Create pull requests”.",
    // Names as in GitHub's fine-grained token form. Fence pushes a fix branch, so contents needs write.
    permissions: [
      { name: "Metadata", access: "read", reason: "Identify the repository and its default branch." },
      { name: "Contents", access: "write", reason: "Read manifests and lockfiles, and push the branch with the dependency fix." },
      { name: "Pull requests", access: "write", reason: "Open the remediation pull request. Fence never merges." },
    ],
    configFields: [{ key: "token", label: "Fine-grained access token", secret: true, placeholder: "github_pat_…" }, { key: "repository", label: "Repository", secret: false, placeholder: "owner/name" }],
    activation: "Use a fine-grained token limited to this repository; GitHub App installation tokens expire after an hour. Not connected means remediation context is still available in the dashboard and through MCP; no pull request is opened.",
  },
  {
    key: "cloudflare",
    name: "Cloudflare WAF",
    enables: "Mirrors edge-representable deny policies into Fence-owned custom rules (ref prefix fence:). Policies that need identity or session context stay in the runtime agent.",
    // Names as in Cloudflare's API token form (Zone permissions, scoped to the one zone).
    permissions: [
      { name: "Zone WAF Read", access: "read", reason: "Read the zone's custom rules to discover capabilities and reconcile Fence-owned rules." },
      { name: "Zone Read", access: "read", reason: "Read the zone plan to estimate the rule limit." },
      { name: "Zone WAF Write", access: "write", reason: "Create, update and roll back Fence-owned custom rules only.", optional: true },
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
