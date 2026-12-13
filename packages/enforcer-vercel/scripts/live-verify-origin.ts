import type { SecurityPolicy } from "@immune/enforcer-sdk";
import { VercelEnforcer } from "../src/index";

const need = (name: string): string => {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is required`);
  return v;
};
const base = need("VERCEL_TEST_URL").replace(/\/$/, "");
const edge = new VercelEnforcer({ token: need("VERCEL_TOKEN"), projectId: need("VERCEL_PROJECT_ID"), teamId: process.env.VERCEL_TEAM_ID });
const out = (step: string, detail: unknown) => process.stdout.write(`${step}: ${JSON.stringify(detail)}\n`);
const probeAgent = "immune-origin-probe/1.0";
const status = async (userAgent: string) =>
  (await fetch(`${base}/api/health?t=${Date.now()}`, { headers: { "user-agent": userAgent }, redirect: "manual" })).status;
const until = async (userAgent: string, want: number) => {
  const started = Date.now();
  for (;;) {
    const s = await status(userAgent);
    if (s === want || Date.now() - started > 90_000) return { status: s, ms: Date.now() - started };
    await new Promise((r) => setTimeout(r, 1500));
  }
};
const deny = (id: string, conditions: SecurityPolicy["conditions"]): SecurityPolicy => ({
  id,
  revision: 1,
  title: `Live verification: ${id}`,
  category: "application",
  scope: {},
  action: { type: "deny" },
  mode: "enforce",
  priority: 500,
  onMissingContext: "no-match",
  conditions,
});

const userAgent = deny("live-origin-user-agent", { field: "request.userAgent", operator: "contains", value: "immune-origin-probe" });
out("before", { probe: await status(probeAgent), browser: await status("Mozilla/5.0") });
out("deploy-user-agent", await edge.deployPolicy(userAgent));
out("probe-blocked", await until(probeAgent, 403));
out("browser-unaffected", await status("Mozilla/5.0"));
out("rollback-user-agent", await edge.rollbackPolicy(userAgent.id));
out("probe-restored", await until(probeAgent, 200));

// Documentation ranges and a country/AS this probe never comes from: the point is whether Vercel accepts the rule shape.
const accepted: SecurityPolicy[] = [
  deny("live-origin-country", { field: "request.country", operator: "in", value: ["KP"] }),
  deny("live-origin-cidr", { field: "request.ip", operator: "in-cidr", value: ["203.0.113.0/24", "2001:db8::/32"] }),
  deny("live-origin-asn", { field: "request.asn", operator: "in", value: ["64496"] }),
];
for (const policy of accepted) {
  out(`deploy-${policy.id}`, await edge.deployPolicy(policy));
  out(`status-${policy.id}`, await edge.getPolicyStatus(policy.id));
  out(`still-open-${policy.id}`, await status("Mozilla/5.0"));
  out(`rollback-${policy.id}`, await edge.rollbackPolicy(policy.id));
}
