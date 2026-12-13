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
const status = async (path: string, method = "GET") => (await fetch(`${base}${path}?t=${Date.now()}`, { method, redirect: "manual" })).status;
const until = async (path: string, want: (s: number) => boolean) => {
  const started = Date.now();
  for (;;) {
    const s = await status(path);
    if (want(s)) return { status: s, ms: Date.now() - started };
    if (Date.now() - started > 90_000) return { status: s, ms: Date.now() - started, timedOut: true };
    await new Promise((r) => setTimeout(r, 1500));
  }
};

const policy: SecurityPolicy = {
  id: "live-verify-quarantine",
  revision: 1,
  title: "Live verification: quarantine synthetic export endpoint",
  category: "endpoint-quarantine",
  scope: { methods: ["GET"], routes: ["/api/invoices/export"] },
  action: { type: "quarantine" },
  mode: "enforce",
  priority: 500,
  onMissingContext: "no-match",
};

out("capabilities", await edge.capabilities());
out("before", { export: await status("/api/invoices/export"), health: await status("/api/health") });
out("validate", await edge.validatePolicy(policy));
out("deploy", await edge.deployPolicy(policy));
out("blocked-after", await until("/api/invoices/export", (s) => s === 403));
out("bypass-attempts", {
  upperCase: await status("/API/Invoices/Export"),
  trailingSlash: await status("/api/invoices/export/"),
  head: await status("/api/invoices/export", "HEAD"),
});
out("unaffected", { health: await status("/api/health"), postExport: await status("/api/invoices/export", "POST") });
out("reconcile", await edge.reconcile(policy));
out("rollback", await edge.rollbackPolicy(policy.id));
out("restored-after", await until("/api/invoices/export", (s) => s === 200));
out("final-status", await edge.getPolicyStatus(policy.id));
