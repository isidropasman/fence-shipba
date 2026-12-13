import type { SecurityPolicy } from "@immune/enforcer-sdk";
import { CloudflareEnforcer } from "../src/index";

const need = (name: string): string => {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is required`);
  return v;
};
const host = need("CLOUDFLARE_TEST_HOSTNAME");
// The zone can carry production hostnames, so every rule of this run is confined to the test one.
const edge = new CloudflareEnforcer({ token: need("CLOUDFLARE_TOKEN"), zoneId: need("CLOUDFLARE_ZONE_ID"), hostnames: [host] });
const out = (step: string, detail: unknown) => process.stdout.write(`${step}: ${JSON.stringify(detail)}\n`);
const browser = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const probeAgent = "immune-origin-probe/1.0";
const status = async (path: string, init: { method?: string; userAgent?: string } = {}) =>
  (
    await fetch(`https://${host}${path}${path.includes("?") ? "&" : "?"}t=${Date.now()}`, {
      method: init.method ?? "GET",
      headers: { "user-agent": init.userAgent ?? browser },
      redirect: "manual",
    })
  ).status;
const until = async (probe: () => Promise<number>, want: (s: number) => boolean) => {
  const started = Date.now();
  for (;;) {
    const s = await probe();
    if (want(s) || Date.now() - started > 90_000) return { status: s, ms: Date.now() - started, reached: want(s) };
    await new Promise((r) => setTimeout(r, 1500));
  }
};
const base = { revision: 1, mode: "enforce", priority: 500, onMissingContext: "no-match" } as const;
const quarantine: SecurityPolicy = {
  ...base,
  id: "live-verify-quarantine",
  title: "Live verification: quarantine export endpoint",
  category: "endpoint-quarantine",
  scope: { methods: ["GET"], routes: ["/api/invoices/export"] },
  action: { type: "quarantine" },
};
const userAgent: SecurityPolicy = {
  ...base,
  id: "live-verify-user-agent",
  title: "Live verification: user agent",
  category: "application",
  scope: {},
  action: { type: "deny" },
  conditions: { field: "request.userAgent", operator: "contains", value: "immune-origin-probe" },
};

out("capabilities", await edge.capabilities());
const open = { export: await status("/api/invoices/export"), health: await status("/api/health") };
out("before", open);
try {
  out("deploy-quarantine", await edge.deployPolicy(quarantine));
  out("blocked-after", await until(() => status("/api/invoices/export"), (s) => s === 403));
  out("bypass-attempts", {
    upperCase: await status("/API/Invoices/Export"),
    trailingSlash: await status("/api/invoices/export/"),
    head: await status("/api/invoices/export", { method: "HEAD" }),
  });
  out("unaffected", { health: await status("/api/health"), postExport: await status("/api/invoices/export", { method: "POST" }) });
  out("reconcile", await edge.reconcile(quarantine));
} finally {
  out("rollback-quarantine", await edge.rollbackPolicy(quarantine.id));
}
out("restored-after", await until(() => status("/api/invoices/export"), (s) => s === open.export));
out("final-status", await edge.getPolicyStatus(quarantine.id));

try {
  out("deploy-user-agent", await edge.deployPolicy(userAgent));
  out("probe-blocked", await until(() => status("/api/health", { userAgent: probeAgent }), (s) => s === 403));
  out("browser-unaffected", await status("/api/health"));
} finally {
  out("rollback-user-agent", await edge.rollbackPolicy(userAgent.id));
}
out("probe-restored", await until(() => status("/api/health", { userAgent: probeAgent }), (s) => s === open.health));
out("final-status-user-agent", await edge.getPolicyStatus(userAgent.id));
