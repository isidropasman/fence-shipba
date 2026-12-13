import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";
import type { BehavioralEvent } from "../../../packages/shared-types/src/index";

export const start = Date.UTC(2026, 0, 1);
export const split = start + 23 * 86400000;
export function generateDataset(seed = 817) {
  let state = seed >>> 0;
  function random() {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0;
    return state / 4294967296;
  }
  const integer = (n: number) => Math.floor(random() * n);
  const events: BehavioralEvent[] = [];
  const labels = new Map<string, "legitimate" | "malicious">();
  const novel = new Set<string>();
  const roles = ["accountant", "admin", "support", "viewer", "integration"] as const;
  const workflows = {
    login: ["POST", "/login"],
    list: ["GET", "/invoices"],
    view: ["GET", "/invoices/:id"],
    export: ["POST", "/invoices/export"],
    settings: ["GET", "/settings"],
    ticket: ["GET", "/tickets/:id"],
    sync: ["POST", "/sync"],
    preview: ["GET", "/invoices/preview"],
  } as const;
  for (let day = 0; day < 30; day++) {
    for (let i = 0; i < (day < 23 ? 180 : 190); i++) {
      const attack = i >= 180;
      const role = attack ? "accountant" : roles[integer(roles.length)]!;
      const service = role === "integration";
      const sessionId = `p_${createHash("sha256").update(`${seed}-d${day}-s${i}`).digest("base64url").slice(0, 22)}`;
      const userId = `${role}-${integer(service ? 4 : 90)}`;
      const isNovel = day >= 23 && !attack && !service && random() < 0.12;
      if (isNovel) novel.add(sessionId);
      labels.set(sessionId, attack ? "malicious" : "legitimate");
      const hour = attack && random() < 0.8 ? 2 : service ? integer(24) : 8 + integer(10);
      let timestamp = start + day * 86400000 + hour * 3600000 + integer(1800000);
      let index = 0;
      function emit(action: keyof typeof workflows, gap: number) {
        timestamp += gap;
        const [method, normalizedRoute] = workflows[action];
        const sensitive = action === "export";
        const resource = action === "view" || action === "ticket";
        const statusCode = random() < (attack ? 0.08 : 0.012) ? 404 : 200;
        events.push({
          tenantId: "fixture",
          applicationId: "ledger",
          deploymentId: day >= 23 ? "v2" : "v1",
          timestamp,
          requestId: `${sessionId}-${index++}`,
          sessionId,
          userId,
          role,
          actorType: service ? "service" : "human",
          method,
          normalizedRoute,
          businessAction: action,
          resourceType: resource ? (action === "ticket" ? "ticket" : "invoice") : undefined,
          resourceId: resource ? String(attack ? index : integer(5000)) : undefined,
          statusCode,
          sensitivity: sensitive ? "high" : "low",
          responseSize: sensitive ? (attack ? 1200000 : 80000) + integer(20000) : 500 + integer(4000),
          durationMs: 10 + integer(350),
          authenticationOutcome: action === "login" ? "success" : undefined,
        });
      }
      emit(service ? "sync" : "login", 0);
      emit("list", 1000 + integer(3000));
      if (role === "admin") emit("settings", integer(120));
      if (role === "support") emit("ticket", 3000);
      const reads = attack ? 9 + integer(35) : service ? 15 + integer(30) : 2 + integer(7);
      for (let j = 0; j < reads; j++)
        emit("view", attack ? 200 + integer(700) : service ? 300 + integer(500) : 4000 + integer(24000));
      if (isNovel) emit("preview", 1000);
      if (attack || ((role === "accountant" || role === "admin") && random() < 0.18))
        emit("export", attack ? 600 : 9000);
    }
  }
  return { events: events.sort((a, b) => a.timestamp - b.timestamp), labels, novel, split };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { events, labels, novel, split } = generateDataset();
  process.stdout.write(
    `${JSON.stringify({ events, labels: Object.fromEntries(labels), novel: [...novel], split })}\n`,
  );
}
