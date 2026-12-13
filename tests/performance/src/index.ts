import { fork } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { Agent, createServer, get } from "node:http";
import { arch, cpus, platform, release, totalmem } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { compilePolicies, evaluate } from "@immune/policy-engine";
import type { BundledPolicy, EvaluationContext } from "@immune/policy-schema";
import { generateSigningKey, newNonce, signBundle } from "@immune/security";

const policies: BundledPolicy[] = Array.from({ length: 50 }, (_, i) => ({
  id: `bench-${i}`,
  revision: 1,
  category: "application",
  title: "bench",
  priority: 500,
  scope: { methods: ["GET"], routes: [i < 10 ? "/users/:id" : `/resource${i}/:id`] },
  conditions: { field: "request.query.mode", operator: "equals", value: "private" },
  action: { type: "deny" },
  mode: "enforce",
  onMissingContext: "no-match",
}));
const key = generateSigningKey();
const now = Date.now();
const signed = signBundle(
  {
    policies,
    tenantId: "bench",
    applicationId: "bench",
    revision: 1,
    schemaVersion: 1,
    notBefore: now,
    issuedAt: now,
    expiresAt: now + 3600000,
    nonce: newNonce(),
    minAgentVersion: "0.1.0",
    protectionPaused: false,
  },
  key,
);
let bytes = 0;
let batches = 0;
const plane = createServer((req, res) => {
  if (req.url === "/v1/agents/register") {
    req.resume();
    res.end(
      JSON.stringify({
        agentId: "bench",
        tenantId: "bench",
        pseudonymKey: "benchmark",
        trustedKeys: { [key.keyId]: { alg: key.alg, publicKeyPem: key.publicKeyPem } },
        pollIntervalMs: 1000,
        heartbeatMs: 2000,
        telemetryFlushMs: 10,
      }),
    );
  } else if (req.url?.endsWith("after=0")) res.end(JSON.stringify(signed));
  else if (req.url === "/v1/telemetry") {
    req.on("data", (b: Buffer) => {
      bytes += b.length;
    });
    req.on("end", () => {
      batches++;
      res.writeHead(202).end();
    });
  } else {
    req.resume();
    res.writeHead(204).end();
  }
});
const concurrency = 16;
const count = 40000;
function stats(times: number[]) {
  times.sort((a, b) => a - b);
  return [0.5, 0.95, 0.99].map((q) => times[Math.ceil(times.length * q) - 1]!.toFixed(3));
}
function micro() {
  const set = compilePolicies(policies);
  const ctx: EvaluationContext = {
    now,
    request: { method: "GET", path: "/users/1", query: { mode: "public" } },
  };
  const values: number[] = [];
  for (let i = -20000; i < 100000; i++) {
    const start = performance.now();
    const decision = evaluate(set, ctx, "request");
    const elapsed = performance.now() - start;
    if (decision.action !== "allow") throw new Error("Unexpected block");
    if (i >= 0) values.push(elapsed * 1000);
  }
  return stats(values);
}
async function load(port: number, n: number, agent: Agent) {
  const times: number[] = [];
  let index = 0;
  const start = performance.now();
  await Promise.all(
    Array.from({ length: concurrency }, async (_, id) => {
      while (index++ < n) {
        const t = performance.now();
        await new Promise<void>((resolve, reject) => {
          get({ host: "127.0.0.1", port, path: `/users/${id}?mode=public`, agent }, (res) => {
            res.on("error", reject);
            res.on("end", () =>
              res.statusCode === 200 ? resolve() : reject(new Error("Unexpected HTTP status")),
            );
            res.resume();
          }).on("error", reject);
        });
        times.push(performance.now() - t);
      }
    }),
  );
  return { times, rps: Math.round((n * 1000) / (performance.now() - start)) };
}
async function run(enabled: boolean, url: string, cache: string) {
  const child = fork(new URL("./server.mjs", import.meta.url), [], {
    execArgv: enabled ? ["--import", "@immune/node/register"] : [],
    env: {
      ...process.env,
      IMMUNE_CONTROL_PLANE_URL: url,
      IMMUNE_CACHE_DIR: cache,
      IMMUNE_API_KEY: "benchmark",
      IMMUNE_APP_ID: "bench",
      IMMUNE_BENCH: enabled ? "1" : "0",
    },
  });
  const agent = new Agent({ keepAlive: true, maxSockets: concurrency });
  async function sample() {
    child.send("sample");
    const [result] = await once(child, "message", { signal: AbortSignal.timeout(10000) });
    return result as { cpu: NodeJS.CpuUsage; rss: number; dropped: number };
  }
  try {
    const [port] = await once(child, "message", { signal: AbortSignal.timeout(15000) });
    if (typeof port !== "number") throw new Error("Invalid port");
    await load(port, 5000, agent);
    const before = await sample();
    bytes = 0;
    batches = 0;
    const { times, rps } = await load(port, count, agent);
    const after = await sample();
    const cpu = (after.cpu.user - before.cpu.user + after.cpu.system - before.cpu.system) / count;
    return {
      latency: stats(times),
      rps,
      rss: (after.rss / 1048576).toFixed(1),
      cpu: cpu.toFixed(2),
      batches,
      bytes,
      dropped: after.dropped - before.dropped,
    };
  } finally {
    agent.destroy();
    child.kill();
  }
}
plane.listen(0, "127.0.0.1");
await once(plane, "listening");
const address = plane.address();
if (!address || typeof address === "string") throw new Error("Missing address");
const url = `http://127.0.0.1:${address.port}`;
const cache = await mkdtemp(join(process.cwd(), ".immune-bench-"));
try {
  const base = await run(false, url, cache);
  const protectedRun = await run(true, url, cache);
  const evaluation = micro();
  const delta = (Number(protectedRun.latency[2]) - Number(base.latency[2])).toFixed(3);
  const row = (label: string, r: typeof base) =>
    `| ${[label, ...r.latency, r.rps, r.rss, r.cpu].join(" | ")} |`;
  const output = [
    "# Benchmark local de Immune",
    "",
    "Para repetirlo desde la raíz, ejecutá `pnpm --filter @immune/performance bench`. El comando vuelve a generar este archivo.",
    "",
    [
      process.version,
      platform(),
      release(),
      arch(),
      cpus()[0]?.model,
      `${cpus().length} CPU lógicas`,
      `${(totalmem() / 1073741824).toFixed(1)} GiB RAM`,
    ].join(" · "),
    "",
    "Dos procesos Express idénticos, en serie. Primero el control y después el preload ESM. Cada uno recibe 5.000 requests de calentamiento y 40.000 medidos con 16 conexiones HTTP keep-alive en loopback, sin pipelining. GET /users/:id?mode=public devuelve JSON. Cada conexión usa un ID de sesión estable. Con Immune se carga un bundle firmado con 50 reglas GET, 10 rutas aplicables y una condición de query que no bloquea. Se ejecutan los hooks de request e identidad sin perfil conductual.",
    "",
    "| Variante | p50 ms | p95 ms | p99 ms | req/s | RSS final MiB | CPU µs/req |",
    "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    row("Express", base),
    row("Express + Immune", protectedRun),
    "",
    `La diferencia de p99 fue de ${delta} ms. La CPU es la suma de tiempo de usuario y sistema del servidor. El RSS corresponde al proceso completo al final de la muestra.`,
    "",
    `El receptor HTTP local contó ${protectedRun.batches} lotes y ${protectedRun.bytes} bytes de telemetría durante la ventana medida. El agente registró ${protectedRun.dropped} descartes. El intervalo de envío fue de 10 ms. El costo de exportar está incluido en la variante protegida.`,
    "",
    `Microbenchmark de evaluate() con las mismas 50 reglas, 20.000 iteraciones de calentamiento y 100.000 medidas con performance.now(). Los percentiles p50, p95 y p99 fueron ${evaluation.join(" / ")} µs, respectivamente.`,
    "",
    "Una corrida en una máquina compartida. El cliente y el plano de control de prueba comparten proceso. Las cifras incluyen la competencia local por CPU y no estiman latencia de red externa.",
    "",
  ].join("\n");
  await writeFile(new URL("../RESULTS.md", import.meta.url), output);
  process.stdout.write(output);
} finally {
  plane.close();
  plane.closeAllConnections();
  await rm(cache, { recursive: true, force: true });
}
