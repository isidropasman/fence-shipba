import { once } from "node:events";
import { createServer } from "node:http";

export interface FakeVercel {
  rules: Record<string, unknown>[];
  writes: number;
  /** When set, every write answers with this HTTP status. */
  failWrites: number | null;
  fetch: typeof fetch;
  close(): Promise<void>;
}

/** The Vercel Firewall REST surface the enforcer uses, as in packages/enforcer-vercel/test, with rule ids per insert. */
export async function startFakeVercel(token: string, projectId: string): Promise<FakeVercel> {
  const state: Pick<FakeVercel, "rules" | "writes" | "failWrites"> = { rules: [{ id: "customer", name: "custom", active: true, action: "skip" }], writes: 0, failWrites: null };
  let seq = 0;
  const server = createServer(async (req, res) => {
    res.setHeader("Content-Type", "application/json");
    const send = (value: unknown) => res.end(JSON.stringify(value));
    if (req.headers.authorization !== `Bearer ${token}`) return res.writeHead(403).end();
    let raw = "";
    for await (const chunk of req) raw += String(chunk);
    const body: Record<string, unknown> = raw ? JSON.parse(raw) : {};
    const root = "/v1/security/firewall/config";
    const query = `?projectId=${projectId}`;
    if (req.url === `${root}/active${query}` && req.method === "GET") return send({ firewallEnabled: true, rules: state.rules });
    if (req.url === root + query && req.method === "PATCH") {
      if (state.failWrites !== null) return res.writeHead(state.failWrites).end();
      state.writes++;
      if (body.action === "rules.insert" && body.id === null && typeof body.value === "object") {
        state.rules.push({ ...body.value, id: `rule-${++seq}`, valid: true });
        return send({});
      }
      if (body.action === "rules.remove" && typeof body.id === "string" && body.value === null) {
        const index = state.rules.findIndex((r) => r.id === body.id);
        if (index >= 0) state.rules.splice(index, 1);
        return send({});
      }
    }
    res.writeHead(404).end();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("fake vercel: no port");
  return Object.assign(state, {
    fetch: (async (url, init) => {
      const u = new URL(String(url));
      return fetch(`http://127.0.0.1:${address.port}${u.pathname}${u.search}`, init);
    }) satisfies typeof fetch,
    async close() {
      server.closeAllConnections();
      server.close();
    },
  });
}
