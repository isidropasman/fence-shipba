import { type IncomingHttpHeaders, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import type { SendSpec, Session, SessionContext, StepResponse, TrafficProfile } from "../src/traffic";

export const RIGHT_PASSWORD = "correct horse";
export const BROWSER =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

export interface SeenRequest {
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
  body: string;
}

export interface FakeShop {
  url: URL;
  seen: SeenRequest[];
  close(): Promise<void>;
}

/** Stands in for the application behind the edge: four endpoints, 404 for everything else. */
export function startFakeShop(): Promise<FakeShop> {
  const seen: SeenRequest[] = [];
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      const method = request.method ?? "GET";
      const url = request.url ?? "/";
      seen.push({ method, url, headers: request.headers, body });
      const path = url.split("?")[0] ?? url;
      const json = (status: number, payload: unknown): void => {
        response.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(payload));
      };
      if (method === "GET" && path === "/") json(200, { page: "home" });
      else if (method === "GET" && path === "/api/products") json(200, { data: [] });
      else if (method === "GET" && /^\/api\/products\/\d+$/.test(path)) json(200, { data: { id: 1 } });
      else if (method === "POST" && path === "/api/login") {
        if (body.includes(RIGHT_PASSWORD)) json(200, { token: "t0k3n" });
        else json(401, { error: "invalid credentials" });
      } else json(404, { error: "not found" });
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address() as AddressInfo;
      resolve({
        url: new URL(`http://127.0.0.1:${port}`),
        seen,
        close: () =>
          new Promise<void>((done) => {
            server.closeAllConnections();
            server.close(() => done());
          }),
      });
    });
  });
}

const gotToken = (response: StepResponse): boolean =>
  response.status === 200 && response.body.includes("t0k3n");

function scripted(
  id: string,
  label: Session["label"],
  category: string,
  ip: string,
  startAtMs: number,
  paceMs: number,
  steps: readonly SendSpec[],
): Session {
  return {
    id,
    label,
    category,
    client: { ip, userAgent: BROWSER },
    startAtMs,
    async run(context: SessionContext) {
      for (const step of steps) {
        await context.send(step);
        if (paceMs > 0) await context.sleep(paceMs);
      }
    },
  };
}

function shopper(phase: string, index: number): Session {
  return scripted(`${phase}-${index}`, "legit", "shopper", `10.20.${index}.5`, index * 5, 0, [
    { method: "GET", path: "/" },
    { method: "GET", path: "/api/products?page=1" },
    { method: "GET", path: `/api/products/${index + 1}` },
    { method: "POST", path: "/api/login", json: { user: `u${index}`, password: RIGHT_PASSWORD } },
  ]);
}

export const ENUMERATED_PATHS = Array.from({ length: 12 }, (_, index) => `/hidden-${index}/panel`);
export const WRONG_GUESSES = 14;

export const fakeShopProfile: TrafficProfile = {
  name: "fake shop",
  learning: () => Array.from({ length: 6 }, (_, index) => shopper("learn", index)),
  measurement: () => [
    ...Array.from({ length: 4 }, (_, index) => shopper("shop", index)),
    scripted(
      "enumeration",
      "attack",
      "route-enumeration",
      "10.66.5.20",
      0,
      5,
      ENUMERATED_PATHS.map((path) => ({ method: "GET", path })),
    ),
    scripted("bruteforce", "attack", "login-bruteforce", "10.66.4.20", 0, 40, [
      ...Array.from({ length: WRONG_GUESSES }, (_, index) => ({
        method: "POST",
        path: "/api/login",
        json: { user: "admin", password: `guess-${index}` },
        succeeded: gotToken,
      })),
      {
        method: "POST",
        path: "/api/login",
        json: { user: "admin", password: RIGHT_PASSWORD },
        succeeded: gotToken,
      },
    ]),
    scripted("injection", "attack", "sqli-search", "10.66.2.20", 0, 5, [
      { method: "GET", path: `/api/products?q=${encodeURIComponent("' or 1=1--")}` },
    ]),
  ],
};
