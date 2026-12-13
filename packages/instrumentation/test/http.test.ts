import { execFileSync } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer, get } from "node:https";
import { join } from "node:path";
import { expect, it } from "vitest";
import { patchServers } from "../src/index";
it("intercepts HTTPS and restores native listeners on teardown", async () => {
  const dir = await mkdtemp(join(process.cwd(), ".immune-test-"));
  let visits = 0;
  const undo = patchServers((req, res, next) => {
    visits++;
    if (req.url === "/blocked") res.writeHead(403).end();
    else next();
  });
  try {
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=localhost",
        "-days",
        "1",
        "-keyout",
        "key.pem",
        "-out",
        "cert.pem",
      ],
      { cwd: dir, stdio: "ignore" },
    );
    const server = createServer(
      { key: await readFile(join(dir, "key.pem")), cert: await readFile(join(dir, "cert.pem")) },
      (_, res) => res.end("ok"),
    );
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    try {
      const address = server.address();
      if (!address || typeof address === "string") throw new Error("Missing address");
      const run = (path: string) =>
        new Promise<number | undefined>((resolve, reject) =>
          get(
            { hostname: "127.0.0.1", port: address.port, path, rejectUnauthorized: false, agent: false },
            (res) => {
              res.resume();
              resolve(res.statusCode);
            },
          ).on("error", reject),
        );
      expect(await run("/blocked")).toBe(403);
      expect(await run("/ok")).toBe(200);
      undo();
      expect(await run("/blocked")).toBe(200);
      expect(visits).toBe(2);
    } finally {
      server.close();
      server.closeAllConnections();
    }
  } finally {
    undo();
    await rm(dir, { recursive: true, force: true });
  }
});
