import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { API_KEY, APPLICATION_ID, type ControlPlane, quarantine, startControlPlane } from "./control-plane";
import { type RunningApp, childEnv, freePort, runCommand, startApp } from "./process";
import { type Sandbox, createSandbox, removeSandbox } from "./sandbox";

export type Mode = "preload-cjs" | "esm-initialize";

export interface Target {
  framework: "express" | "fastify" | "next";
  major: number;
  packages: string[];
  build?: string[];
  commands: Record<Mode, string[]>;
  /** Route the agent is expected to report for GET /api/accounts/acme. */
  templateRoute: string;
}

const fixtures = fileURLToPath(new URL("../../../examples/compat-targets", import.meta.url));
const RESTRICTED = "/api/restricted";
const MODES: Mode[] = ["preload-cjs", "esm-initialize"];

async function until(check: () => boolean, timeoutMs: number, app?: RunningApp) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (check()) return true;
    if (app && app.exitCode() !== undefined) return check();
    await delay(50);
  }
  return check();
}

async function reachable(url: string) {
  try {
    await fetch(url, { signal: AbortSignal.timeout(2000) });
    return true;
  } catch {
    return false;
  }
}

export function defineCompatSuite(target: Target) {
  const name = `${target.framework} ${target.major}`;
  describe(name, () => {
    let sandbox: Sandbox | undefined;
    let installed = "not installed";
    const where = (mode?: Mode) =>
      `[${target.framework}@${installed}${mode ? ` · ${mode}` : ""} · node ${process.version}]`;

    beforeAll(async () => {
      const created = await createSandbox({
        label: `${target.framework}${target.major}`,
        tarball: inject("agentTarball"),
        packages: target.packages,
        fixtureDir: join(fixtures, target.framework),
      });
      if (!created.ok) throw new Error(`${where()} ${created.error}`);
      sandbox = created.value;
      installed = created.value.versions[target.framework] ?? installed;
      if (target.build) {
        const built = await runCommand(process.execPath, target.build, {
          cwd: created.value.dir,
          timeoutMs: 300_000,
        });
        if (!built.ok)
          throw new Error(`${where()} build failed (${built.error.reason}):\n${built.error.output}`);
      }
    });
    afterAll(() => removeSandbox(sandbox));

    it("installs the requested major", () => {
      expect(installed.split(".")[0], `${where()} npm resolved a different major`).toBe(String(target.major));
    });

    describe.each(MODES)("%s", (mode) => {
      let plane: ControlPlane | undefined;
      let app: RunningApp | undefined;
      let base = "";

      const observed = () => (plane?.batches ?? []).flatMap((batch) => batch.events);
      const seen = (method: string, route: string, statusCode: number) =>
        observed().some(
          (event) =>
            event.method === method && event.normalizedRoute === route && event.statusCode === statusCode,
        );
      const routes = () => JSON.stringify([...new Set(observed().map((event) => event.normalizedRoute))]);

      beforeAll(async () => {
        if (!sandbox) throw new Error(`${where(mode)} sandbox was not created`);
        const port = await freePort();
        if (!port.ok) throw new Error(`${where(mode)} no free port: ${port.error}`);
        plane = await startControlPlane([quarantine(RESTRICTED)]);
        const cacheDir = join(sandbox.dir, `.immune-${mode}`);
        const agent: Record<string, string> =
          mode === "preload-cjs"
            ? {
                IMMUNE_API_KEY: API_KEY,
                IMMUNE_APP_ID: APPLICATION_ID,
                IMMUNE_CONTROL_PLANE_URL: plane.url,
                IMMUNE_CACHE_DIR: cacheDir,
              }
            : {
                COMPAT_API_KEY: API_KEY,
                COMPAT_APP_ID: APPLICATION_ID,
                COMPAT_CONTROL_PLANE_URL: plane.url,
                COMPAT_CACHE_DIR: cacheDir,
              };
        const running = startApp(target.commands[mode], {
          cwd: sandbox.dir,
          env: childEnv({ ...agent, PORT: String(port.value) }),
        });
        app = running;
        base = `http://127.0.0.1:${port.value}`;
        const active = await until(
          () => plane?.acks.some((ack) => ack.status === "active") ?? false,
          30_000,
          running,
        );
        if (!active)
          throw new Error(
            `${where(mode)} the agent never activated the policy bundle (registrations: ${plane.registrations.length}, acks: ${JSON.stringify(plane.acks)}, control-plane errors: ${JSON.stringify(plane.errors)}, exit: ${running.exitCode()}).\nApp output:\n${running.output()}`,
          );
        const deadline = Date.now() + 30_000;
        while (!(await reachable(`${base}/api/ok`))) {
          if (running.exitCode() !== undefined || Date.now() > deadline)
            throw new Error(
              `${where(mode)} the app never listened on ${base} (exit: ${running.exitCode()}).\nApp output:\n${running.output()}`,
            );
          await delay(100);
        }
      });
      afterAll(async () => {
        await app?.stop();
        await plane?.close();
      });

      it("registers and inventories the framework with its installed version", () => {
        const frameworks = plane?.registrations[0]?.frameworks ?? [];
        expect(
          frameworks,
          `${where(mode)} the registration inventory does not report ${target.framework}@${installed}; reported: ${JSON.stringify(frameworks)}`,
        ).toContainEqual({ name: target.framework, version: installed });
      });

      it("serves an unrestricted endpoint through the framework handler", async () => {
        const response = await fetch(`${base}/api/ok`);
        expect(response.status, `${where(mode)} GET /api/ok`).toBe(200);
        expect(await response.json(), `${where(mode)} GET /api/ok body`).toEqual({ handler: "ok" });
      });

      it("blocks the quarantined endpoint before the handler runs", async () => {
        const response = await fetch(`${base}${RESTRICTED}`);
        const body: unknown = await response.json();
        expect(
          response.status,
          `${where(mode)} the agent did not hook the HTTP server: GET ${RESTRICTED} was not blocked, body ${JSON.stringify(body)}`,
        ).toBe(503);
        expect(body, `${where(mode)} blocked response body`).toMatchObject({ error: "request_blocked" });
        expect(response.headers.get("retry-after"), `${where(mode)} retry-after header`).toBeTruthy();
        const enforced = await until(
          () =>
            (plane?.batches ?? [])
              .flatMap((batch) => batch.enforcement)
              .some((record) => record.policyId === "compat-quarantine" && record.enforced),
          10_000,
        );
        expect(enforced, `${where(mode)} no enforced record reached the control plane`).toBe(true);
      });

      it("observes the endpoints it serves", async () => {
        await fetch(`${base}/api/ok`);
        await fetch(`${base}/api/items/42`);
        await fetch(`${base}${RESTRICTED}`);
        const all = await until(
          () =>
            seen("GET", "/api/ok", 200) && seen("GET", "/api/items/:id", 200) && seen("GET", RESTRICTED, 503),
          10_000,
        );
        expect(all, `${where(mode)} telemetry is missing endpoints; routes observed: ${routes()}`).toBe(true);
        expect(
          plane?.errors,
          `${where(mode)} the agent sent payloads the control-plane contract rejects`,
        ).toEqual([]);
      });

      it("reports the route template of a named parameter", async () => {
        const response = await fetch(`${base}/api/accounts/acme`);
        expect(response.status, `${where(mode)} GET /api/accounts/acme`).toBe(200);
        const template = await until(() => seen("GET", target.templateRoute, 200), 10_000);
        expect(
          template,
          `${where(mode)} expected route ${target.templateRoute} for GET /api/accounts/acme; routes observed: ${routes()}`,
        ).toBe(true);
      });
    });
  });
}
