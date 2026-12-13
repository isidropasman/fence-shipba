import { expect, it } from "vitest";
import { BatchExporter, RingBuffer, normalizeRoute, privateIds } from "../src/index";

it("overwrites the oldest items and counts drops", () => {
  const q = new RingBuffer<number>(3);
  for (let i = 0; i < 10000; i++) q.push(i);
  expect(q.peek(5)).toEqual([9997, 9998, 9999]);
  expect(q.dropped).toBe(9997);
});
it("acknowledges only items still present from the exported batch", async () => {
  const q = new BatchExporter<number>(
    async () => {
      q.push(3);
      q.push(4);
      return true;
    },
    { capacity: 3, batchSize: 2 },
  );
  q.push(1);
  q.push(2);
  await q.flush();
  expect(q.queue.peek(3)).toEqual([3, 4]);
});
it("backs off, opens the breaker, retries and reports losses once", async () => {
  let now = 0;
  const calls: number[] = [];
  const q = new BatchExporter<number>(
    async (_, d) => {
      calls.push(d);
      return calls.length >= 3;
    },
    { capacity: 1, now: () => now, backoffMs: 10, threshold: 2, cooldownMs: 100 },
  );
  q.push(1);
  q.push(2);
  await q.flush();
  await q.flush();
  now = 10;
  await q.flush();
  now = 109;
  await q.flush();
  expect(calls).toEqual([1, 1]);
  now = 110;
  await q.flush();
  q.push(3);
  await q.flush();
  expect(calls).toEqual([1, 1, 1, 0]);
});
it("times out even if a transport ignores abort", async () => {
  const q = new BatchExporter<number>(() => new Promise(() => {}), { timeoutMs: 10 });
  q.push(1);
  expect(await q.flush()).toBe(false);
  expect(q.queue.size).toBe(1);
});
it("normalizes dynamic segments and separates pseudonym namespaces", () => {
  expect(normalizeRoute("/users/123/abcdef09/00000000-0000-0000-0000-000000000000?key=private")).toBe(
    "/users/:id/:id/:id",
  );
  const ids = privateIds({ sessionId: "raw", userId: "raw", appTenantId: "raw", resourceId: "raw" }, "test");
  expect(new Set(Object.values(ids)).size).toBe(4);
  expect(JSON.stringify(ids)).not.toContain('"raw"');
});
