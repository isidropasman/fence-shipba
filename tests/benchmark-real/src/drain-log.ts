import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import type { FunnelRequest } from "@immune/traffic-funnel/request";
import { z } from "zod";
import type { Result } from "./result";

/**
 * `parseVercelLogDrain` from `@immune/log-drain` drops the query string, the request id and the firewall
 * action, which the funnel and the metrics need. This reads the same NDJSON lines keeping those fields.
 * The detector is still fed through the real parser.
 */
const labLineSchema = z.object({
  requestId: z.string(),
  proxy: z.object({
    timestamp: z.number().finite().positive(),
    method: z.string(),
    path: z.string(),
    userAgent: z.array(z.string()),
    statusCode: z.number().int(),
    clientIp: z.string(),
    wafAction: z.string().optional(),
    wafRuleId: z.string().optional(),
  }),
  labExtension: z
    .object({ requestContentType: z.string().optional(), requestBodyBytes: z.number().int().nonnegative() })
    .optional(),
});

export interface LabEntry {
  requestId: string;
  request: FunnelRequest;
  /** Rule that denied the request at the edge, when one did. */
  deniedBy?: string;
}

export interface DrainChunk {
  text: string;
  nextOffset: number;
}

export type DrainReadError = { code: "read_failed"; message: string };

/** Returns the complete lines after `offset`; a half-written last line is left for the next read. */
export function readDrainFrom(path: string, offset: number): Result<DrainChunk, DrainReadError> {
  try {
    const fd = openSync(path, "r");
    try {
      const size = fstatSync(fd).size;
      if (size <= offset) return { ok: true, value: { text: "", nextOffset: offset } };
      const buffer = Buffer.alloc(size - offset);
      const read = readSync(fd, buffer, 0, buffer.length, offset);
      const lastNewline = buffer.subarray(0, read).lastIndexOf(0x0a);
      if (lastNewline === -1) return { ok: true, value: { text: "", nextOffset: offset } };
      return {
        ok: true,
        value: {
          text: buffer.subarray(0, lastNewline + 1).toString("utf8"),
          nextOffset: offset + lastNewline + 1,
        },
      };
    } finally {
      closeSync(fd);
    }
  } catch (error) {
    return {
      ok: false,
      error: { code: "read_failed", message: error instanceof Error ? error.message : String(error) },
    };
  }
}

export function parseLabDrain(text: string): { entries: LabEntry[]; invalid: number } {
  const entries: LabEntry[] = [];
  let invalid = 0;
  for (const line of text.split("\n")) {
    if (line.length === 0) continue;
    let json: unknown;
    try {
      json = JSON.parse(line);
    } catch {
      invalid += 1;
      continue;
    }
    const parsed = labLineSchema.safeParse(json);
    if (!parsed.success) {
      invalid += 1;
      continue;
    }
    const { proxy, labExtension, requestId } = parsed.data;
    const queryStart = proxy.path.indexOf("?");
    const entry: LabEntry = {
      requestId,
      request: {
        timestamp: proxy.timestamp,
        ip: proxy.clientIp,
        method: proxy.method.toUpperCase(),
        path: queryStart === -1 ? proxy.path : proxy.path.slice(0, queryStart),
        query: queryStart === -1 ? "" : proxy.path.slice(queryStart + 1),
        status: proxy.statusCode,
        userAgent: proxy.userAgent[0],
        contentType: labExtension?.requestContentType,
        bodySize: labExtension?.requestBodyBytes,
      },
    };
    if (proxy.wafAction === "deny") entry.deniedBy = proxy.wafRuleId ?? "unknown";
    entries.push(entry);
  }
  entries.sort((a, b) => a.request.timestamp - b.request.timestamp);
  return { entries, invalid };
}
