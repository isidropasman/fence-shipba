import { createHash, createHmac } from "node:crypto";
import { type BehavioralEvent, BehavioralEventSchema } from "@immune/shared-types";
import { parse } from "csv-parse/sync";

export type ImportedEvent = BehavioralEvent & { resourceTenantId?: string };
export type EventFormat = "json" | "ndjson" | "csv" | "otlp" | "logs";
export interface IngestionOptions {
  tenantId?: string;
  applicationId?: string;
  inactivityMs?: number;
  pseudonymKey?: string;
}
export interface IngestionQualityReport {
  total: number;
  accepted: number;
  rejected: { row: number; reason: string }[];
  duplicates: number;
  fieldCoverage: Record<string, number>;
  timeRange?: { start: number; end: number };
  capabilities: string[];
}
type Row = Record<string, unknown>;
function record(input: unknown): Row {
  return typeof input === "object" && input !== null && !Array.isArray(input) ? (input as Row) : {};
}
function list(input: unknown): unknown[] {
  return Array.isArray(input) ? input : [];
}
function attrs(input: unknown): Row {
  const result: Row = Object.create(null);
  for (const item of list(input)) {
    const { key, value } = record(item);
    if (typeof key === "string") {
      const v = record(value);
      result[key] = v.stringValue ?? v.intValue ?? v.doubleValue ?? v.boolValue;
    }
  }
  return result;
}
function spans(input: unknown) {
  const rows: Row[] = [];
  for (const rs of list(record(input).resourceSpans)) {
    const resource = attrs(record(record(rs).resource).attributes);
    for (const scope of list(record(rs).scopeSpans ?? record(rs).instrumentationLibrarySpans)) {
      for (const item of list(record(scope).spans)) {
        const s = record(item);
        rows.push({
          ...resource,
          ...attrs(s.attributes),
          traceId: s.traceId,
          spanId: s.spanId,
          timestamp: Math.floor(Number(s.startTimeUnixNano) / 1e6),
          durationMs:
            s.endTimeUnixNano === undefined
              ? undefined
              : (Number(s.endTimeUnixNano) - Number(s.startTimeUnixNano)) / 1e6,
        });
      }
    }
  }
  return rows;
}
function decode(source: unknown, format: EventFormat): unknown[] {
  let input = source;
  if (typeof input === "string") {
    if (format === "csv")
      return parse(input, {
        columns: true,
        skip_empty_lines: true,
        bom: true,
        trim: true,
        relax_column_count: true,
      });
    if (format === "ndjson" || format === "logs")
      return input
        .split(/\r?\n/)
        .filter((x) => x.trim())
        .map((line) => {
          try {
            return JSON.parse(line);
          } catch {
            return null;
          }
        });
    input = JSON.parse(input);
  }
  if (format === "otlp") return spans(input);
  if (Array.isArray(input)) return input;
  const envelope = record(input);
  return Array.isArray(envelope.events)
    ? envelope.events
    : Array.isArray(envelope.logs)
      ? envelope.logs
      : [input];
}
function timestamp(value: unknown) {
  if (typeof value === "string" && !Number.isFinite(Number(value))) {
    const iso = value.trim();
    if (!/^\d{4}-\d\d-\d\d/.test(iso)) return Number.NaN;
    return Date.parse(/^\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d(\.\d+)?)?$/.test(iso) ? `${iso}Z` : iso);
  }
  const n = Number(value);
  return Math.floor(n >= 1e17 ? n / 1e6 : n >= 1e14 ? n / 1e3 : n >= 1e9 && n < 1e11 ? n * 1000 : n);
}
export function normalizeRoute(raw: string) {
  const path = raw.replace(/^https?:\/\/[^/]+/i, "").split(/[?#]/)[0] ?? "";
  return `/${path
    .split("/")
    .filter(Boolean)
    .map((segment, i, parts) => {
      if (
        /^\d+$|^[a-f\d]{16,}$|^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$|^[\w-]{24,}$|@|%40|^\{[^}]+\}$/i.test(
          segment,
        ) ||
        /^(reset|token|invite|verify|password-reset)$/i.test(parts[i - 1] ?? "")
      )
        return ":id";
      return segment;
    })
    .join("/")}`;
}
export function parseEvents(
  input: unknown,
  format: EventFormat,
  opts: IngestionOptions = {},
): { events: ImportedEvent[]; quality: IngestionQualityReport } {
  const quality: IngestionQualityReport = {
    total: 0,
    accepted: 0,
    rejected: [],
    duplicates: 0,
    fieldCoverage: {},
    capabilities: [],
  };
  const events: ImportedEvent[] = [];
  let rows: unknown[];
  try {
    rows = decode(input, format);
  } catch {
    quality.rejected.push({ row: 1, reason: `Malformed ${format}` });
    quality.total = 1;
    return { events, quality };
  }
  quality.total = rows.length;
  const seen = new Map<string, ImportedEvent>();
  for (const [i, raw] of rows.entries()) {
    const log = record(raw);
    const row = {
      ...log,
      ...record(log.event),
      ...record(log.fields),
      ...record(log.attributes),
      ...record(log.context),
    };
    const req = record(row.req ?? row.request);
    const res = record(row.res ?? row.response);
    const identity = record(row.identity ?? row.user);
    const operation = record(row.operation);
    function str(...values: unknown[]) {
      for (const v of values)
        if ((typeof v === "string" || typeof v === "number") && String(v).trim()) return String(v).trim();
      return undefined;
    }
    function num(...values: unknown[]) {
      const s = str(...values);
      return s === undefined ? undefined : Number(s);
    }
    const tenantId = opts.tenantId ?? str(row.tenantId, row.tenant_id, row["tenant.id"]) ?? "unknown";
    const applicationId =
      opts.applicationId ?? str(row.applicationId, row.application_id, row["service.name"]) ?? "unknown";
    function pseudo(kind: string, id?: string) {
      if (!id || /^p_[\w-]{22}$/.test(id)) return id;
      if (opts.pseudonymKey)
        return `p_${createHmac("sha256", opts.pseudonymKey).update(`${kind}\0${id}`).digest("base64url").slice(0, 22)}`;
      const hash = createHash("sha256");
      return `p_${hash
        .update(JSON.stringify([tenantId, applicationId, kind, id]))
        .digest("base64url")
        .slice(0, 22)}`;
    }
    const path = str(
      row.normalizedRoute,
      row.route,
      row.path,
      row.url,
      row["http.route"],
      row["url.path"],
      row["http.target"],
      row["url.full"],
      req.route,
      req.path,
      req.url,
    );
    const time = timestamp(str(row.timestamp, row.time, row["@timestamp"], row.ts));
    const method = str(row.method, row["http.request.method"], row["http.method"], req.method)?.toUpperCase();
    if (!path || !method || !/^[A-Z]+$/.test(method) || !Number.isFinite(new Date(time).getTime())) {
      quality.rejected.push({
        row: i + 1,
        reason: raw === null ? "Malformed row" : "Missing or invalid timestamp, method or path",
      });
      continue;
    }
    const requestId =
      str(row.requestId, row.request_id, row.reqId, req.id, row["http.request.id"], row.spanId) ??
      `import-${i + 1}`;
    const event = BehavioralEventSchema.safeParse({
      tenantId,
      applicationId,
      requestId,
      timestamp: time,
      method,
      normalizedRoute: normalizeRoute(path),
      traceId: str(row.traceId, row.trace_id),
      deploymentId: str(row.deploymentId, row["deployment.id"], row["service.version"]),
      userId: pseudo(
        "userId",
        str(row.userId, row.user_id, identity.userId, identity.id, row["user.id"], row["enduser.id"]),
      ),
      sessionId: pseudo(
        "sessionId",
        str(row.sessionId, row.session_id, identity.sessionId, row["session.id"]),
      ),
      role: str(row.role, identity.role, row["user.role"], row["enduser.role"]),
      actorType: str(row.actorType, identity.actorType, row["actor.type"])?.toLowerCase(),
      appTenantId: str(row.appTenantId, identity.tenantId),
      businessAction: str(row.businessAction, operation.action, row["operation.action"]),
      resourceType: str(row.resourceType, operation.resourceType, row["resource.type"]),
      resourceId: pseudo("resourceId", str(row.resourceId, operation.resourceId, row["resource.id"])),
      sensitivity: str(row.sensitivity, operation.sensitivity, row["operation.sensitivity"])?.toLowerCase(),
      statusCode: num(
        row.statusCode,
        row.status,
        res.statusCode,
        res.status,
        row["http.response.status_code"],
        row["http.status_code"],
      ),
      responseSize: num(
        row.responseSize,
        res.size,
        row["http.response.body.size"],
        row["http.response_content_length"],
      ),
      requestSize: num(row.requestSize, req.size, row["http.request.body.size"]),
      durationMs: num(row.durationMs, row.responseTime),
      deviceContext: pseudo("deviceContext", str(row.deviceContext)),
      authenticationOutcome: str(row.authenticationOutcome),
      authorizationOutcome: str(row.authorizationOutcome),
    });
    if (!event.success) {
      quality.rejected.push({
        row: i + 1,
        reason: `Invalid ${event.error.issues.map((x) => x.path.join(".")).join(", ")}`,
      });
      continue;
    }
    const e: ImportedEvent = event.data;
    if (
      [e.durationMs, e.responseSize, e.requestSize].some(
        (x) => x !== undefined && (!Number.isFinite(x) || x < 0),
      ) ||
      (e.statusCode !== undefined && (e.statusCode < 100 || e.statusCode > 599))
    ) {
      quality.rejected.push({ row: i + 1, reason: "Invalid status, duration or size" });
      continue;
    }
    const key = JSON.stringify([tenantId, applicationId, requestId]);
    const resourceTenantId = str(
      row.resourceTenantId,
      operation.resourceTenantId,
      row["operation.resourceTenantId"],
    );
    if (resourceTenantId) e.resourceTenantId = resourceTenantId;
    const prior = seen.get(key);
    if (prior) {
      quality.duplicates++;
      // Operation and response hooks share an ID but carry complementary context.
      if (
        prior.sessionId === e.sessionId &&
        prior.userId === e.userId &&
        prior.appTenantId === e.appTenantId
      ) {
        prior.statusCode ??= e.statusCode;
        prior.responseSize ??= e.responseSize;
        prior.durationMs ??= e.durationMs;
        prior.businessAction ??= e.businessAction;
        prior.sensitivity ??= e.sensitivity;
        prior.resourceId ??= e.resourceId;
        prior.resourceType ??= e.resourceType;
        prior.resourceTenantId ??= e.resourceTenantId;
        prior.authorizationOutcome ??= e.authorizationOutcome;
      }
      continue;
    }
    seen.set(key, e);
    events.push(e);
  }
  events.sort((a, b) => a.timestamp - b.timestamp);
  const active = new Map<string, { time: number; id: string }>();
  for (const e of events) {
    if (!e.userId) continue;
    const key = JSON.stringify([e.tenantId, e.applicationId, e.appTenantId, e.actorType, e.userId]);
    const prev = active.get(key);
    e.sessionId ??=
      prev && e.timestamp - prev.time < (opts.inactivityMs ?? 1800000)
        ? prev.id
        : `derived-${e.userId}-${e.timestamp}`;
    active.set(key, { time: e.timestamp, id: e.sessionId });
  }
  quality.accepted = events.length;
  if (events.length) quality.timeRange = { start: events[0]!.timestamp, end: events.at(-1)!.timestamp };
  for (const k of [...Object.keys(BehavioralEventSchema.shape), "resourceTenantId"]) {
    quality.fieldCoverage[k] = events.length
      ? events.filter((e) => e[k as keyof ImportedEvent] !== undefined).length / events.length
      : 0;
  }
  for (const [field, feature] of Object.entries({
    normalizedRoute: "operation-frequency",
    sessionId: "session-workflows",
    userId: "user-profiles",
    role: "role-cohorts",
    resourceId: "resource-diversity",
    sensitivity: "sensitive-operations",
    responseSize: "response-volume",
    statusCode: "error-rate",
  })) {
    if (quality.fieldCoverage[field]) quality.capabilities.push(feature);
  }
  return { events, quality };
}
