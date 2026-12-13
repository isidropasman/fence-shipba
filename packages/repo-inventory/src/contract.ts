import { z } from "zod";

export const HTTP_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "ALL"] as const;
export const BODY_KINDS = ["json", "form", "multipart", "none", "unknown"] as const;
export const FRAMEWORKS = ["express", "next-app-router", "next-pages-api", "fastify", "vercel-functions"] as const;
export const CONFIDENCE_LEVELS = ["high", "medium", "low"] as const;

export const MAX_ENDPOINTS = 5000;
export const MAX_UNRESOLVED = 5000;

const SourceSchema = z.object({ file: z.string().max(1024), line: z.number().int().nonnegative() });
const KeyListSchema = z.array(z.string().min(1).max(256)).max(500);

export const EndpointSchema = z.object({
  method: z.enum(HTTP_METHODS),
  route: z.string().min(1).max(1024),
  source: SourceSchema,
  framework: z.enum(FRAMEWORKS),
  bodyKinds: z.array(z.enum(BODY_KINDS)).min(1).max(BODY_KINDS.length),
  auth: z.enum(["required", "none", "unknown"]),
  authEvidence: z.string().max(512).optional(),
  queryParams: KeyListSchema.optional(),
  bodyKeys: KeyListSchema.optional(),
  confidence: z.enum(CONFIDENCE_LEVELS),
});

export const UnresolvedSchema = z.object({
  file: z.string().max(1024),
  line: z.number().int().nonnegative(),
  reason: z.string().min(1).max(512),
});

export const ManifestSchema = z.object({
  schemaVersion: z.literal(1),
  endpoints: z.array(EndpointSchema).max(MAX_ENDPOINTS),
  unresolved: z.array(UnresolvedSchema).max(MAX_UNRESOLVED),
  stats: z.object({
    filesScanned: z.number().int().nonnegative(),
    filesSkipped: z.number().int().nonnegative(),
    truncated: z.boolean(),
  }),
});

export const ManifestDiffSchema = z.object({
  added: z.array(EndpointSchema).max(MAX_ENDPOINTS),
  removed: z.array(EndpointSchema).max(MAX_ENDPOINTS),
  changed: z
    .array(z.object({ endpoint: EndpointSchema, changes: z.array(z.string().min(1).max(512)).min(1).max(32) }))
    .max(MAX_ENDPOINTS),
});

export const CodeInventoryPublishSchema = z.object({
  commit: z.string().regex(/^[0-9a-f]{7,64}$/),
  ref: z.string().min(1).max(512),
  repository: z.string().min(1).max(512),
  generatedAt: z.string().datetime(),
  manifest: ManifestSchema,
  diff: ManifestDiffSchema.optional(),
});

export type HttpMethod = (typeof HTTP_METHODS)[number];
export type BodyKind = (typeof BODY_KINDS)[number];
export type Framework = (typeof FRAMEWORKS)[number];
export type Confidence = (typeof CONFIDENCE_LEVELS)[number];
export type Endpoint = z.infer<typeof EndpointSchema>;
export type Unresolved = z.infer<typeof UnresolvedSchema>;
export type Manifest = z.infer<typeof ManifestSchema>;
export type ManifestDiff = z.infer<typeof ManifestDiffSchema>;
export type CodeInventoryPublish = z.infer<typeof CodeInventoryPublishSchema>;

export function codeInventoryPath(applicationId: string): string {
  return `/v1/applications/${encodeURIComponent(applicationId)}/code-inventory`;
}
