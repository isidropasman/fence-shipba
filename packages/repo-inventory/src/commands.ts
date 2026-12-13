import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import type { z } from "zod";
import { CodeInventoryPublishSchema, type Manifest, type ManifestDiff, ManifestDiffSchema, ManifestSchema } from "./contract";
import { diffManifests } from "./diff";
import { scanRepository } from "./index";
import { renderDiffMarkdown, renderRulesMarkdown } from "./markdown";
import { DEFAULT_PUBLISH_TIMEOUT_MS, publishInventory } from "./publish";
import type { Result } from "./result";
import { proposeRules } from "./rules";

export type CliIo = { stdout: (text: string) => void; stderr: (text: string) => void; fetchImpl?: typeof fetch };
export type CliEnv = Record<string, string | undefined>;

export const USAGE = `immune-inventory <command>

  scan <dir> [--out manifest.json] [--max-files n] [--max-file-bytes n]
  diff <previous.json> <current.json> [--format json|markdown] [--out file]
  rules <manifest.json> [--since previous.json] [--api-prefix /api]... [--format json|markdown] [--out file]
  publish <manifest.json> [--diff diff.json] [--soft-fail] [--timeout ms]
          [--application-id id] [--control-plane-url url] [--commit sha] [--ref ref] [--repository owner/name]

publish reads IMMUNE_API_KEY from the environment only. IMMUNE_CONTROL_PLANE_URL, IMMUNE_APP_ID,
GITHUB_SHA, GITHUB_REF and GITHUB_REPOSITORY are used when the matching flag is absent.
`;

const EXIT_OK = 0;
const EXIT_FAILED = 1;
const EXIT_USAGE = 2;

function readJson<S extends z.ZodTypeAny>(path: string, schema: S, label: string): Result<z.infer<S>, string> {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return { ok: false, error: `${label} cannot be read as JSON: ${path}` };
  }
  const parsed = schema.safeParse(raw);
  if (parsed.success) return { ok: true, value: parsed.data };
  const [issue] = parsed.error.issues;
  return { ok: false, error: `${label} is not valid (${issue?.path.join(".") ?? ""}: ${issue?.message ?? "invalid"}): ${path}` };
}

function emit(io: CliIo, out: string | undefined, text: string): Result<null, string> {
  if (out === undefined) {
    io.stdout(text.endsWith("\n") ? text : `${text}\n`);
    return { ok: true, value: null };
  }
  try {
    writeFileSync(out, text.endsWith("\n") ? text : `${text}\n`);
    return { ok: true, value: null };
  } catch {
    return { ok: false, error: `cannot write ${out}` };
  }
}

function positiveInteger(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : Number.NaN;
}

function summarize(manifest: Manifest): string {
  const count = (auth: string): number => manifest.endpoints.filter((endpoint) => endpoint.auth === auth).length;
  return `scanned ${manifest.stats.filesScanned} files: ${manifest.endpoints.length} endpoints (auth required ${count("required")}, unknown ${count("unknown")}, none ${count("none")}), ${manifest.unresolved.length} unresolved${manifest.stats.truncated ? ", TRUNCATED" : ""}\n`;
}

export async function runCli(argv: string[], env: CliEnv, io: CliIo): Promise<number> {
  const fail = (message: string, code = EXIT_FAILED): number => {
    io.stderr(`immune-inventory: ${message}\n`);
    return code;
  };

  let parsed: ReturnType<typeof parse>;
  try {
    parsed = parse(argv);
  } catch (error) {
    return fail(`${error instanceof Error ? error.message : "invalid arguments"}\n\n${USAGE}`, EXIT_USAGE);
  }
  const { values, positionals } = parsed;
  const [command, first, second] = positionals;
  if (values.help || command === undefined) {
    io.stdout(USAGE);
    return command === undefined && !values.help ? EXIT_USAGE : EXIT_OK;
  }
  const format = values.format ?? "json";
  if (format !== "json" && format !== "markdown") return fail("--format must be json or markdown", EXIT_USAGE);

  if (command === "scan") {
    if (!first) return fail("scan needs a directory", EXIT_USAGE);
    const maxFiles = positiveInteger(values["max-files"]);
    const maxFileBytes = positiveInteger(values["max-file-bytes"]);
    if (Number.isNaN(maxFiles) || Number.isNaN(maxFileBytes)) return fail("--max-files and --max-file-bytes must be positive integers", EXIT_USAGE);
    const scanned = scanRepository(first, { maxFiles, maxFileBytes });
    if (!scanned.ok) return fail(scanned.error);
    const written = emit(io, values.out, JSON.stringify(scanned.value, null, 2));
    if (!written.ok) return fail(written.error);
    io.stderr(summarize(scanned.value));
    return EXIT_OK;
  }

  if (command === "diff") {
    if (!first || !second) return fail("diff needs two manifest files", EXIT_USAGE);
    const previous = readJson(first, ManifestSchema, "previous manifest");
    if (!previous.ok) return fail(previous.error);
    const current = readJson(second, ManifestSchema, "current manifest");
    if (!current.ok) return fail(current.error);
    const diff = diffManifests(previous.value, current.value);
    const written = emit(io, values.out, format === "markdown" ? renderDiffMarkdown(diff) : JSON.stringify(diff, null, 2));
    return written.ok ? EXIT_OK : fail(written.error);
  }

  if (command === "rules") {
    if (!first) return fail("rules needs a manifest file", EXIT_USAGE);
    const manifest = readJson(first, ManifestSchema, "manifest");
    if (!manifest.ok) return fail(manifest.error);
    let proposals = proposeRules(manifest.value, { unlistedRoutePrefixes: values["api-prefix"] });
    if (values.since !== undefined) {
      const previous = readJson(values.since, ManifestSchema, "previous manifest");
      if (!previous.ok) return fail(previous.error);
      const diff = diffManifests(previous.value, manifest.value);
      const touched = new Set([...diff.added, ...diff.changed.map((change) => change.endpoint)].map((endpoint) => endpoint.route));
      proposals = proposals.filter((proposal) => touched.has(proposal.route));
    }
    const written = emit(io, values.out, format === "markdown" ? renderRulesMarkdown(proposals) : JSON.stringify(proposals, null, 2));
    return written.ok ? EXIT_OK : fail(written.error);
  }

  if (command === "publish") {
    const softFail = (message: string): number => {
      if (!values["soft-fail"]) return fail(message);
      io.stderr(`immune-inventory: ${message} (ignored: --soft-fail)\n`);
      return EXIT_OK;
    };
    if (!first) return fail("publish needs a manifest file", EXIT_USAGE);
    const timeoutMs = positiveInteger(values.timeout);
    if (Number.isNaN(timeoutMs)) return fail("--timeout must be a positive integer (milliseconds)", EXIT_USAGE);
    const apiKey = env.IMMUNE_API_KEY;
    const controlPlaneUrl = values["control-plane-url"] ?? env.IMMUNE_CONTROL_PLANE_URL;
    const applicationId = values["application-id"] ?? env.IMMUNE_APP_ID;
    if (!apiKey) return softFail("IMMUNE_API_KEY is not set");
    if (!controlPlaneUrl) return softFail("control plane URL is missing (--control-plane-url or IMMUNE_CONTROL_PLANE_URL)");
    if (!applicationId) return softFail("application id is missing (--application-id or IMMUNE_APP_ID)");

    const manifest = readJson(first, ManifestSchema, "manifest");
    if (!manifest.ok) return softFail(manifest.error);
    let diff: ManifestDiff | undefined;
    if (values.diff !== undefined) {
      const loaded = readJson(values.diff, ManifestDiffSchema, "diff");
      if (!loaded.ok) return softFail(loaded.error);
      diff = loaded.value;
    }
    const body = CodeInventoryPublishSchema.safeParse({
      commit: values.commit ?? env.GITHUB_SHA,
      ref: values.ref ?? env.GITHUB_REF,
      repository: values.repository ?? env.GITHUB_REPOSITORY,
      generatedAt: new Date().toISOString(),
      manifest: manifest.value,
      ...(diff ? { diff } : {}),
    });
    if (!body.success) {
      const [issue] = body.error.issues;
      return softFail(`commit, ref and repository are required (${issue?.path.join(".") ?? ""}: ${issue?.message ?? "invalid"})`);
    }
    const published = await publishInventory({
      controlPlaneUrl,
      applicationId,
      apiKey,
      body: body.data,
      timeoutMs: timeoutMs ?? DEFAULT_PUBLISH_TIMEOUT_MS,
      fetchImpl: io.fetchImpl,
    });
    if (!published.ok) return softFail(`publish failed: ${published.error.message}`);
    io.stderr(`published ${manifest.value.endpoints.length} endpoints (HTTP ${published.value.status}, attempt ${published.value.attempts})\n`);
    return EXIT_OK;
  }

  return fail(`unknown command "${command}"\n\n${USAGE}`, EXIT_USAGE);
}

function parse(argv: string[]) {
  return parseArgs({
    args: argv,
    allowPositionals: true,
    strict: true,
    options: {
      help: { type: "boolean", short: "h" },
      out: { type: "string" },
      format: { type: "string" },
      since: { type: "string" },
      diff: { type: "string" },
      "api-prefix": { type: "string", multiple: true },
      "max-files": { type: "string" },
      "max-file-bytes": { type: "string" },
      "soft-fail": { type: "boolean" },
      timeout: { type: "string" },
      "application-id": { type: "string" },
      "control-plane-url": { type: "string" },
      commit: { type: "string" },
      ref: { type: "string" },
      repository: { type: "string" },
    },
  });
}
