import { FirewallDemo, type TargetPreview } from "@/components/firewall-demo";
import { PageHeader } from "@/components/ui";
import { getAppContext } from "@/lib/app-context";
import { getEnv } from "@/lib/env";

export const metadata = { title: "Firewall demo" };
export const dynamic = "force-dynamic";

const TARGET_CHECK_TIMEOUT_MS = 4000;

function httpUrl(value: string | null): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    return (url.protocol === "http:" || url.protocol === "https:") && !url.username && !url.password ? url.toString() : null;
  } catch {
    return null;
  }
}

/**
 * A browser gives a page no way to learn why a cross-origin frame stayed blank, so the framing headers are
 * read here, on the server, with one request to the configured URL. Any `frame-ancestors` other than `*`
 * counts as a refusal: this page does not know which origin the operator opened it from.
 */
async function previewOf(url: string): Promise<TargetPreview> {
  const checkedAt = Date.now();
  try {
    const response = await fetch(url, { redirect: "manual", cache: "no-store", signal: AbortSignal.timeout(TARGET_CHECK_TIMEOUT_MS) });
    await response.body?.cancel();
    const frameOptions = response.headers.get("x-frame-options");
    const ancestors = /(?:^|;)\s*frame-ancestors\s+([^;]*)/i.exec(response.headers.get("content-security-policy") ?? "")?.[1]?.trim();
    const blockedBy = frameOptions ? `X-Frame-Options: ${frameOptions}` : ancestors !== undefined && !ancestors.split(/\s+/).includes("*") ? `Content-Security-Policy: frame-ancestors ${ancestors}` : null;
    return { url, status: response.status, checkedAt, blockedBy, unreachable: null };
  } catch (cause) {
    return { url, status: null, checkedAt, blockedBy: null, unreachable: cause instanceof Error ? cause.message : "request failed" };
  }
}

export default async function FirewallDemoPage() {
  const ctx = await getAppContext();
  const env = getEnv();
  // Only the operator's configuration decides what is framed here: a URL taken from the query string would let a link put any site inside the dashboard.
  const targetUrl = httpUrl(env.demoTargetUrl);
  return (
    <>
      <PageHeader
        title="From unusual traffic to a firewall rule"
        sub="Left: the application. Centre: what the log drain detector proposed and what is deployed at the connected firewall. Right: the batches the control plane is ingesting. Everything shown comes from the control plane."
      />
      <FirewallDemo applicationId={ctx.current?.id ?? env.defaultApplicationId} controlPlaneError={ctx.failure ? ctx.failure.message : null} target={targetUrl ? await previewOf(targetUrl) : null} />
    </>
  );
}
