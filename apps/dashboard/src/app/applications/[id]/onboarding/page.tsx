import type { Policy } from "@fence/policy-schema";
import Link from "next/link";
import { notFound } from "next/navigation";
import { AgentKeyButton } from "@/components/app-client";
import { AuthorityMatrixEditor } from "@/components/authority-matrix";
import { IntegrationList } from "@/components/integration-list";
import { LogImport } from "@/components/log-import";
import { ProtectionFacts } from "@/components/protection-facts";
import { Badge, Failure, Mono, PageHeader, Stat, agentTone } from "@/components/ui";
import { cpGet, cpList, items } from "@/lib/cp";
import { getEnv } from "@/lib/env";
import { fmtNum } from "@/lib/format";
import type { Agent, AppStatus, Application, AuthorityMatrix, Baseline, BehaviorQuality, Endpoint, InstallInfo, Integrations, SessionAnomaly, WorkflowsResponse } from "@/lib/types";

export const metadata = { title: "Onboarding" };

export default async function OnboardingPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const appRes = await cpGet<Application>(`/v1/applications/${id}`);
  if (!appRes.ok) {
    if (appRes.error.kind === "http" && appRes.error.status === 404) notFound();
    return <Failure failure={appRes.error} what="this application" />;
  }
  const q = { applicationId: id };
  const [installRes, agentsRes, integrationsRes, qualityRes, workflowsRes, endpointsRes, anomaliesRes, policiesRes, baselinesRes, matrixRes, statusRes] = await Promise.all([
    cpGet<InstallInfo>(`/v1/applications/${id}/install`),
    cpList<Agent>("/v1/agents", q),
    cpGet<Integrations>("/v1/integrations"),
    cpGet<BehaviorQuality>("/v1/behavior/quality", q),
    cpGet<WorkflowsResponse>("/v1/workflows", q),
    cpList<Endpoint>("/v1/endpoints", q),
    cpList<SessionAnomaly>("/v1/behavior/sessions/anomalies", q),
    cpList<Policy>("/v1/policies", q),
    cpList<Baseline>("/v1/baselines", q),
    cpGet<AuthorityMatrix>("/v1/authority", q),
    cpGet<AppStatus>(`/v1/applications/${id}/status`),
  ]);
  const agents = items(agentsRes);
  const connected = agents.some((a) => a.status === "live");
  const model = workflowsRes.ok ? workflowsRes.value.model : null;
  const policies = items(policiesRes);
  const proposed = policies.filter((p) => p.status === "DRAFT" || p.status === "VALIDATED");
  const queued = policies.filter((p) => p.status === "PENDING_APPROVAL");
  const decided = policies.filter((p) => p.status === "APPROVED" || p.status === "SHADOW" || p.status === "ENFORCING");
  const baselines = items(baselinesRes);
  const storedEvents = qualityRes.ok ? qualityRes.value.storedEvents : null;
  const discovered = (storedEvents ?? 0) > 0;
  const matrixCustomized = matrixRes.ok && Object.values(matrixRes.value.matrix).some((e) => e.source === "grant");

  return (
    <>
      <PageHeader crumbs={[{ href: "/applications", label: "Applications" }, { href: `/applications/${id}`, label: appRes.value.name }]} title="Onboarding" sub="Seven steps from install to activation. Each step shows what is actually true right now; none is marked done until the control plane reports it." />
      <div className="steps">
        <div className={connected ? "step done" : "step"}>
          <div>
            <h3>Install the runtime agent</h3>
            <p className="desc">One dependency and one flag. The agent patches the HTTP server in-process, never sits on the network path, and fails open if the control plane is unreachable.</p>
            {!installRes.ok ? <Failure failure={installRes.error} what="the install command" /> : (
              <div className="stack">
                <pre className="code">{installRes.value.snippet}</pre>
                <dl className="kv">
                  <dt>Install</dt><dd><Mono>{installRes.value.commands.install}</Mono></dd>
                  <dt>CommonJS</dt><dd><Mono>{installRes.value.commands.commonjs}</Mono></dd>
                  <dt>ESM</dt><dd><Mono>{installRes.value.commands.esm}</Mono></dd>
                </dl>
                <AgentKeyButton applicationId={id} />
              </div>
            )}
            <div style={{ marginTop: 14 }}>
              {agents.length === 0 ? (
                <div className="callout"><h4>Waiting for the first agent</h4><p>No agent has registered for this application. Start the app with the snippet above and reload this page.</p></div>
              ) : (
                <div className={connected ? "callout ok" : "callout warn"}>
                  <h4>{connected ? "Agent connected" : "An agent registered, but none is live right now"}</h4>
                  {agents.slice(0, 3).map((a) => (
                    <p key={a.id}>
                      <Badge tone={agentTone(a.status)}>{a.status}</Badge> <Mono>{a.runtime.name} {a.runtime.version}</Mono> · {a.frameworks.map((f) => `${f.name}${f.version ? ` ${f.version}` : ""}`).join(", ") || "no framework detected"} · deployment <Mono>{a.deploymentId ?? "not reported"}</Mono> · capabilities: {a.capabilities.join(", ") || "none"}
                      {a.unsupported.length > 0 ? <> · <span style={{ color: "var(--warn)" }}>unsupported: {a.unsupported.join(", ")}</span></> : null}
                    </p>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>

        <div className="step">
          <div>
            <h3>Connect optional integrations</h3>
            <p className="desc">None of these is required. Each lists the exact permissions it asks for; Fence does not request broad write access, and write permissions are optional where a read-only mode exists.</p>
            {!integrationsRes.ok ? <Failure failure={integrationsRes.error} what="integrations" /> : <IntegrationList state={integrationsRes.value} controlPlaneUrl={getEnv().controlPlaneUrl} />}
            <div className="grid g3" style={{ marginTop: 12 }}>
              <div className="panel pad stack sm"><strong>Historical logs</strong><span className="dim">Lets Fence learn workflows before live traffic accumulates. Uploaded in step 3; no standing access.</span></div>
              <div className="panel pad stack sm"><strong>Authentication provider</strong><span className="dim">Not available as a connector. Identity reaches Fence through <Mono>fence.setIdentity()</Mono> in the application.</span></div>
              <div className="panel pad stack sm"><strong>AppClone environment</strong><span className="dim">{statusRes.ok ? (statusRes.value.appCloneAvailable ? "Available for this application." : "Not configured. Verification jobs will queue but not run.") : "Status unavailable."}</span></div>
            </div>
          </div>
        </div>

        <div className={discovered ? "step done" : "step"}>
          <div>
            <h3>Discover</h3>
            <p className="desc">Everything below is computed from stored events for this application.</p>
            <div className="stats" style={{ marginBottom: 12 }}>
              <Stat label="Events analyzed" value={storedEvents === null ? null : fmtNum(storedEvents)} />
              <Stat label="Endpoints" value={endpointsRes.ok ? endpointsRes.value.length : null} href={`/applications/${id}`} />
              <Stat label="Workflows (frequent sequences)" value={workflowsRes.ok ? (model?.frequentSequences.length ?? 0) : null} href="/behavior" />
              <Stat label="Roles" value={workflowsRes.ok ? (model?.variants.length ?? 0) : null} href="/behavior" />
              <Stat label="Sensitive operations" value={workflowsRes.ok ? (model?.sensitiveOperations.length ?? 0) : null} href="/behavior" />
              <Stat label="Anomalous sessions" value={anomaliesRes.ok ? anomaliesRes.value.length : null} href="/behavior" />
              <Stat label="Proposed policies" value={policiesRes.ok ? proposed.length + queued.length : null} href="/policies?tab=draft" />
            </div>
            {!discovered ? <LogImport applicationId={id} /> : <div className="row"><Link className="btn sm primary" href="/behavior">Open the workflow graph and data quality</Link><span className="faint small">{baselines.length === 0 ? "No baseline built yet — build a candidate on the Behavior page." : `${baselines.length} baseline revision(s).`}</span></div>}
          </div>
        </div>

        <div className={decided.length > 0 && proposed.length + queued.length === 0 ? "step done" : "step"}>
          <div>
            <h3>Validate behavior</h3>
            <p className="desc">Confirm the rules Fence proposes. Simulation is the default action; observational rules can be approved in a batch; anything that can interrupt a user is reviewed one at a time.</p>
            <div className="row">
              <Badge>{proposed.length} to review</Badge><Badge tone={queued.length > 0 ? "warn" : "neutral"}>{queued.length} awaiting approval</Badge><Badge tone={decided.length > 0 ? "ok" : "neutral"}>{decided.length} approved or active</Badge>
              <Link className="btn sm primary" href={queued.length > 0 ? "/policies?tab=queue" : "/policies?tab=draft"}>Review rule cards</Link>
            </div>
          </div>
        </div>

        <div className="step">
          <div>
            <h3>Describe exceptions in plain language</h3>
            <p className="desc">“Accountants perform large exports during the final three business days of each month.” Fence turns the sentence into a structured draft, shows the exact change and its historical impact, and still requires approval.</p>
            <Link className="btn sm" href="/policies?tab=draft#exception">Add an exception</Link>
          </div>
        </div>

        <div className={matrixCustomized ? "step done" : "step"}>
          <div>
            <h3>Configure autonomy</h3>
            <p className="desc">For each action choose never, ask first, or automatic within limits. The defaults below grant no disruptive standing authority.</p>
            {!matrixRes.ok ? <Failure failure={matrixRes.error} what="the authority matrix" /> : <AuthorityMatrixEditor initial={matrixRes.value} key={JSON.stringify(matrixRes.value.matrix)} />}
          </div>
        </div>

        <div className="step">
          <div>
            <h3>Activation status</h3>
            <p className="desc">These are separate facts. An application can be installed and observed without being protected by anything.</p>
            {!statusRes.ok ? <Failure failure={statusRes.error} what="protection status" /> : <ProtectionFacts status={statusRes.value} />}
          </div>
        </div>
      </div>
    </>
  );
}
