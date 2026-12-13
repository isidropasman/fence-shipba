import type { AuthorityGrant } from "@immune/shared-types";
import { ActionButton } from "@/components/action-button";
import { AuthorityMatrixEditor } from "@/components/authority-matrix";
import { NeedApp } from "@/components/need-app";
import { Badge, Empty, Failure, Mono, PageHeader, Section, Time } from "@/components/ui";
import { getAppContext } from "@/lib/app-context";
import { cpGet, cpList } from "@/lib/cp";
import { humanize } from "@/lib/format";
import type { AuthorityMatrix } from "@/lib/types";

export const metadata = { title: "Settings" };

function limitsText(limits: AuthorityGrant["limits"]): string {
  const parts = Object.entries(limits).filter(([, v]) => v !== undefined).map(([k, v]) => `${humanize(k).toLowerCase()} ${v}`);
  return parts.length === 0 ? "no limits" : parts.join(" · ");
}

export default async function SettingsPage() {
  const ctx = await getAppContext();
  if (!ctx.current) return <NeedApp ctx={ctx} />;
  const appId = ctx.current.id;
  const [matrixRes, grantsRes, meRes] = await Promise.all([
    cpGet<AuthorityMatrix>("/v1/authority", { applicationId: appId }),
    cpList<AuthorityGrant>("/v1/authority/grants", { applicationId: appId }),
    cpGet<{ kind: string; role: string | null; scopes: string[]; userId: string | null }>("/v1/me"),
  ]);
  const now = Date.now();

  return (
    <>
      <PageHeader title="Settings" sub={`What Immune may do on its own for ${ctx.current.name}, what it must ask for, and what it may never do. Every consequential action is checked against this matrix and written to the audit log.`} />

      <Section title="Authority matrix" hint="Defaults never grant disruptive standing authority">
        {!matrixRes.ok ? <Failure failure={matrixRes.error} what="the authority matrix" /> : <AuthorityMatrixEditor initial={matrixRes.value} key={JSON.stringify(matrixRes.value.matrix)} />}
      </Section>

      <Section title="Standing grants" hint="Every delegation that deviates from the defaults">
        {!grantsRes.ok ? <Failure failure={grantsRes.error} what="standing grants" /> : grantsRes.value.length === 0 ? (
          <Empty compact title="No standing grants">Immune is operating on the defaults: observation is automatic, everything disruptive asks first, pull requests are never created.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="t">
              <thead><tr><th>Granted authority</th><th>Scope</th><th>Limits</th><th>Granted by</th><th>Created</th><th>Expires</th><th>Last used</th><th /></tr></thead>
              <tbody>
                {grantsRes.value.map((g) => {
                  const expired = g.expiresAt !== null && g.expiresAt < now;
                  const state = g.revokedAt ? "revoked" : expired ? "expired" : "active";
                  return (
                    <tr key={g.id}>
                      <td><div className="primary">{humanize(g.action)}</div><div className="row tight"><Badge tone={g.mode === "automatic" ? "warn" : "neutral"}>{g.mode}</Badge><Badge tone={state === "active" ? "ok" : "neutral"}>{state}</Badge></div></td>
                      <td><Mono dim>application {g.applicationId.slice(0, 12)}</Mono></td>
                      <td className="small dim">{g.mode === "automatic" ? limitsText(g.limits) : "—"}</td>
                      <td><Mono dim>{g.grantedBy}</Mono></td>
                      <td><Time ms={g.createdAt} absolute /></td>
                      <td>{g.expiresAt ? <Time ms={g.expiresAt} absolute /> : <span className={g.mode === "automatic" ? "small" : "faint small"} style={g.mode === "automatic" ? { color: "var(--warn)" } : undefined}>no expiry · no reconfirmation</span>}</td>
                      <td>{g.lastUsedAt ? <Time ms={g.lastUsedAt} /> : <span className="faint">never used</span>}</td>
                      <td>{state === "active" ? <ActionButton small variant="danger" label="Revoke" path={`/v1/authority/grants/${g.id}/revoke`} confirm={`Revoke the standing grant for "${humanize(g.action)}"? It returns to its default.`} /> : null}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      <Section title="Dashboard identity">
        {!meRes.ok ? <Failure failure={meRes.error} what="the current identity" /> : (
          <div className="panel pad">
            <dl className="kv">
              <dt>Principal</dt><dd><Mono>{meRes.value.kind}{meRes.value.userId ? ` · ${meRes.value.userId}` : ""}</Mono></dd>
              <dt>Role</dt><dd>{meRes.value.role ?? <span className="faint">none</span>}</dd>
              <dt>Scopes</dt><dd><div className="row tight">{meRes.value.scopes.map((s) => <Badge key={s} mono>{s}</Badge>)}</div></dd>
              <dt>Token handling</dt><dd className="dim">Read server-side from .env.generated; never sent to the browser.</dd>
            </dl>
          </div>
        )}
      </Section>
    </>
  );
}
