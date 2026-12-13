import type { Policy, PolicyScope } from "@immune/policy-schema";
import type { IncidentState, QuarantineState, Severity } from "@immune/shared-types";
import Link from "next/link";
import type { ReactNode } from "react";
import type { ApiFailure } from "@/lib/cp";
import { fmtAgo, fmtTime } from "@/lib/format";

export type Tone = "ok" | "warn" | "danger" | "accent" | "neutral";

export function PageHeader(props: { title: ReactNode; sub?: ReactNode; crumbs?: { href: string; label: string }[]; actions?: ReactNode }) {
  return (
    <header className="page-head">
      <div>
        {props.crumbs ? (
          <div className="crumb">
            {props.crumbs.map((c) => (
              <span key={c.href} className="row tight">
                <Link href={c.href}>{c.label}</Link>
                <span>/</span>
              </span>
            ))}
          </div>
        ) : null}
        <h1>{props.title}</h1>
        {props.sub ? <p className="sub">{props.sub}</p> : null}
      </div>
      {props.actions ? <div className="row">{props.actions}</div> : null}
    </header>
  );
}

export function Section(props: { title: ReactNode; hint?: ReactNode; action?: ReactNode; children: ReactNode; id?: string }) {
  return (
    <section className="section" id={props.id}>
      <div className="section-head">
        <div className="row">
          <h2>{props.title}</h2>
          {props.hint ? <span className="hint">{props.hint}</span> : null}
        </div>
        {props.action}
      </div>
      {props.children}
    </section>
  );
}

export function Empty(props: { title: string; children?: ReactNode; compact?: boolean; action?: ReactNode }) {
  return (
    <div className={props.compact ? "empty compact" : "empty"}>
      <h3>{props.title}</h3>
      {props.children ? <p>{props.children}</p> : null}
      {props.action}
    </div>
  );
}

export function Failure({ failure, what }: { failure: ApiFailure; what?: string }) {
  const title =
    failure.kind === "not-configured"
      ? "Dashboard is not connected to a control plane"
      : failure.kind === "unreachable"
        ? "Control plane is not reachable"
        : failure.kind === "http"
          ? `Control plane refused the request (${failure.status} ${failure.code})`
          : "Control plane returned an unexpected response";
  const next =
    failure.kind === "unreachable"
      ? "Start it with `pnpm infra:up` and the control-plane dev script, then reload."
      : failure.kind === "http" && failure.status === 401
        ? "The token in .env.generated was rejected. Re-run `pnpm seed`."
        : failure.kind === "http" && failure.status === 403
          ? "The dashboard token lacks the scope for this view."
          : null;
  return (
    <div className="callout danger" role="alert">
      <h4>{title}</h4>
      <p>
        {what ? `Could not load ${what}. ` : ""}
        {failure.message}
        {failure.kind === "http" && failure.requestId ? <span className="mono faint"> · request {failure.requestId}</span> : null}
      </p>
      {next ? <p>{next}</p> : null}
    </div>
  );
}

export function Badge({ tone = "neutral", children, mono }: { tone?: Tone; children: ReactNode; mono?: boolean }) {
  return <span className={["badge", tone === "neutral" ? "" : tone, mono ? "mono" : ""].filter(Boolean).join(" ")}>{children}</span>;
}

export function Dot({ tone = "neutral", off }: { tone?: Tone; off?: boolean }) {
  return <span className={["dot", off ? "off" : tone === "neutral" ? "" : tone].filter(Boolean).join(" ")} aria-hidden />;
}

export function Time({ ms, absolute }: { ms: number | null | undefined; absolute?: boolean }) {
  if (ms === null || ms === undefined) return <span className="faint">—</span>;
  return (
    <time dateTime={new Date(ms).toISOString()} title={fmtTime(ms)} className="nowrap">
      {absolute ? fmtTime(ms) : fmtAgo(ms)}
    </time>
  );
}

export function Mono({ children, dim }: { children: ReactNode; dim?: boolean }) {
  return <span className={dim ? "mono dim" : "mono"}>{children}</span>;
}

export function List({ items, empty }: { items: readonly string[]; empty: string }) {
  if (items.length === 0) return <p className="faint">{empty}</p>;
  return (
    <ul className="plain">
      {items.map((item) => (
        <li key={item}>
          <span>{item}</span>
        </li>
      ))}
    </ul>
  );
}

export function Stat(props: { label: string; value: number | string | null; foot?: ReactNode; href?: string; tone?: Tone }) {
  const body = (
    <>
      <span className="label">{props.label}</span>
      {props.value === null ? (
        <span className="value na">unavailable</span>
      ) : (
        <span className="value" style={props.tone && props.tone !== "neutral" ? { color: `var(--${props.tone})` } : undefined}>
          {props.value}
        </span>
      )}
      {props.foot ? <span className="foot">{props.foot}</span> : null}
    </>
  );
  return props.href ? (
    <Link className="stat" href={props.href}>
      {body}
    </Link>
  ) : (
    <div className="stat">{body}</div>
  );
}

export function TabLinks({ tabs, current, base }: { tabs: { key: string; label: string; count?: number }[]; current: string; base: string }) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map((t) => (
        <Link key={t.key} href={`${base}?tab=${t.key}`} aria-current={t.key === current ? "page" : undefined}>
          {t.label}
          {t.count !== undefined ? <span className="count">{t.count}</span> : null}
        </Link>
      ))}
    </div>
  );
}

export function severityTone(s: Severity | undefined): Tone {
  return s === "critical" || s === "high" ? "danger" : s === "medium" ? "warn" : "neutral";
}

export function incidentTone(state: IncidentState): Tone {
  if (state === "RESOLVED" || state === "DISMISSED") return "neutral";
  if (state === "CONTAINED") return "ok";
  if (state === "CONTAINMENT_FAILED" || state === "CONFIRMED" || state === "DETECTED") return "danger";
  return "warn";
}

export function containmentTone(c: string): Tone {
  return c === "contained" ? "ok" : c === "failed" ? "danger" : c === "none" || c === "restored" ? "neutral" : "warn";
}

export function quarantineTone(state: QuarantineState): Tone {
  if (state === "QUARANTINED") return "ok";
  if (state === "QUARANTINE_FAILED") return "danger";
  if (state === "RESTORED") return "neutral";
  return "warn";
}

export function policyTone(status: Policy["status"]): Tone {
  if (status === "ENFORCING") return "ok";
  if (status === "SHADOW") return "accent";
  if (status === "VALIDATION_FAILED" || status === "REJECTED") return "danger";
  if (status === "PENDING_APPROVAL") return "warn";
  return "neutral";
}

export function distributionTone(state: string): Tone {
  if (state === "enforcement-verified") return "ok";
  if (state === "active") return "accent";
  if (state === "propagation-incomplete" || state === "rejected") return "danger";
  return "warn";
}

export function agentTone(status: string): Tone {
  return status === "live" ? "ok" : status === "stale" ? "warn" : "danger";
}

export function ScopeView({ scope }: { scope: PolicyScope | Record<string, string[] | undefined> }) {
  const dims = Object.entries(scope).filter((entry): entry is [string, string[]] => Array.isArray(entry[1]) && entry[1].length > 0);
  if (dims.length === 0) return <span className="dim">Every request to the application</span>;
  return (
    <div className="stack sm">
      {dims.map(([key, values]) => (
        <div key={key} className="row tight">
          <span className="faint small" style={{ minWidth: 76 }}>{key}</span>
          {values.slice(0, 8).map((v) => (
            <Badge key={v} mono>{v}</Badge>
          ))}
          {values.length > 8 ? <span className="faint small">+{values.length - 8} more</span> : null}
        </div>
      ))}
    </div>
  );
}

export function Json({ value }: { value: unknown }) {
  return <pre className="code">{JSON.stringify(value, null, 2)}</pre>;
}
