import type { Metadata } from "next";
import type { ReactNode } from "react";
import { AppSwitcher, Nav, type NavItem } from "@/components/nav";
import { Dot } from "@/components/ui";
import { getAppContext } from "@/lib/app-context";
import { cpGet, cpList } from "@/lib/cp";
import { getEnv } from "@/lib/env";
import type { AppStatus, Approval } from "@/lib/types";
import "./globals.css";

export const metadata: Metadata = { title: { default: "Immune", template: "%s · Immune" }, description: "Autonomous adaptive application security" };
export const dynamic = "force-dynamic";

export default async function RootLayout({ children }: { children: ReactNode }) {
  const ctx = await getAppContext();
  const env = getEnv();
  const appId = ctx.current?.id;
  const [status, approvals] = appId
    ? await Promise.all([cpGet<AppStatus>(`/v1/applications/${appId}/status`), cpList<Approval>("/v1/approvals", { applicationId: appId, status: "pending" })])
    : [null, null];
  const openIncidents = status?.ok ? status.value.openIncidents : null;
  const pending = approvals?.ok ? approvals.value.length : null;

  const items: NavItem[] = [
    { href: "/", label: "Overview" },
    { href: "/applications", label: "Applications" },
    { href: "/vulnerabilities", label: "Vulnerabilities" },
    { href: "/behavior", label: "Behavior" },
    { href: "/policies", label: "Policies", count: pending },
    { href: "/incidents", label: "Incidents", count: openIncidents, hot: true },
    { href: "/appclone", label: "AppClone" },
    { href: "/integrations", label: "Integrations" },
    { href: "/settings", label: "Settings" },
    { href: "/audit", label: "Audit Log" },
  ];

  return (
    <html lang="en">
      <body>
        <div className="shell">
          <aside className="sidebar">
            <div className="brand">
              <span className="brand-mark" aria-hidden />
              Immune
            </div>
            <AppSwitcher applications={ctx.applications.map((a) => ({ id: a.id, name: a.name, environment: a.environment }))} currentId={appId ?? null} />
            <Nav items={items} />
            <div>
              <div className="nav-label">Demo</div>
              <Nav items={[{ href: "/demo", label: "Split-screen demo" }, { href: "/demo/firewall", label: "Firewall demo" }]} />
            </div>
            <div className="sidebar-foot">
              <span className="row tight">
                <Dot tone={ctx.failure ? "danger" : "ok"} />
                {ctx.failure ? "Control plane offline" : "Control plane connected"}
              </span>
              <span className="mono" style={{ fontSize: 10.5 }}>{env.controlPlaneUrl.replace(/^https?:\/\//, "")}</span>
            </div>
          </aside>
          <main className="main">
            <div className="page">{children}</div>
          </main>
        </div>
      </body>
    </html>
  );
}
