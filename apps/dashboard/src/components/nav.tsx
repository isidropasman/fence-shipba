"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

export interface NavItem {
  href: string;
  label: string;
  count?: number | null;
  hot?: boolean;
}

export function Nav({ items }: { items: NavItem[] }) {
  const pathname = usePathname();
  return (
    <nav className="nav" aria-label="Primary">
      {items.map((item) => {
        // The most specific item wins, so /demo is not lit while /demo/firewall is open.
        const matches = (href: string) => (href === "/" ? pathname === "/" : pathname === href || pathname.startsWith(`${href}/`));
        const active = matches(item.href) && !items.some((other) => other.href.length > item.href.length && matches(other.href));
        return (
          <Link key={item.href} href={item.href} aria-current={active ? "page" : undefined}>
            <span>{item.label}</span>
            {item.count ? <span className={item.hot ? "count hot" : "count"}>{item.count}</span> : null}
          </Link>
        );
      })}
    </nav>
  );
}

export function AppSwitcher({ applications, currentId }: { applications: { id: string; name: string; environment: string }[]; currentId: string | null }) {
  const pathname = usePathname();
  if (applications.length === 0) return null;
  return (
    <label className="field" style={{ padding: "0 8px" }}>
      <span className="faint" style={{ fontSize: 11 }}>Application</span>
      <select
        className="select"
        value={currentId ?? ""}
        onChange={(e) => {
          window.location.href = `/api/app?id=${encodeURIComponent(e.target.value)}&back=${encodeURIComponent(pathname)}`;
        }}
      >
        {applications.map((a) => (
          <option key={a.id} value={a.id}>
            {a.name} · {a.environment}
          </option>
        ))}
      </select>
    </label>
  );
}
