export const ROLES = ["accountant", "admin", "support", "viewer"] as const;
export type Role = (typeof ROLES)[number];

export interface User {
  id: string;
  email: string;
  role: Role;
  tenantId: string;
}

export interface Invoice {
  id: string;
  tenantId: string;
  customer: string;
  amountCents: number;
  status: "draft" | "sent" | "paid";
  issuedOn: string;
}

export interface Ticket {
  id: string;
  tenantId: string;
  subject: string;
  status: "open" | "closed";
}

export const TENANTS = [
  { id: "tenant-acme", name: "Acme Robotics (synthetic)" },
  { id: "tenant-globex", name: "Globex Logistics (synthetic)" },
] as const;

/** Shared by every synthetic identity. Only valid against this local demo. */
export const TEST_PASSWORD = "ledgerly-demo";

export const USERS: readonly User[] = TENANTS.flatMap((tenant) => {
  const short = tenant.id.replace("tenant-", "");
  return ROLES.map((role) => ({ id: `${role}-${short}`, email: `${role}@${short}.test`, role, tenantId: tenant.id }));
});

const CUSTOMERS = ["Northwind", "Initech", "Umbrella", "Hooli", "Stark", "Wayne", "Tyrell", "Soylent"];
export const INVOICES_PER_TENANT = 60;

function seeded(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0;
    return state / 4294967296;
  };
}

export interface Store {
  invoices: Map<string, Invoice>;
  tickets: Map<string, Ticket>;
  settings: Map<string, Record<string, unknown>>;
}

export function defaultSettings(): Record<string, unknown> {
  return { currency: "USD", locale: "en-US", notifications: { email: true, digest: "weekly" }, invoice: { dueDays: 30, footer: "Thank you" } };
}

export function createStore(): Store {
  const random = seeded(4201);
  const invoices = new Map<string, Invoice>();
  const tickets = new Map<string, Ticket>();
  const settings = new Map<string, Record<string, unknown>>();
  for (const tenant of TENANTS) {
    const short = tenant.id.replace("tenant-", "");
    for (let i = 1; i <= INVOICES_PER_TENANT; i++) {
      const id = `inv-${short}-${String(i).padStart(3, "0")}`;
      invoices.set(id, {
        id,
        tenantId: tenant.id,
        customer: `${CUSTOMERS[Math.floor(random() * CUSTOMERS.length)]} (synthetic)`,
        amountCents: 5_000 + Math.floor(random() * 900_000),
        status: (["draft", "sent", "paid"] as const)[Math.floor(random() * 3)] ?? "draft",
        issuedOn: `2026-${String(1 + Math.floor(random() * 12)).padStart(2, "0")}-${String(1 + Math.floor(random() * 28)).padStart(2, "0")}`,
      });
    }
    for (let i = 1; i <= 8; i++) {
      const id = `tic-${short}-${i}`;
      tickets.set(id, { id, tenantId: tenant.id, subject: `Synthetic ticket ${i}`, status: i % 3 === 0 ? "closed" : "open" });
    }
    settings.set(tenant.id, defaultSettings());
  }
  return { invoices, tickets, settings };
}
