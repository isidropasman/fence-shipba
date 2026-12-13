export type AppMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

export interface EndpointSpec {
  /** Policy-language route pattern: `:name` is one path segment. */
  route: string;
  methods: readonly AppMethod[];
}

/**
 * Endpoints of examples/vercel-edge-target, kept as data. This is the stand-in for the output of
 * `@immune/repo-inventory`: once that package exists, build this list from its inventory of the example
 * instead of maintaining it by hand.
 */
export const APP_MANIFEST: readonly EndpointSpec[] = [
  { route: "/api/health", methods: ["GET"] },
  { route: "/api/invoices", methods: ["GET", "POST"] },
  { route: "/api/invoices/:id", methods: ["GET"] },
  { route: "/api/invoices/export", methods: ["GET"] },
  { route: "/api/login", methods: ["POST"] },
  { route: "/api/products", methods: ["GET"] },
  { route: "/api/admin/users", methods: ["GET"] },
];
