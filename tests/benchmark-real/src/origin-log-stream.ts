import type { FunnelRequest } from "@immune/traffic-funnel/request";
import { CVE_NEXT_RESUME_HEADER } from "./profiles/juice-shop";

export interface StreamOptions {
  seed?: number;
  legitRequests?: number;
  legitClientIps?: number;
  attackRequests?: number;
  attackClientIps?: number;
}

export interface GeneratedStream {
  requests: FunnelRequest[];
  attackHeader: string;
  attackIps: string[];
}

type Rng = () => number;

interface Client {
  ip: string;
  userAgent: string;
  acceptLanguage: string;
  country: string;
}

interface RequestShape {
  method: "GET" | "POST";
  path: string;
  query?: string;
  status: number;
  accept: string;
  contentType?: string;
  bodySize: number;
}

interface Route {
  weight: number;
  shape: (rng: Rng) => RequestShape;
}

const HOST = "shop.example.com";
const WINDOW_START_MS = Date.UTC(2026, 0, 15, 14, 0, 0);
const WINDOW_MS = 5 * 60 * 1000;
const BURST_MS = 20 * 1000;
const MEGABYTE = 1024 * 1024;

const ACCEPT_HTML = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
const ACCEPT_JSON = "application/json, text/plain, */*";
const ACCEPT_IMAGE = "image/avif,image/webp,image/apng,image/*,*/*;q=0.8";
const ACCEPT_ANY = "*/*";
const ACCEPT_ENCODING = "gzip, deflate, br";

const USER_AGENTS = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
  "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
] as const;

const LOCALES = [
  { country: "AR", acceptLanguage: "es-AR,es;q=0.9,en;q=0.8" },
  { country: "US", acceptLanguage: "en-US,en;q=0.9" },
  { country: "ES", acceptLanguage: "es-ES,es;q=0.9,en;q=0.7" },
  { country: "BR", acceptLanguage: "pt-BR,pt;q=0.9,en;q=0.8" },
  { country: "DE", acceptLanguage: "de-DE,de;q=0.9,en;q=0.8" },
  { country: "GB", acceptLanguage: "en-GB,en;q=0.9" },
  { country: "MX", acceptLanguage: "es-MX,es;q=0.9,en;q=0.8" },
] as const;

const PUBLIC_FIRST_OCTETS = [23, 45, 62, 78, 81, 93, 104, 138, 151, 176, 181, 186, 190, 200, 201] as const;

const STATIC_CHUNKS = [
  "webpack-4f2a9c1e7b3d5a60",
  "main-app-9d1c3e5f7a2b4c68",
  "framework-1a2b3c4d5e6f7a8b",
  "app/layout-7c6b5a4f3e2d1c0b",
  "app/page-0f1e2d3c4b5a6978",
  "app/blog/[slug]/page-5a4b3c2d1e0f9a8b",
  "app/login/page-3e4f5a6b7c8d9e0f",
  "4bd1b696-8c7d6e5f4a3b2c1d",
  "517-2b3c4d5e6f7a8b9c",
] as const;

const STYLESHEETS = ["a1b2c3d4e5f60718", "9f8e7d6c5b4a3921"] as const;

const BLOG_SLUGS = [
  "spring-collection-launch",
  "how-we-ship-orders",
  "sizing-guide",
  "behind-the-scenes",
  "returns-policy-update",
  "gift-ideas",
] as const;

const PRODUCT_IMAGES = ["sneaker-01.jpg", "backpack-03.jpg", "jacket-07.jpg", "cap-02.jpg"] as const;

const MISSING_PATHS = ["/apple-touch-icon-precomposed.png", "/blog/summer-sale-2023", "/products/legacy-item", "/robots.txt"] as const;

function mulberry32(seed: number): Rng {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let mixed = state;
    mixed = Math.imul(mixed ^ (mixed >>> 15), mixed | 1);
    mixed ^= mixed + Math.imul(mixed ^ (mixed >>> 7), mixed | 61);
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4294967296;
  };
}

function intBetween(rng: Rng, min: number, max: number): number {
  return min + Math.floor(rng() * (max - min + 1));
}

function at<T>(items: readonly T[], index: number): T {
  const item = items[index % items.length];
  if (item === undefined) throw new Error("origin-log-stream: empty pool");
  return item;
}

function pick<T>(rng: Rng, items: readonly T[]): T {
  return at(items, Math.floor(rng() * items.length));
}

function chance(rng: Rng, probability: number): boolean {
  return rng() < probability;
}

function cacheableStatus(rng: Rng): number {
  return chance(rng, 0.35) ? 304 : 200;
}

const LEGIT_ROUTES: readonly Route[] = [
  {
    weight: 10,
    shape: (rng) => ({ method: "GET", path: "/", status: cacheableStatus(rng), accept: ACCEPT_HTML, bodySize: 0 }),
  },
  {
    weight: 30,
    shape: (rng) => ({
      method: "GET",
      path: `/_next/static/chunks/${pick(rng, STATIC_CHUNKS)}.js`,
      status: cacheableStatus(rng),
      accept: ACCEPT_ANY,
      bodySize: 0,
    }),
  },
  {
    weight: 6,
    shape: (rng) => ({
      method: "GET",
      path: `/_next/static/css/${pick(rng, STYLESHEETS)}.css`,
      status: cacheableStatus(rng),
      accept: "text/css,*/*;q=0.1",
      bodySize: 0,
    }),
  },
  {
    weight: 6,
    shape: (rng) => ({
      method: "GET",
      path: "/_next/image",
      query: `url=%2Fimages%2F${pick(rng, PRODUCT_IMAGES)}&w=${pick(rng, [384, 640, 828])}&q=75`,
      status: cacheableStatus(rng),
      accept: ACCEPT_IMAGE,
      bodySize: 0,
    }),
  },
  {
    weight: 12,
    shape: (rng) => ({
      method: "GET",
      path: "/api/products",
      query: `page=${intBetween(rng, 1, 6)}`,
      status: 200,
      accept: ACCEPT_JSON,
      bodySize: 0,
    }),
  },
  {
    weight: 6,
    shape: (rng) => ({
      method: "GET",
      path: `/api/products/${intBetween(rng, 1, 48)}`,
      status: chance(rng, 0.04) ? 404 : 200,
      accept: ACCEPT_JSON,
      bodySize: 0,
    }),
  },
  {
    weight: 5,
    shape: () => ({ method: "GET", path: "/api/cart", status: 200, accept: ACCEPT_JSON, bodySize: 0 }),
  },
  {
    weight: 6,
    shape: (rng) => ({
      method: "POST",
      path: "/api/cart",
      status: 200,
      accept: ACCEPT_JSON,
      contentType: "application/json",
      bodySize: intBetween(rng, 180, 640),
    }),
  },
  {
    weight: 4,
    shape: () => ({ method: "GET", path: "/login", status: 200, accept: ACCEPT_HTML, bodySize: 0 }),
  },
  {
    weight: 3,
    shape: (rng) => ({
      method: "POST",
      path: "/login",
      status: 200,
      accept: ACCEPT_HTML,
      contentType: "application/x-www-form-urlencoded",
      bodySize: intBetween(rng, 160, 320),
    }),
  },
  {
    weight: 8,
    shape: (rng) => ({
      method: "GET",
      path: `/blog/${pick(rng, BLOG_SLUGS)}`,
      status: cacheableStatus(rng),
      accept: ACCEPT_HTML,
      bodySize: 0,
    }),
  },
  {
    weight: 2,
    shape: (rng) => ({
      method: "POST",
      path: "/api/checkout",
      status: 200,
      accept: ACCEPT_JSON,
      contentType: "application/json",
      bodySize: intBetween(rng, 900, 4096),
    }),
  },
  {
    weight: 1,
    shape: (rng) => ({
      method: "POST",
      path: "/api/contact",
      status: 200,
      accept: ACCEPT_JSON,
      contentType: "application/json",
      bodySize: intBetween(rng, 300, 2400),
    }),
  },
  {
    weight: 3,
    shape: (rng) => ({ method: "GET", path: "/favicon.ico", status: cacheableStatus(rng), accept: ACCEPT_IMAGE, bodySize: 0 }),
  },
  {
    weight: 2,
    shape: (rng) => ({ method: "GET", path: pick(rng, MISSING_PATHS), status: 404, accept: ACCEPT_HTML, bodySize: 0 }),
  },
];

const LEGIT_TOTAL_WEIGHT = LEGIT_ROUTES.reduce((sum, route) => sum + route.weight, 0);

function pickRoute(rng: Rng): Route {
  let remaining = rng() * LEGIT_TOTAL_WEIGHT;
  for (const route of LEGIT_ROUTES) {
    remaining -= route.weight;
    if (remaining < 0) return route;
  }
  return at(LEGIT_ROUTES, LEGIT_ROUTES.length - 1);
}

function makeClients(rng: Rng, count: number, taken: Set<string>): Client[] {
  const clients: Client[] = [];
  while (clients.length < count) {
    const ip = `${pick(rng, PUBLIC_FIRST_OCTETS)}.${intBetween(rng, 1, 254)}.${intBetween(rng, 1, 254)}.${intBetween(rng, 1, 254)}`;
    if (taken.has(ip)) continue;
    taken.add(ip);
    const locale = pick(rng, LOCALES);
    clients.push({ ip, userAgent: pick(rng, USER_AGENTS), acceptLanguage: locale.acceptLanguage, country: locale.country });
  }
  return clients;
}

function toRequest(
  timestamp: number,
  client: Client,
  shape: RequestShape,
  extraHeaders: Record<string, string>,
): FunnelRequest {
  const headers: Record<string, string> = {
    host: HOST,
    "user-agent": client.userAgent,
    accept: shape.accept,
    "accept-encoding": ACCEPT_ENCODING,
    "accept-language": client.acceptLanguage,
  };
  if (shape.contentType !== undefined) {
    headers["content-type"] = shape.contentType;
    headers["content-length"] = String(shape.bodySize);
  }
  Object.assign(headers, extraHeaders);
  return {
    timestamp,
    ip: client.ip,
    method: shape.method,
    path: shape.path,
    ...(shape.query === undefined ? {} : { query: shape.query }),
    status: shape.status,
    userAgent: client.userAgent,
    ...(shape.contentType === undefined ? {} : { contentType: shape.contentType }),
    bodySize: shape.bodySize,
    country: client.country,
    headers,
  };
}

export function generateOriginLogStream(options: StreamOptions = {}): GeneratedStream {
  const legitRequests = options.legitRequests ?? 400;
  const attackRequests = options.attackRequests ?? 8;
  const rng = mulberry32(options.seed ?? 1);

  const takenIps = new Set<string>();
  const legitClients = makeClients(rng, options.legitClientIps ?? 120, takenIps);
  const attackClients = makeClients(rng, options.attackClientIps ?? 2, takenIps);

  const requests: FunnelRequest[] = [];

  for (let index = 0; index < legitRequests; index += 1) {
    // The first pass walks every client once, so the stream really has legitClientIps distinct IPs
    // instead of however many a random draw happens to hit.
    const client = index < legitClients.length ? at(legitClients, index) : pick(rng, legitClients);
    const timestamp = WINDOW_START_MS + intBetween(rng, 0, WINDOW_MS - 1);
    requests.push(toRequest(timestamp, client, pickRoute(rng).shape(rng), {}));
  }

  const burstStart = WINDOW_START_MS + intBetween(rng, Math.floor(WINDOW_MS * 0.3), Math.floor(WINDOW_MS * 0.7));
  for (let index = 0; index < attackRequests; index += 1) {
    const shape: RequestShape = {
      method: "POST",
      path: "/",
      status: chance(rng, 0.4) ? 500 : 200,
      accept: ACCEPT_ANY,
      contentType: "text/plain;charset=UTF-8",
      bodySize: intBetween(rng, 2 * MEGABYTE, 8 * MEGABYTE),
    };
    const timestamp = burstStart + intBetween(rng, 0, BURST_MS - 1);
    requests.push(
      toRequest(timestamp, at(attackClients, index), shape, { [CVE_NEXT_RESUME_HEADER.name]: CVE_NEXT_RESUME_HEADER.value }),
    );
  }

  // Array.prototype.sort is stable, so equal timestamps keep generation order and the stream stays deterministic.
  requests.sort((left, right) => left.timestamp - right.timestamp);

  return {
    requests,
    attackHeader: CVE_NEXT_RESUME_HEADER.name,
    attackIps: attackClients.map((client) => client.ip),
  };
}
