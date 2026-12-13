import { expect, test } from "@playwright/test";

const PAGES: { path: string; heading: string }[] = [
  { path: "/", heading: "Overview" },
  { path: "/applications", heading: "Applications" },
  { path: "/vulnerabilities", heading: "Vulnerabilities" },
  { path: "/behavior", heading: "Behavior" },
  { path: "/policies", heading: "Policies" },
  { path: "/incidents", heading: "Incidents" },
  { path: "/appclone", heading: "AppClone" },
  { path: "/integrations", heading: "Integrations" },
  { path: "/settings", heading: "Settings" },
  { path: "/audit", heading: "Audit Log" },
];

test("primary navigation lists the ten product areas", async ({ page }) => {
  await page.goto("/");
  const nav = page.getByRole("navigation", { name: "Primary" });
  for (const { heading } of PAGES) await expect(nav.getByRole("link", { name: heading, exact: false }).first()).toBeVisible();
});

for (const { path, heading } of PAGES) {
  test(`${path} renders without a client error`, async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (e) => errors.push(e.message));
    const res = await page.goto(path);
    expect(res?.status()).toBe(200);
    // With the control plane up the page has its own h1; when it is down the page must say so instead of rendering blank.
    const title = page.getByRole("heading", { level: 1, name: heading });
    const offline = page.getByRole("alert").or(page.getByText("No application yet"));
    await expect(title.or(offline).first()).toBeVisible();
    await expect(page.getByText("This view failed to render")).toHaveCount(0);
    expect(errors).toEqual([]);
  });
}

test("the browser never receives the user token", async ({ page }) => {
  const bodies: string[] = [];
  page.on("response", async (res) => {
    if (res.url().startsWith("http://localhost:4000")) bodies.push(await res.text().catch(() => ""));
  });
  await page.goto("/settings");
  await page.goto("/demo");
  expect(bodies.join("\n")).not.toContain("immune_ut_");
});

test("demo page shows both sides and the scenario buttons", async ({ page }) => {
  await page.goto("/demo");
  await expect(page.getByRole("heading", { name: "Without Immune", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "With Immune", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Exploit a known vulnerable dependency" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Read another customer’s data" })).toBeVisible();
});

test("state-changing proxy calls from another origin are refused", async ({ request }) => {
  const res = await request.post("/api/cp/v1/policies", { headers: { origin: "http://evil.test", "sec-fetch-site": "cross-site" }, data: {} });
  expect(res.status()).toBe(403);
});
