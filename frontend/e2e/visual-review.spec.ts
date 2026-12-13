import { expect, test } from "@playwright/test";
import { mkdir } from "node:fs/promises";
import path from "node:path";

const reviewSession = {
  user: { id: "review-user", email: "review@example.invalid", full_name: "TrustMesh Review" },
  csrf_token: "visual-review-only",
  active_organization: { id: "review-org", name: "Northstar Response", slug: "northstar-response", role: "owner" },
  memberships: [{ organization_id: "review-org", organization_name: "Northstar Response", slug: "northstar-response", role: "owner" }],
  permissions: ["ack:read", "audit:read", "evidence:read", "evidence:upload", "evidence:verify", "handover:read", "incident:read", "integration:read", "member:read", "telemetry:read"],
};

const reviewDashboard = {
  incidents: { total: 3, by_status: { reported: 1, in_progress: 1, resolved: 1 } },
  evidence: { owned: 24, registered: 18, registration_in_progress: 0, registration_failed: 0, verified: 12 },
  pending_acknowledgments: { incidents: 1, evidence: 1, total: 2 },
  handovers: {
    total: 4, outgoing: 3, incoming: 1, signed_commitments: 2, awaiting_receiver: 1,
    by_status: { draft: 1, pending_registry: 1, pending_acknowledgment: 1, receipt_pending_registry: 0, accepted: 1, rejected: 0, verification_incomplete: 0, revoked: 0 },
  },
  recent_exchange_activity: [
    { id: "handover-event-1", event_type: "handover.commitment_anchored", incident_id: "incident-1", incident_reference: "TM-2026-014", organization_name: "Northstar Response", created_at: "2026-12-11T14:20:00Z" },
    { id: "handover-event-2", event_type: "handover.receiver_receipt_signed", incident_id: "incident-2", incident_reference: "TM-2026-013", organization_name: "Northstar Response", created_at: "2026-12-11T11:05:00Z" },
  ],
  recent_activity: [
    { id: "event-1", event_type: "evidence.verification_performed", incident_id: "incident-1", incident_reference: "TM-2026-014", organization_name: "Northstar Response", created_at: "2026-12-11T14:20:00Z" },
    { id: "event-2", event_type: "handover.receipt_prepared", incident_id: "incident-2", incident_reference: "TM-2026-013", organization_name: "Northstar Response", created_at: "2026-12-11T11:05:00Z" },
    { id: "event-3", event_type: "evidence.uploaded", incident_id: "incident-1", incident_reference: "TM-2026-014", organization_name: "Northstar Response", created_at: "2026-12-10T17:45:00Z" },
  ],
  registry: { mode: "not_configured", round_trip_verified: false, blockchain_configured: false, last_readback_verified_at: null, endpoint_host: null, counts: { pending: 0, submitting: 0, retry_scheduled: 0, submitted: 0, registered: 0, failed: 0 }, last_error: null },
};

test("captures the current interface with a clearly synthetic workspace fixture", async ({ page }) => {
  test.setTimeout(90_000);
  const reviewDir = process.env.TRUSTMESH_REVIEW_DIR ?? path.resolve(process.cwd(), "..", "docs", "screenshots", "review-2026-12-12-v5");
  await mkdir(reviewDir, { recursive: true });
  let authenticated = false;

  await page.route("**/api/**", async (route) => {
    const pathname = new URL(route.request().url()).pathname;
    const payload = pathname === "/api/auth/me" ? (authenticated ? reviewSession : null)
      : pathname === "/api/dashboard" ? reviewDashboard
        : pathname === "/api/notifications" ? { items: [], unread_count: 0 }
          : {};
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(payload) });
  });

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/login");
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  await page.screenshot({ path: path.join(reviewDir, "login-desktop-1440x900.png"), fullPage: true });

  authenticated = true;
  await page.goto("/overview");
  await expect(page.getByTestId("trustmesh-overview")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Proof of Exchange" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Compellio Registry" })).toHaveCount(2);
  await expect(page.getByRole("heading", { name: "Compellio Registry" }).first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Handover status" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Evidence exchange, step by step" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Recent exchange activity" })).toBeVisible();
  await expect(page.getByText("Outgoing declarations with sender signatures")).toBeVisible();
  await expect(page.getByText("Accepted with required anchors checked")).toBeVisible();
  await expect(page.getByRole("link", { name: "Review handovers" })).toHaveAttribute("href", "/handovers");
  await expect(page.getByRole("link", { name: "Review acknowledgments" })).toHaveAttribute("href", "/acknowledgments");
  await page.screenshot({ path: path.join(reviewDir, "overview-desktop-1440x900.png"), fullPage: true });

  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.locator("html").evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);
  for (const row of await page.locator(".dashboard-attention-item").all()) {
    const copy = await row.locator(".dashboard-attention-copy").boundingBox();
    const action = await row.locator(".dashboard-attention-link").boundingBox();
    expect(copy).not.toBeNull();
    expect(action).not.toBeNull();
    expect(copy!.width).toBeGreaterThan(160);
    expect(action!.y).toBeGreaterThanOrEqual(copy!.y + copy!.height - 1);
  }
  await page.screenshot({ path: path.join(reviewDir, "overview-mobile-390x844.png"), fullPage: true });
  const openMenu = page.getByRole("button", { name: "Open menu" });
  await openMenu.click();
  const mobileDialog = page.getByRole("dialog", { name: "Mobile navigation" });
  await expect(mobileDialog).toBeVisible();
  await expect(mobileDialog).toHaveAttribute("aria-modal", "true");
  await expect(openMenu).toHaveAttribute("aria-expanded", "true");
  await expect(page.getByRole("link", { name: "Overview", exact: true })).toBeFocused();
  await expect(page.getByTestId("workspace-main-content")).toHaveJSProperty("inert", true);
  await expect(page.locator("body")).toHaveCSS("overflow", "hidden");
  await page.screenshot({ path: path.join(reviewDir, "navigation-mobile-390x844.png"), fullPage: false });

  const drawerLinks = mobileDialog.getByRole("link");
  await drawerLinks.first().focus();
  await page.keyboard.press("Shift+Tab");
  await expect(drawerLinks.last()).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(mobileDialog).toBeHidden();
  await expect(openMenu).toHaveAttribute("aria-expanded", "false");
  await expect(openMenu).toBeFocused();
  await expect(page.getByTestId("workspace-main-content")).toHaveJSProperty("inert", false);
  await expect(page.locator("body")).not.toHaveCSS("overflow", "hidden");

  reviewDashboard.handovers.total = 8;
  reviewDashboard.handovers.outgoing = 4;
  reviewDashboard.handovers.incoming = 4;
  reviewDashboard.handovers.signed_commitments = 3;
  reviewDashboard.handovers.by_status = {
    draft: 1, pending_registry: 1, pending_acknowledgment: 1, receipt_pending_registry: 1,
    accepted: 1, rejected: 1, verification_incomplete: 1, revoked: 1,
  };
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/overview");
  const handoverTones = [
    ["draft", "neutral"], ["pending_registry", "warn"], ["pending_acknowledgment", "warn"],
    ["receipt_pending_registry", "warn"], ["accepted", "ok"], ["rejected", "bad"],
    ["verification_incomplete", "warn"], ["revoked", "bad"],
  ];
  for (const [status, tone] of handoverTones) {
    await expect(page.getByTestId("handover-status-" + status)).toHaveAttribute("data-tone", tone);
  }
});
