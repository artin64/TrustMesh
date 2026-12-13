import { expect, test } from "@playwright/test";
import { pdf, signUp, uid } from "./helpers";

test("two organizations: report, acknowledge, verify, and detect a changed copy", async ({ browser }) => {
  const id = uid();
  const a = await (await browser.newContext()).newPage();
  const b = await (await browser.newContext()).newPage();
  await signUp(a, `a-${id}`, `E2E Alpha ${id}`);
  await signUp(b, `b-${id}`, `E2E Bravo ${id}`);
  const original = pdf(id);

  // Organization A: create the incident, upload evidence, share it, report.
  await a.goto("/incidents");
  await a.getByRole("button", { name: "New incident" }).click();
  await a.getByLabel("Title").fill(`Ransomware ${id}`);
  await a.getByPlaceholder("organization-identifier").fill(`e2e-bravo-${id}`);
  await a.getByRole("button", { name: "Look up" }).click();
  await expect(a.getByText(`E2E Bravo ${id}`)).toBeVisible();
  await a.getByRole("button", { name: "Create draft" }).click();
  await expect(a.getByText(/Draft/).first()).toBeVisible();
  await a.getByRole("tab", { name: /^Evidence/ }).click();
  await a.locator("#ev-file").setInputFiles({ name: "report.pdf", mimeType: "application/pdf", buffer: original });
  await a.getByLabel("Title").fill("Incident report");
  await a.getByRole("button", { name: "Upload and hash" }).click();
  await expect(a.getByText(/Evidence stored/)).toBeVisible();
  await expect(a.getByText(/SHA-256/).first()).toBeVisible();
  await a.getByRole("button", { name: /^Share with/ }).click();
  await a.getByRole("button", { name: "Report & notify" }).click();
  await a.getByRole("button", { name: "Confirm report" }).click();
  await expect(a.getByText("Notified", { exact: true }).first()).toBeVisible();

  // Organization B: sees it under "Received" and acknowledges receipt.
  await b.goto("/incidents?role=received");
  await b.getByRole("link", { name: /INC-/ }).first().click();
  await b.getByRole("tab", { name: /^Acknowledgments/ }).click();
  await b.getByRole("button", { name: "Record as a new event" }).click();
  await expect(b.getByText("Acknowledged", { exact: true }).first()).toBeVisible();

  // Verification: the original is never reported as compromised; a changed copy always is.
  await b.goto("/verify");
  await b.getByLabel("Evidence").selectOption({ index: 1 });
  await b.locator("#v-file").setInputFiles({ name: "report.pdf", mimeType: "application/pdf", buffer: original });
  await b.getByRole("button", { name: "Run verification" }).click();
  const outcome = b.getByTestId("verification-outcome");
  await expect(outcome).toBeVisible();
  expect(["INTEGRITY_CONFIRMED", "REGISTRY_UNAVAILABLE", "VERIFICATION_INCOMPLETE"]).toContain(await outcome.getAttribute("data-outcome"));

  await b.locator("#v-file").setInputFiles({ name: "report.pdf", mimeType: "application/pdf", buffer: pdf(id, "% altered after submission\n") });
  await b.getByRole("button", { name: "Run verification" }).click();
  await expect(b.getByTestId("verification-outcome")).toHaveAttribute("data-outcome", "INTEGRITY_COMPROMISED");
  await expect(b.getByText("INTEGRITETI I CENUAR")).toBeVisible();
});
