import { expect, Page } from "@playwright/test";

export const PASSWORD = "f9#Kp_27!TuZ8-mX4";
export const uid = (): string => `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
export const pdf = (marker: string, extra = ""): Buffer => Buffer.from(`%PDF-1.7\n1 0 obj<<>>endobj\n%${marker}\n${extra}%%EOF\n`);

/** Registers a user and creates an organization; ends on the dashboard. */
export async function signUp(page: Page, tag: string, orgName: string): Promise<string> {
  const email = `e2e-${tag}@example.com`;
  await page.goto("/register");
  await page.getByLabel("Full name").fill(`E2E ${tag}`);
  await page.getByLabel("E-mail").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(/\/setup/, { timeout: 30_000 });
  await page.getByLabel("Organization name").fill(orgName);
  await page.getByRole("button", { name: "Create organization" }).click();
  await expect(page.getByTestId("trustmesh-overview")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByRole("heading", { name: "Handover status" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Compellio Registry" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Recent activity" })).toBeVisible();
  await expect(page).toHaveURL(/\/overview$/, { timeout: 30_000 });
  return email;
}
