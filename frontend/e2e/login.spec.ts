import { expect, test } from "@playwright/test";
import { uid } from "./helpers";

test("unauthenticated visitors are sent to the sign-in page", async ({ page }) => {
  await page.goto("/incidents");
  await expect(page).toHaveURL(/\/login/);
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
});

test("session bootstrap offers recovery when the API cannot be reached", async ({ page }) => {
  await page.route("**/api/auth/me", (route) => route.abort());
  await page.goto("/login");
  await expect(page.getByRole("heading", { name: "TrustMesh could not check your session" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Try connection again" })).toBeVisible();
});

test("wrong credentials show an error and do not reveal whether the account exists", async ({ page }) => {
  await page.goto("/login");
  await page.getByLabel("E-mail").fill(`nobody-${uid()}@example.com`);
  await page.getByLabel("Password").fill("not-the-password-123");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toContainText(/invalid credentials/i);
});

test("registration validates the password length before calling the server", async ({ page }) => {
  await page.goto("/register");
  await page.getByLabel("Full name").fill("Short Password");
  await page.getByLabel("E-mail").fill(`short-${uid()}@example.com`);
  await page.getByLabel("Password").fill("short");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByText(/at least 12 characters/i).first()).toBeVisible();
});
