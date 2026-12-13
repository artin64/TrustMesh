import { expect, Page, test } from "@playwright/test";
import { signUp, uid } from "./helpers";

const noHorizontalScroll = async (page: Page) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);

test("sign-in page fits the viewport", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  await noHorizontalScroll(page);
});

test("authenticated workspaces fit the supported viewport matrix", async ({ page }) => {
  test.setTimeout(180_000);
  await signUp(page, `matrix-${uid()}`, `E2E Viewport ${uid()}`);

  const viewports = [
    { width: 1920, height: 1080 },
    { width: 1600, height: 900 },
    { width: 1440, height: 900 },
    { width: 1366, height: 768 },
    { width: 1024, height: 768 },
    { width: 768, height: 1024 },
    { width: 430, height: 932 },
    { width: 390, height: 844 },
    { width: 375, height: 812 },
    { width: 320, height: 700 },
  ];
  const routes = [
    "/overview", "/incidents", "/evidence", "/capsules", "/handovers", "/verify",
    "/acknowledgments", "/audit", "/integration", "/operations", "/members", "/settings",
  ];

  for (const route of routes) {
    await page.goto(route);
    await expect(page.locator("main h1, main h2").first()).toBeVisible();
    for (const viewport of viewports) {
      await page.setViewportSize(viewport);
      await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(viewport.width + 1);
    }
  }

  await page.setViewportSize({ width: 320, height: 700 });
  const openMenu = page.getByRole("button", { name: "Open menu" });
  await openMenu.click();
  await expect(openMenu).toHaveAttribute("aria-expanded", "true");
  await expect(page.getByRole("dialog", { name: "Mobile navigation" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Overview", exact: true })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(openMenu).toHaveAttribute("aria-expanded", "false");
  await expect(openMenu).toBeFocused();
  await openMenu.click();
  await page.getByRole("link", { name: "Incidents", exact: true }).click();
  await expect(page).toHaveURL(/\/incidents/);
  await expect(openMenu).toHaveAttribute("aria-expanded", "false");
  await expect(openMenu).toBeFocused();

  await page.setViewportSize({ width: 1280, height: 844 });
  await page.keyboard.press("Control+k");
  const launcher = page.getByRole("dialog", { name: "Find a page or workflow" });
  await expect(launcher).toBeVisible();
  await page.getByRole("textbox", { name: "Search pages and workflows" }).fill("Incidents");
  await page.getByRole("link", { name: /Incidents.*Workspace|Incidents.*Investigation/ }).first().click();
  await expect(page).toHaveURL(/\/incidents/);
  await expect(launcher).toBeHidden();
  await expect(page.getByRole("button", { name: "Open page and workflow search" })).toBeFocused();
});
