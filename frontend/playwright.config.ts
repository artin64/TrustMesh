import { defineConfig, devices } from "@playwright/test";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const frontendRoot = path.dirname(fileURLToPath(import.meta.url));
const repositoryRoot = path.resolve(frontendRoot, "..");
const externalStack = process.env.E2E_EXTERNAL_STACK === "true";
const localPython = path.join(repositoryRoot, ".venv", "Scripts", "python.exe");
const python = process.env.E2E_PYTHON ?? (existsSync(localPython) ? localPython : "python");
const quoteCommandArg = (value: string): string => `"${value.replaceAll('"', '\\"')}"`;
const pythonCommand = /[\\/\s]/.test(python) ? quoteCommandArg(python) : python;

// Default to a disposable, same-origin app with temporary SQLite and file storage.
// To exercise a separately prepared Compose stack, set E2E_EXTERNAL_STACK=true.
// A locked-down workstation can reuse local Chrome/Edge via E2E_CHROME_EXECUTABLE.
export default defineConfig({
  testDir: "./e2e",
  timeout: 90_000,
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: process.env.E2E_BASE_URL ?? (externalStack ? "http://localhost:8080" : "http://127.0.0.1:8010"),
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    launchOptions: {
      executablePath: process.env.E2E_CHROME_EXECUTABLE || undefined,
      timeout: 15_000,
    },
  },
  webServer: externalStack ? undefined : {
    command: `${pythonCommand} ${quoteCommandArg(path.join(repositoryRoot, "scripts", "e2e_harness.py"))} --host 127.0.0.1 --port 8010`,
    url: "http://127.0.0.1:8010/",
    cwd: repositoryRoot,
    reuseExistingServer: false,
    timeout: 30_000,
  },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"] } },
    { name: "tablet", use: { ...devices["Desktop Chrome"], viewport: { width: 820, height: 1180 } }, testMatch: /responsive\.spec\.ts/ },
    { name: "phone", use: { ...devices["Pixel 5"] }, testMatch: /responsive\.spec\.ts/ },
  ],
});
