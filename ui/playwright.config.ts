import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { defineConfig } from "@playwright/test";

const UI_ROOT = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(UI_ROOT, "..");
const RESULTS_DIR = resolve(REPO_ROOT, ".e2e-results");
const API_PORT = 8010;
const WEB_PORT = 5173;
const API_URL = `http://127.0.0.1:${API_PORT}`;
const WEB_URL = `http://127.0.0.1:${WEB_PORT}`;

process.env.DELEGBENCH_RESULTS_DIR = RESULTS_DIR;
process.env.DELEGBENCH_E2E_API_URL = API_URL;
process.env.DELEGBENCH_E2E_UI_URL = WEB_URL;
process.env.DELEGBENCH_E2E_RESULTS_DIR = RESULTS_DIR;
process.env.DELEGBENCH_E2E_REPO_ROOT = REPO_ROOT;

export default defineConfig({
  testDir: ".",
  testMatch: ["src/**/*.e2e.ts", "e2e/**/*.spec.ts"],
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  workers: process.env.CI ? 2 : undefined,
  timeout: 120_000,
  expect: {
    timeout: 10_000,
    toHaveScreenshot: {
      maxDiffPixelRatio: 0.025,
      animations: "disabled",
    },
  },
  reporter: process.env.CI ? [["github"], ["list"]] : [["list"]],
  snapshotPathTemplate: "e2e/__screenshots__/{arg}{ext}",
  globalSetup: "./e2e/global-setup.ts",
  use: {
    baseURL: WEB_URL,
    headless: true,
    actionTimeout: 15_000,
    navigationTimeout: 30_000,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "off",
  },
  webServer: [
    {
      command: `uv run uvicorn delegbench.api.app:app --host 127.0.0.1 --port ${API_PORT}`,
      cwd: REPO_ROOT,
      env: { ...process.env, DELEGBENCH_RESULTS_DIR: RESULTS_DIR },
      url: `${API_URL}/health`,
      reuseExistingServer: false,
      timeout: 120_000,
    },
    {
      command: `VITE_API_BASE_URL=${API_URL} pnpm dev --host 127.0.0.1`,
      cwd: UI_ROOT,
      env: { ...process.env, VITE_API_BASE_URL: API_URL },
      url: WEB_URL,
      reuseExistingServer: false,
      timeout: 120_000,
    },
  ],
  outputDir: "test-results",
});

