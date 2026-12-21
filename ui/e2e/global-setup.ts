import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync } from "node:fs";

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Missing ${name}; run Playwright through ui/playwright.config.ts`);
  }
  return value;
}

export default function globalSetup(): void {
  const repoRoot = requireEnv("DELEGBENCH_E2E_REPO_ROOT");
  const resultsDir = requireEnv("DELEGBENCH_E2E_RESULTS_DIR");

  rmSync(resultsDir, { recursive: true, force: true });
  mkdirSync(resultsDir, { recursive: true });

  const output = execFileSync(
    "uv",
    ["run", "delegbench", "run", "--preset", "quick", "--seed", "0"],
    {
      cwd: repoRoot,
      env: { ...process.env, DELEGBENCH_RESULTS_DIR: resultsDir },
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  const match = /run_id:\s*(run-[A-Za-z0-9-]+)/.exec(output);
  if (!match) {
    throw new Error(`Could not determine seeded quick run id from: ${output}`);
  }
  if (!/systems:\s*7/.test(output) || !/adaptive_curves:\s*[1-9]/.test(output)) {
    throw new Error(`Seeded quick run did not include all systems and adaptive curves: ${output}`);
  }
}
