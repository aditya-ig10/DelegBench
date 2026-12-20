import { expect, type APIRequestContext, type Page } from "@playwright/test";

export const API_BASE = process.env.DELEGBENCH_E2E_API_URL ?? "http://127.0.0.1:8010";

export interface RunInfoShape {
  run_id: string;
  status: string;
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
  progress: number;
  git_commit?: string | null;
  error?: string | null;
  demo_seed?: boolean;
  simulated: true;
  config: {
    systems: string[];
    suites: string[];
    workload_preset: string;
    depth: number;
    fan_out: number;
    seed: number;
    n_seeds: number;
    narrowing_strategy: string;
    attack_toggles: {
      mode: string;
      selected: string[];
      include_adaptive: boolean;
      adaptive_budgets: number[];
      include_post_freeze: boolean;
    };
  };
}

export async function selectRun(page: Page, runId: string): Promise<void> {
  const trigger = page.getByTestId("run-selector").getByRole("combobox");
  await expect(trigger).toBeEnabled();
  await trigger.click();
  await page.getByRole("option").filter({ hasText: runId }).click();
  await expect(page.getByRole("listbox")).toHaveCount(0);
}

export async function pickCompletedRun(request: APIRequestContext): Promise<RunInfoShape> {
  const response = await request.get(`${API_BASE}/runs?limit=50`);
  expect(response.ok()).toBe(true);
  const payload = (await response.json()) as { runs: RunInfoShape[] };
  const completed = payload.runs.filter((run) => run.status === "completed");
  expect(completed.length).toBeGreaterThan(0);
  return completed.sort(
    (left, right) =>
      Number(right.config.attack_toggles?.include_adaptive ?? false) -
        Number(left.config.attack_toggles?.include_adaptive ?? false) ||
      right.config.systems.length - left.config.systems.length,
  )[0]!;
}

export function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function sseBody(events: Array<Record<string, unknown>>): string {
  return events.map((event) => `data: ${JSON.stringify(event)}\n\n`).join("");
}
