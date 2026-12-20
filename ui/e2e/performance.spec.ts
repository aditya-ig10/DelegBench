import { expect, test } from "@playwright/test";

import { API_BASE, escapeRegExp, pickCompletedRun, sseBody, selectRun } from "./helpers";

const INITIAL_LOAD_BUDGET_MS = 5_000;
const LARGE_GRAPH_BUDGET_MS = 5_000;
const INTERACTION_BUDGET_MS = 1_000;
const LARGE_GRAPH_RUN_ID = "run-20260101T000000Z-graph500";
const LARGE_GRAPH_NODES = 500;

test("initial page load stays inside the navigation performance budget", async ({ page }) => {
  await page.goto("/", { waitUntil: "load" });
  await expect(page.getByTestId("top-bar")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();

  const timings = await page.evaluate(() => {
    const navigation = performance.getEntriesByType("navigation")[0] as
      | PerformanceNavigationTiming
      | undefined;
    const paint = performance.getEntriesByType("paint");
    const firstContentfulPaint =
      paint.find((entry) => entry.name === "first-contentful-paint")?.startTime ?? null;
    return {
      domContentLoaded: navigation?.domContentLoadedEventEnd ?? Number.POSITIVE_INFINITY,
      load: navigation?.loadEventEnd ?? Number.POSITIVE_INFINITY,
      firstContentfulPaint,
    };
  });

  expect(timings.domContentLoaded).toBeLessThan(INITIAL_LOAD_BUDGET_MS);
  expect(timings.load).toBeLessThan(INITIAL_LOAD_BUDGET_MS);
  expect(timings.firstContentfulPaint).not.toBeNull();
  expect(timings.firstContentfulPaint ?? Infinity).toBeLessThan(INITIAL_LOAD_BUDGET_MS);
});

test("a 500-node delegation graph renders and remains interactive inside budget", async ({
  page,
  request,
}) => {
  const completed = await pickCompletedRun(request);
  const run = {
    ...completed,
    run_id: LARGE_GRAPH_RUN_ID,
    created_at: "2026-01-01T00:00:00Z",
    started_at: "2026-01-01T00:00:00Z",
    finished_at: "2026-01-01T00:00:01Z",
    progress: 1,
    status: "completed",
    error: null,
    git_commit: "0000000000000000000000000000000000000000",
    simulated: true,
    config: {
      ...completed.config,
      systems: ["vdap"],
      suites: ["ed25519"],
      workload_preset: "quick",
      depth: 4,
      fan_out: 5,
      seed: 0,
      n_seeds: 1,
      attack_toggles: {
        mode: "none",
        selected: [],
        include_adaptive: false,
        adaptive_budgets: [10],
        include_post_freeze: false,
      },
    },
  };

  const events: Array<Record<string, unknown>> = [];
  for (let index = 0; index < LARGE_GRAPH_NODES; index += 1) {
    events.push({
      run_id: LARGE_GRAPH_RUN_ID,
      seq: index + 1,
      t_sim: index * 0.1,
      t_wall_ns: (index + 1) * 1000,
      type: index === 0 ? "token_issued" : "delegated",
      actor: "vdap",
      payload: {
        system: "vdap",
        suite: "ed25519",
        seed: 0,
        node_id: `node-${String(index).padStart(4, "0")}`,
        parent_node_id:
          index === 0 ? null : `node-${String(index - 1).padStart(4, "0")}`,
        token_id: `token-${String(index).padStart(4, "0")}`,
        depth: index % 4,
        chain_depth: index,
        token_bytes: 512 + index,
        scope: {
          resource: "org/**",
          actions: ["read"],
          caveats: {},
          expires_at: 4_000_000_000,
          max_depth: 16,
        },
      },
    });
  }
  events.push({
    run_id: LARGE_GRAPH_RUN_ID,
    seq: LARGE_GRAPH_NODES + 1,
    t_sim: LARGE_GRAPH_NODES * 0.1,
    t_wall_ns: (LARGE_GRAPH_NODES + 2) * 1000,
    type: "run_finished",
    actor: "harness",
    payload: {
      run_id: LARGE_GRAPH_RUN_ID,
      status: "completed",
      n_decisions: 0,
      n_systems: 1,
      n_adaptive_curves: 0,
    },
  });

  await page.route(
    new RegExp(`^${escapeRegExp(API_BASE)}/runs(?:\\?limit=50)?$`),
    (route) => route.fulfill({ json: { runs: [run], total: 1 } }),
  );
  await page.route(
    new RegExp(`^${escapeRegExp(API_BASE)}/runs/${escapeRegExp(LARGE_GRAPH_RUN_ID)}$`),
    (route) => route.fulfill({ json: run }),
  );
  await page.route(
    new RegExp(
      `^${escapeRegExp(API_BASE)}/runs/${escapeRegExp(LARGE_GRAPH_RUN_ID)}/events(?:\\?.*)?$`,
    ),
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "text/event-stream",
        body: sseBody(events),
      }),
  );

  await page.goto("/live");
  await expect(
    page.getByTestId("run-selector").getByRole("combobox"),
  ).toBeEnabled({ timeout: 10_000 });

  const renderStarted = Date.now();
  await selectRun(page, LARGE_GRAPH_RUN_ID);
  await expect(page.getByTestId("delegation-graph")).toContainText(
    `${LARGE_GRAPH_NODES + 2} nodes`,
    { timeout: LARGE_GRAPH_BUDGET_MS + 2_000 },
  );
  const graphReadyMs = Date.now() - renderStarted;
  expect(graphReadyMs).toBeLessThan(LARGE_GRAPH_BUDGET_MS);

  const interactionStarted = Date.now();
  await page.getByRole("button", { name: "Accessible list view" }).click();
  await expect(page.getByTestId("graph-list-view")).toBeVisible();
  expect(Date.now() - interactionStarted).toBeLessThan(INTERACTION_BUDGET_MS);
  await expect(page.getByTestId("graph-list-view").locator("li")).toHaveCount(
    LARGE_GRAPH_NODES + 2 + LARGE_GRAPH_NODES,
  );
});
