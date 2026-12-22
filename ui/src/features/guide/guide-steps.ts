export interface GuideStep {
  id: string;
  title: string;
  description: string;
  /** CSS selector to spotlight on screen. When omitted, the step renders centered. */
  selector?: string;
}

const PAGE_STEPS: Record<string, GuideStep[]> = {
  "/": [
    {
      id: "dash-run-selector",
      title: "Select a benchmark run",
      description:
        "Pick any recorded run here. Your selection stays synced across Live Simulation, Benchmark Results, and the Dashboard.",
      selector: '[data-testid="run-selector"]',
    },
    {
      id: "dash-summary",
      title: "Active run snapshot",
      description:
        "Shows the real system count, random seeds, logged decisions, and delegation depth for the selected completed run.",
      selector: '[aria-label="Selected run summary"]',
    },
    {
      id: "dash-recent",
      title: "Recent runs",
      description:
        "Browse the latest indexed runs and click Select to load one across the entire app.",
      selector: '[aria-label="Recent runs"]',
    },
    {
      id: "dash-jump",
      title: "Workspaces and labs",
      description:
        "Jump directly into Live Simulation, Benchmark Results, Runs, PQC Lab, Attack Lab, or Token Inspector.",
      selector: '[aria-label="Jump to"]',
    },
  ],
  "/live": [
    {
      id: "live-new-run",
      title: "Start a live run",
      description:
        "Open the run configuration drawer to launch a new simulation against the local API, or refresh the available systems, suites, and attacks.",
      selector: '[data-testid="open-run-config"]',
    },
    {
      id: "live-playback",
      title: "Playback and lens controls",
      description:
        "Play, pause, step frame by frame, jump straight to the next denial, adjust speed, filter by system/suite/seed, or compare two compatible runs side by side.",
      selector: '[data-testid="playback-controls"]',
    },
    {
      id: "live-flow",
      title: "Depth-stage delegation flow",
      description:
        "Delegation steps are grouped into depth lanes so cards never overlap. Hover any card to trace its parent and child chain, filter by status, or click to inspect details.",
      selector: '[data-testid="delegation-graph"]',
    },
    {
      id: "live-events",
      title: "Event log and filters",
      description:
        "Inspect every revealed event streamed over SSE. Filter by system, event type, or decision outcome to narrow down failures quickly.",
      selector: '[data-testid="event-log"]',
    },
  ],
  "/results": [
    {
      id: "results-meta",
      title: "Selected run details",
      description:
        "Shows the run id, generation time, total decisions, systems, seeds, attacks, depth, workload preset, and crypto suites behind every chart.",
      selector: '[data-testid="results-meta"]',
    },
    {
      id: "results-seed-filter",
      title: "Seed subset filter",
      description:
        "Filter results down to specific seeds. Supported metrics are recomputed directly from the decision log, while unsupported values stay N/A.",
      selector: '[data-testid="seed-filter-trigger"]',
    },
    {
      id: "results-export",
      title: "Export real results",
      description:
        "Download the current view as CSV or JSON, copy a LaTeX table with provenance comments, or save charts on the active tab as PNG.",
      selector: '[aria-label="Export results"]',
    },
    {
      id: "results-tabs",
      title: "Analysis tabs",
      description:
        "Switch between Overview, Detection, False denial, Latency, Token size, Adaptive curves, and Capabilities to compare protocols fairly.",
      selector: '[role="tablist"]',
    },
  ],
  "/runs": [
    {
      id: "runs-table",
      title: "Indexed run bundles",
      description:
        "Review recorded runs, status, systems, seeds, commit hashes, and timestamps. Click Select on any row to share that run across every page.",
      selector: "main table",
    },
    {
      id: "runs-selector",
      title: "Quick run switcher",
      description:
        "Once a run is indexed, you can also switch between runs from this header dropdown without leaving your current page.",
      selector: '[data-testid="run-selector"]',
    },
  ],
  "/pqc": [
    {
      id: "pqc-suites",
      title: "Choose a signature suite",
      description:
        "Compare registered classical, post-quantum, and hybrid suites. Click any suite card to inspect it inside the interactive signature lab below.",
      selector: '[aria-label="PQC suite picker"]',
    },
    {
      id: "pqc-benchmarks",
      title: "Host benchmark charts",
      description:
        "Run a real benchmark on this machine to compare key and signature sizes, timings with p99, and token growth across delegation hops.",
      selector: '[aria-label="Host benchmark charts"]',
    },
    {
      id: "pqc-sign",
      title: "Interactive signature lab",
      description:
        "Generate keys, sign a delegation payload, verify signatures directly in your browser with @noble/post-quantum, and test tampering or downgrade attempts.",
      selector: '[aria-label="Interactive signature verification"]',
    },
    {
      id: "pqc-kem",
      title: "Sealed KEM envelope",
      description:
        "Inspect the exact byte breakdown of a sealed hybrid KEM transport envelope returned by the API.",
      selector: '[aria-label="Sealed KEM envelope"]',
    },
  ],
  "/attacks": [
    {
      id: "atk-config",
      title: "Configure an attack run",
      description:
        "Choose a protocol system, crypto suite, attack classes or individual attacks, and optional adaptive query budget before launching a quick run.",
      selector:
        "main form, main .xl\\:grid-cols-\\[minmax\\(0\\,360px\\)_minmax\\(0\\,1fr\\)\\] > :first-child",
    },
    {
      id: "atk-workspace",
      title: "Sticky run workspace",
      description:
        "Attach to any recorded run here. As you scroll the left config panel, this workspace stays pinned right beside you.",
      selector: '[data-testid="recorded-run-select"]',
    },
    {
      id: "atk-adaptive",
      title: "Adaptive budget curve",
      description:
        "Shows the published attacker success rate across query budgets for the selected run, using real harness results only.",
      selector: '[data-testid="adaptive-curve-card"]',
    },
    {
      id: "atk-feed",
      title: "Attack attempt feed",
      description:
        "Follow streamed attack attempts and decision outcomes in real time, including reason codes and oracle classifications.",
      selector: '[data-testid="attempt-feed"]',
    },
    {
      id: "atk-replay",
      title: "Replay an attack attempt",
      description:
        "Paste or tweak an individual attack attempt payload to replay it against a selected system and compare the response.",
      selector: '[data-testid="replay-attempt-panel"]',
    },
  ],
  "/inspector": [
    {
      id: "tok-system",
      title: "Choose the token system",
      description:
        "Pick the protocol adapter that issued the token so the backend inspects it using the right verification rules.",
      selector: '[data-testid="inspect-system-select"]',
    },
    {
      id: "tok-input",
      title: "Paste a token blob",
      description:
        "Paste a serialized delegation token here to preview its encoding format and validate it before inspection.",
      selector: '[data-testid="inspect-token-input"]',
    },
    {
      id: "tok-submit",
      title: "Run inspection",
      description:
        "Submit the token to decode each link card with signature status, scope diffs, expiry windows, and the exact failing check.",
      selector: '[data-testid="inspect-submit"]',
    },
    {
      id: "tok-meta",
      title: "Inspection results",
      description:
        "Shows metadata for the decoded chain along with each link card, parent-hash links, and any verification failure.",
      selector: '[data-testid="inspection-submission-meta"]',
    },
  ],
};

export function resolvePageGuideSteps(pathname: string): GuideStep[] {
  const candidates = PAGE_STEPS[pathname] ?? [
    {
      id: "fallback-intro",
      title: "DelegBench tour",
      description:
        "Select a recorded run in the top bar or press Cmd+K anytime to jump between workspaces, clear previous runs, or restart this guide.",
    },
  ];

  if (typeof document === "undefined") {
    return candidates;
  }

  const available = candidates.filter((step) => {
    if (!step.selector) return true;
    return document.querySelector(step.selector) !== null;
  });

  if (available.length === 0) {
    return [
      {
        id: "fallback-intro",
        title: "DelegBench tour",
        description:
          "Select a recorded run in the top bar or press Cmd+K anytime to jump between workspaces, clear previous runs, or restart this guide.",
      },
    ];
  }

  return available;
}
