import {
  Activity,
  BarChart3,
  FolderArchive,
  Home,
  KeyRound,
  ScanEye,
  Swords,
  type LucideIcon,
} from "lucide-react";

export type NavGroup = "Main" | "Labs";

export interface NavItem {
  title: string;
  path: string;
  code: string;
  module: string;
  description: string;
  shortHint: string;
  group: NavGroup;
  icon: LucideIcon;
}

export const NAV_GROUPS: NavGroup[] = ["Main", "Labs"];

export const NAV_ITEMS: NavItem[] = [
  {
    title: "Dashboard",
    path: "/",
    code: "OV",
    module: "N16",
    description: "Latest run summary and quick actions.",
    shortHint: "Run overview & recent activity",
    group: "Main",
    icon: Home,
  },
  {
    title: "Live Simulation",
    path: "/live",
    code: "LIVE",
    module: "N15",
    description: "Delegation graph, playback controls and event stream.",
    shortHint: "Watch delegation graphs replay live",
    group: "Main",
    icon: Activity,
  },
  {
    title: "Benchmark Results",
    path: "/results",
    code: "RES",
    module: "N16",
    description: "Leaderboard, detection, false denial, latency and token growth.",
    shortHint: "Compare detection, latency & token size",
    group: "Main",
    icon: BarChart3,
  },
  {
    title: "Runs & Reproducibility",
    path: "/runs",
    code: "RUNS",
    module: "N16",
    description: "Run index, environment, seeds, bundles and re-runs.",
    shortHint: "Browse saved bundles, seeds & commits",
    group: "Main",
    icon: FolderArchive,
  },
  {
    title: "PQC Lab",
    path: "/pqc",
    code: "PQC",
    module: "N17",
    description: "Suite sizes, timings, token growth and in-browser verification.",
    shortHint: "Benchmark & verify post-quantum keys",
    group: "Labs",
    icon: KeyRound,
  },
  {
    title: "Attack Lab",
    path: "/attacks",
    code: "ATK",
    module: "N18",
    description: "Attack classes, adaptive budget curves and attempt replay.",
    shortHint: "Run attacks & view success curves",
    group: "Labs",
    icon: Swords,
  },
  {
    title: "Token Inspector",
    path: "/inspector",
    code: "TOK",
    module: "N18",
    description: "Decode delegation chains, scope diffs and failing checks.",
    shortHint: "Inspect chains, scopes & failures",
    group: "Labs",
    icon: ScanEye,
  },
];

export function findNavItem(pathname: string): NavItem | undefined {
  if (pathname === "/") {
    return NAV_ITEMS.find((item) => item.path === "/");
  }
  return NAV_ITEMS.find(
    (item) => item.path !== "/" && (pathname === item.path || pathname.startsWith(`${item.path}/`)),
  );
}
