import {
  ChartColumn,
  FlaskConical,
  FolderGit2,
  LayoutDashboard,
  Radio,
  ScanSearch,
  Target,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  title: string;
  path: string;
  code: string;
  module: string;
  description: string;
  icon: LucideIcon;
}

export const NAV_ITEMS: NavItem[] = [
  {
    title: "Dashboard",
    path: "/",
    code: "OV",
    module: "N16",
    description: "Latest run summary and quick actions.",
    icon: LayoutDashboard,
  },
  {
    title: "Live Simulation",
    path: "/live",
    code: "LIVE",
    module: "N15",
    description: "Delegation graph, playback controls and event stream.",
    icon: Radio,
  },
  {
    title: "Benchmark Results",
    path: "/results",
    code: "RES",
    module: "N16",
    description: "Leaderboard, detection, false denial, latency and token growth.",
    icon: ChartColumn,
  },
  {
    title: "PQC Lab",
    path: "/pqc",
    code: "PQC",
    module: "N17",
    description: "Suite sizes, timings, token growth and in-browser verification.",
    icon: FlaskConical,
  },
  {
    title: "Attack Lab",
    path: "/attacks",
    code: "ATK",
    module: "N18",
    description: "Attack classes, adaptive budget curves and attempt replay.",
    icon: Target,
  },
  {
    title: "Token Inspector",
    path: "/inspector",
    code: "TOK",
    module: "N18",
    description: "Decode delegation chains, scope diffs and failing checks.",
    icon: ScanSearch,
  },
  {
    title: "Runs & Reproducibility",
    path: "/runs",
    code: "RUNS",
    module: "N16",
    description: "Run index, environment, seeds, bundles and re-runs.",
    icon: FolderGit2,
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
