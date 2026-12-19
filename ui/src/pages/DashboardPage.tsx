import { LayoutDashboard } from "lucide-react";

import { NAV_ITEMS } from "@/lib/navigation";
import { ModulePlaceholder } from "@/pages/ModulePlaceholder";

const item = NAV_ITEMS[0];

export function DashboardPage() {
  return (
    <ModulePlaceholder
      item={item}
      kicker="overview"
      summary="Latest run summary tiles, VDAP-versus-baseline comparison and quick actions. Every value is read from a real harness bundle — this shell never invents metrics."
      primaryIcon={LayoutDashboard}
      emptyTitle="No run summary on screen yet"
      emptyDescription="Dashboard tiles only render numbers from a real harness run. Start a quick benchmark or open the run index to choose an existing bundle."
      emptyHint={
        <>
          Run <code className="font-mono text-foreground">make bench-quick</code> to create a
          bundle, then select it in the run selector.
        </>
      }
      nextAction={{ label: "Open Runs & Reproducibility", to: "/runs" }}
      sections={[
        {
          label: "Summary tiles",
          detail:
            "Detection overall, false denial, p99 latency at depth 4 and token bytes at depth 4, each sourced from the selected run summary.",
        },
        {
          label: "VDAP versus others",
          detail:
            "Per-system comparison bars using the VDAP accent and the colorblind-safe categorical palette.",
        },
        {
          label: "Recent runs",
          detail: "Run index table with status, seeds and systems; selecting a row updates the global run.",
        },
        {
          label: "Quick actions",
          detail:
            "New run, open PQC Lab and import a results bundle zip produced on another machine (for example a Jetson).",
        },
      ]}
      dataSources={[
        "GET /runs",
        "GET /runs/{id}/summary",
        "POST /runs",
        "results bundle import (.zip)",
      ]}
    />
  );
}
