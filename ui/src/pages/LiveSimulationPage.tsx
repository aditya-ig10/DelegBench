import { PageHeader } from "@/components/shell/PageHeader";
import { LiveSimulationPanel } from "@/features/live/LiveSimulationPanel";

export function LiveSimulationPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Live Simulation"
        description="Replay delegation graphs and events streamed from recorded harness runs."
      />
      <LiveSimulationPanel />
    </div>
  );
}
