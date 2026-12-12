import { PageHeader } from "@/components/shell/PageHeader";
import { LiveSimulationPanel } from "@/features/live/LiveSimulationPanel";

export function LiveSimulationPage() {
  return (
    <div className="space-y-5">
      <PageHeader
        kicker="live playback · N15"
        title="Live Simulation"
        description="Animated delegation graph, playback transport, event log and entity inspector built from recorded harness events streamed over SSE. Nothing on this page is simulated in the browser."
      />
      <LiveSimulationPanel />
    </div>
  );
}
