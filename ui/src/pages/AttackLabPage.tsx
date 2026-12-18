import { PageHeader } from "@/components/shell/PageHeader";

import { AttackLabPanel } from "@/features/attacks/components/AttackLabPanel";

export function AttackLabPage() {
  return (
    <div className="space-y-5">
      <PageHeader
        kicker="adversarial lab · N18"
        title="Attack Lab"
        description="Launch real harness attack runs, watch streamed attempt outcomes and inspect the adaptive attacker's published success-versus-budget curve. Nothing on this page is seeded or precomputed in the browser."
      />
      <AttackLabPanel />
    </div>
  );
}
