import { PageHeader } from "@/components/shell/PageHeader";
import { AttackLabPanel } from "@/features/attacks/components/AttackLabPanel";

export function AttackLabPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Attack Lab"
        description="Run attack suites and inspect streamed outcomes and adaptive budget curves."
      />
      <AttackLabPanel />
    </div>
  );
}
