import { PageHeader } from "@/components/shell/PageHeader";
import { TokenInspectorPanel } from "@/features/inspector/components/TokenInspectorPanel";

export function TokenInspectorPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Token Inspector"
        description="Decode delegation chains, scope diffs, expiry windows, and failing verification steps."
      />
      <TokenInspectorPanel />
    </div>
  );
}
