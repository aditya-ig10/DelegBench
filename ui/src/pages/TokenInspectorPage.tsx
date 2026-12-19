import { PageHeader } from "@/components/shell/PageHeader";

import { TokenInspectorPanel } from "@/features/inspector/components/TokenInspectorPanel";

export function TokenInspectorPage() {
  return (
    <div className="space-y-5">
      <PageHeader
        kicker="token forensics · N18"
        title="Token Inspector"
        description="Decode a delegation token into ordered link cards with reported signature status, scope diffs, expiry windows, parent-hash linkage, and the failing verification step. Only data returned by the backend adapter is shown."
      />
      <TokenInspectorPanel />
    </div>
  );
}
