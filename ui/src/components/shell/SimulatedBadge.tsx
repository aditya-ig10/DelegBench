import { FlaskConical } from "lucide-react";

import { Badge } from "@/components/ui/badge";

export function SimulatedBadge() {
  return (
    <Badge
      variant="outline"
      role="note"
      aria-label="Simulated environment, keys live in memory, not production"
      title="Simulation only, keys live in memory, not production"
      data-testid="simulated-badge"
      className="h-6 shrink-0 gap-1 rounded-sm border-border bg-transparent px-2 font-mono text-[10px] tracking-wider text-muted-foreground"
    >
      <FlaskConical className="size-3 text-warn" aria-hidden="true" />
      SIMULATED
    </Badge>
  );
}
