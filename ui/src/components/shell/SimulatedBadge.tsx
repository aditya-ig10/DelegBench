import { ShieldAlert } from "lucide-react";

import { Badge } from "@/components/ui/badge";

export function SimulatedBadge() {
  return (
    <Badge
      variant="outline"
      role="note"
      aria-label="Simulated environment — keys live in memory, not production"
      title="Simulation only — keys live in memory, not production"
      data-testid="simulated-badge"
      className="h-6 shrink-0 gap-1 border-warn/55 bg-warn/10 px-1.5 font-mono text-[10px] tracking-wider text-foreground sm:px-2"
    >
      <ShieldAlert className="size-3 text-warn" aria-hidden="true" />
      SIMULATED
    </Badge>
  );
}
