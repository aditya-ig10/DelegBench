import { ArrowRight } from "lucide-react";
import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { PageHeader } from "@/components/shell/PageHeader";
import { EmptyState } from "@/components/states/EmptyState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import type { NavItem } from "@/lib/navigation";

export interface ModuleSection {
  label: string;
  detail: string;
}

export interface ModulePlaceholderProps {
  item: NavItem;
  kicker: string;
  summary: string;
  emptyTitle: string;
  emptyDescription: string;
  emptyHint?: ReactNode;
  sections: ModuleSection[];
  dataSources: string[];
  nextAction?: { label: string; to: string };
  primaryIcon: LucideIcon;
}

export function ModulePlaceholder({
  item,
  kicker,
  summary,
  emptyTitle,
  emptyDescription,
  emptyHint,
  sections,
  dataSources,
  nextAction,
  primaryIcon,
}: ModulePlaceholderProps) {
  return (
    <>
      <PageHeader
        kicker={`${item.code} · ${kicker}`}
        title={item.title}
        description={summary}
        actions={
          <>
            <Badge
              variant="outline"
              className="h-6 gap-1.5 border-border px-2 font-mono text-[10px] tracking-wider text-muted-foreground"
            >
              <span className="size-1.5 rounded-full bg-warn" aria-hidden="true" />
              SHELL READY
            </Badge>
            <Badge
              variant="outline"
              className="h-6 border-vdap/45 bg-vdap/10 px-2 font-mono text-[10px] tracking-wider text-foreground"
            >
              {item.module}
            </Badge>
          </>
        }
      />

      <div className="grid gap-5 lg:grid-cols-12">
        <div className="flex flex-col gap-4 lg:col-span-7">
          <EmptyState
            icon={primaryIcon}
            title={emptyTitle}
            description={emptyDescription}
            hint={emptyHint}
            action={
              nextAction ? (
                <Button asChild size="sm">
                  <Link to={nextAction.to}>
                    {nextAction.label}
                    <ArrowRight className="size-3.5" aria-hidden="true" />
                  </Link>
                </Button>
              ) : undefined
            }
          />
          <div className="rounded-lg border border-border/70 bg-muted/10 px-4 py-3 text-xs leading-relaxed text-muted-foreground">
            <p className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
              Honesty rule
            </p>
            <p className="mt-1">
              No numbers, charts or tables are rendered here until real harness data is loaded.
              Every chart will be wrapped in{" "}
              <code className="font-mono text-foreground">ChartFrame</code> with a{" "}
              <code className="font-mono text-foreground">DataProvenanceFooter</code> carrying run
              id, seed, n, commit and the SIMULATED badge.
            </p>
          </div>
        </div>

        <aside className="flex flex-col gap-4 lg:col-span-5">
          <Card className="gap-0 overflow-hidden border-border/80 py-0">
            <div className="border-b border-border/70 px-4 py-3">
              <h2 className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
                Module blueprint
              </h2>
            </div>
            <ol className="divide-y divide-border/60">
              {sections.map((section, index) => (
                <li key={section.label} className="flex gap-3 px-4 py-3">
                  <span className="pt-0.5 font-mono text-[10px] tabular-nums text-muted-foreground">
                    {String(index + 1).padStart(2, "0")}
                  </span>
                  <div className="min-w-0 space-y-0.5">
                    <p className="text-sm font-medium text-foreground">{section.label}</p>
                    <p className="text-xs leading-relaxed text-muted-foreground">
                      {section.detail}
                    </p>
                  </div>
                </li>
              ))}
            </ol>
          </Card>

          <Card className="gap-0 border-border/80 py-0">
            <div className="border-b border-border/70 px-4 py-3">
              <h2 className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
                Data sources
              </h2>
            </div>
            <ul className="flex flex-col gap-1.5 px-4 py-3">
              {dataSources.map((source) => (
                <li key={source} className="break-all font-mono text-[11px] text-muted-foreground">
                  {source}
                </li>
              ))}
            </ul>
            <div className="border-t border-border/70 px-4 py-2.5 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
              Planned in {item.module} · no synthetic data
            </div>
          </Card>
        </aside>
      </div>
    </>
  );
}
