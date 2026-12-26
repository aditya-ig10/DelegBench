import { ArrowRight, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { PageHeader } from "@/components/shell/PageHeader";
import { EmptyState } from "@/components/states/EmptyState";
import { Button } from "@/components/ui/button";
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
  summary,
  emptyTitle,
  emptyDescription,
  emptyHint,
  nextAction,
  primaryIcon,
}: ModulePlaceholderProps) {
  return (
    <>
      <PageHeader title={item.title} description={summary} />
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
    </>
  );
}
