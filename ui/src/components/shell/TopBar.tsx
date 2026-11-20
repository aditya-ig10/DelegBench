import { ChevronRight, Search } from "lucide-react";
import { useLocation } from "react-router-dom";

import { ConnectionStatus } from "@/components/shell/ConnectionStatus";
import { RunSelector } from "@/components/shell/RunSelector";
import { SimulatedBadge } from "@/components/shell/SimulatedBadge";
import { ThemeToggle } from "@/components/shell/ThemeToggle";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { findNavItem } from "@/lib/navigation";
import { useUiStore } from "@/stores/ui-store";

export function TopBar() {
  const location = useLocation();
  const nav = findNavItem(location.pathname);
  const setCommandOpen = useUiStore((state) => state.setCommandOpen);

  return (
    <header
      data-testid="top-bar"
      className="sticky top-0 z-30 flex h-14 shrink-0 items-center gap-1.5 border-b border-border/80 bg-background/85 px-3 backdrop-blur supports-[backdrop-filter]:bg-background/70 sm:gap-2 sm:px-4"
    >
      <SidebarTrigger className="size-8 shrink-0" />
      <Separator orientation="vertical" className="mx-0.5 hidden h-5 lg:block" />
      <Breadcrumb className="hidden min-w-0 lg:block">
        <BreadcrumbList>
          <BreadcrumbItem className="font-mono text-[10px] tracking-[0.14em] text-muted-foreground">
            DELEGBENCH
          </BreadcrumbItem>
          <BreadcrumbSeparator>
            <ChevronRight className="size-3.5" aria-hidden="true" />
          </BreadcrumbSeparator>
          <BreadcrumbItem>
            <BreadcrumbPage className="truncate text-xs font-medium text-foreground">
              {nav?.title ?? "Not found"}
            </BreadcrumbPage>
          </BreadcrumbItem>
        </BreadcrumbList>
      </Breadcrumb>
      <div className="ml-auto flex min-w-0 items-center gap-1 sm:gap-1.5">
        <RunSelector />
        <ConnectionStatus />
        <SimulatedBadge />
        <ThemeToggle />
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          onClick={() => setCommandOpen(true)}
          aria-label="Open command palette"
          title="Command palette (Ctrl/⌘ K)"
          data-testid="open-command-palette"
          className="shrink-0"
        >
          <Search className="size-4" aria-hidden="true" />
        </Button>
      </div>
    </header>
  );
}
