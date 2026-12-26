import { motion } from "framer-motion";
import { Search } from "lucide-react";
import { useLocation } from "react-router-dom";

import { EASE_PREMIUM } from "@/components/motion";
import { ConnectionStatus } from "@/components/shell/ConnectionStatus";
import { RunSelector } from "@/components/shell/RunSelector";
import { SimulatedBadge } from "@/components/shell/SimulatedBadge";
import { ThemeToggle } from "@/components/shell/ThemeToggle";
import { Button } from "@/components/ui/button";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { findNavItem } from "@/lib/navigation";
import { useUiStore } from "@/stores/ui-store";

export function TopBar() {
  const location = useLocation();
  const nav = findNavItem(location.pathname);
  const Icon = nav?.icon;
  const setCommandOpen = useUiStore((state) => state.setCommandOpen);

  return (
    <header
      data-testid="top-bar"
      className="sticky top-0 z-30 flex h-14 shrink-0 items-center gap-2 border-b border-border bg-background/90 px-3 backdrop-blur-md sm:px-6"
    >
      <SidebarTrigger className="size-8 shrink-0" />
      <motion.div
        key={location.pathname}
        initial={{ opacity: 0, y: 4, filter: "blur(3px)" }}
        animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
        transition={{ duration: 0.28, ease: EASE_PREMIUM }}
        className="hidden min-w-0 items-center gap-2 sm:flex"
      >
        {Icon ? <Icon className="size-4 shrink-0 text-primary" aria-hidden="true" /> : null}
        <span className="truncate text-sm font-medium text-foreground">
          {nav?.title ?? "Not found"}
        </span>
      </motion.div>
      <div className="ml-auto flex min-w-0 items-center gap-1.5 sm:gap-2">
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
