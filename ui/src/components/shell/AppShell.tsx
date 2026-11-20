import { useEffect, type ReactNode } from "react";

import { CommandPalette } from "@/components/shell/CommandPalette";
import { AppSidebar } from "@/components/shell/AppSidebar";
import { ShortcutsHelp } from "@/components/shell/ShortcutsHelp";
import { TopBar } from "@/components/shell/TopBar";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { useUiStore } from "@/stores/ui-store";

function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) {
    return false;
  }
  if (target.isContentEditable) {
    return true;
  }
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
}

function useGlobalShortcuts() {
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        useUiStore.getState().toggleCommand();
        return;
      }
      if (isTypingTarget(event.target) || event.metaKey || event.ctrlKey || event.altKey) {
        return;
      }
      if (event.key === "?") {
        event.preventDefault();
        useUiStore.getState().setShortcutsOpen(true);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);
}

export function AppShell({ children }: { children: ReactNode }) {
  useGlobalShortcuts();
  return (
    <SidebarProvider defaultOpen>
      <AppSidebar />
      <SidebarInset className="min-w-0">
        <TopBar />
        <div className="flex-1 px-4 py-5 sm:px-6 sm:py-6 lg:px-8">
          <div className="mx-auto flex w-full max-w-[1400px] flex-col gap-6">{children}</div>
        </div>
        <footer className="border-t border-border/60 px-4 py-3 text-[11px] text-muted-foreground sm:px-6 lg:px-8">
          <div className="mx-auto flex max-w-[1400px] flex-wrap items-center justify-between gap-2">
            <span>DelegBench — research benchmark · simulation only, keys live in memory.</span>
            <span className="font-mono tracking-wider">CONTRACTS 1.0.0</span>
          </div>
        </footer>
      </SidebarInset>
      <CommandPalette />
      <ShortcutsHelp />
    </SidebarProvider>
  );
}
