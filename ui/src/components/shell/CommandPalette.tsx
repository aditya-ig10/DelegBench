import { useQueryClient } from "@tanstack/react-query";
import { Compass, Keyboard, Moon, PanelLeft, RotateCcw, Sun, Trash2 } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";

import { useRunsQuery } from "@/api/hooks";
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
  CommandShortcut,
} from "@/components/ui/command";
import { useSidebar } from "@/components/ui/sidebar";
import { NAV_ITEMS } from "@/lib/navigation";
import { useTheme } from "@/providers/theme-context";
import { usePlaybackStore } from "@/stores/playback-store";
import { useUiStore } from "@/stores/ui-store";

export function CommandPalette() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const commandOpen = useUiStore((state) => state.commandOpen);
  const setCommandOpen = useUiStore((state) => state.setCommandOpen);
  const setShortcutsOpen = useUiStore((state) => state.setShortcutsOpen);
  const setGuideOpen = useUiStore((state) => state.setGuideOpen);
  const seenGuides = useUiStore((state) => state.seenGuides);
  const resetSeenGuides = useUiStore((state) => state.resetSeenGuides);
  const hiddenRunIds = useUiStore((state) => state.hiddenRunIds);
  const hideRuns = useUiStore((state) => state.hideRuns);
  const restoreHiddenRuns = useUiStore((state) => state.restoreHiddenRuns);
  const resetPlayback = usePlaybackStore((state) => state.reset);
  const { theme, toggleTheme } = useTheme();
  const { toggleSidebar } = useSidebar();

  const runsQuery = useRunsQuery({ limit: 500 }, { enabled: commandOpen, retry: false });

  const runAction = (action: () => void) => {
    setCommandOpen(false);
    action();
  };

  const handleClearRuns = () => {
    const ids = (runsQuery.data?.runs ?? []).map((run) => run.run_id);
    const currentRunId = usePlaybackStore.getState().runId;
    if (currentRunId && !ids.includes(currentRunId)) {
      ids.push(currentRunId);
    }
    hideRuns(ids);
    resetPlayback();
    void queryClient.invalidateQueries({ queryKey: ["runs"] });
    toast.success("Previous runs cleared", {
      description:
        ids.length > 0
          ? `Hid ${ids.length} run${ids.length === 1 ? "" : "s"} from view. Disk bundles are kept.`
          : "Cleared active run selection.",
    });
  };

  const handleRestoreRuns = () => {
    const count = hiddenRunIds.length;
    restoreHiddenRuns();
    void queryClient.invalidateQueries({ queryKey: ["runs"] });
    toast.success("Previous runs restored", {
      description: `Showing ${count} previously hidden run${count === 1 ? "" : "s"} again.`,
    });
  };

  return (
    <CommandDialog
      open={commandOpen}
      onOpenChange={setCommandOpen}
      title="Command palette"
      description="Navigate DelegBench surfaces or run a shell action"
      className="sm:max-w-xl"
    >
      <CommandInput placeholder="Jump to a surface or run an action…" aria-label="Command search" />
      <CommandList>
        <CommandEmpty>No matching command.</CommandEmpty>
        <CommandGroup heading="Navigate">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <CommandItem
                key={item.path}
                value={`${item.title} ${item.code} ${item.description}`}
                onSelect={() => runAction(() => navigate(item.path))}
                data-testid={`command-nav-${item.code.toLowerCase()}`}
              >
                <Icon className="size-4" aria-hidden="true" />
                <span>{item.title}</span>
                <span className="ml-auto font-mono text-[10px] tracking-wider text-muted-foreground">
                  {item.code}
                </span>
              </CommandItem>
            );
          })}
        </CommandGroup>
        <CommandSeparator />
        <CommandGroup heading="Shell actions">
          <CommandItem
            value={`switch theme appearance ${theme} to ${theme === "dark" ? "light" : "dark"}`}
            onSelect={() => runAction(toggleTheme)}
            data-testid="command-toggle-theme"
          >
            {theme === "dark" ? (
              <Sun className="size-4" aria-hidden="true" />
            ) : (
              <Moon className="size-4" aria-hidden="true" />
            )}
            <span>Switch to {theme === "dark" ? "light" : "dark"} theme</span>
          </CommandItem>
          <CommandItem
            value="toggle sidebar collapse expand"
            onSelect={() => runAction(toggleSidebar)}
            data-testid="command-toggle-sidebar"
          >
            <PanelLeft className="size-4" aria-hidden="true" />
            <span>Toggle sidebar</span>
            <CommandShortcut>⌘B</CommandShortcut>
          </CommandItem>
          <CommandItem
            value="guide tour walkthrough tutorial help step by step"
            onSelect={() => {
              setCommandOpen(false);
              setGuideOpen(true);
            }}
            data-testid="command-guide"
          >
            <Compass className="size-4 text-primary" aria-hidden="true" />
            <span>Guide</span>
          </CommandItem>
          {seenGuides.length > 0 ? (
            <CommandItem
              value="reset guides replay first visit tours"
              onSelect={() => {
                resetSeenGuides();
                setCommandOpen(false);
                setGuideOpen(true);
              }}
              data-testid="command-reset-guides"
            >
              <RotateCcw className="size-4" aria-hidden="true" />
              <span>Reset page guides</span>
            </CommandItem>
          ) : null}
          <CommandItem
            value="keyboard shortcuts help"
            onSelect={() => {
              setCommandOpen(false);
              setShortcutsOpen(true);
            }}
            data-testid="command-shortcuts-help"
          >
            <Keyboard className="size-4" aria-hidden="true" />
            <span>Keyboard shortcuts</span>
            <CommandShortcut>?</CommandShortcut>
          </CommandItem>
        </CommandGroup>
        <CommandSeparator />
        <CommandGroup heading="Runs">
          <CommandItem
            value="clear previous runs hide reset history"
            onSelect={() => runAction(handleClearRuns)}
            data-testid="command-clear-runs"
          >
            <Trash2 className="size-4 text-destructive" aria-hidden="true" />
            <span>Clear previous runs</span>
          </CommandItem>
          {hiddenRunIds.length > 0 ? (
            <CommandItem
              value="restore hidden cleared previous runs show history"
              onSelect={() => runAction(handleRestoreRuns)}
              data-testid="command-restore-runs"
            >
              <RotateCcw className="size-4" aria-hidden="true" />
              <span>Restore cleared runs ({hiddenRunIds.length})</span>
            </CommandItem>
          ) : null}
        </CommandGroup>
      </CommandList>
    </CommandDialog>
  );
}
