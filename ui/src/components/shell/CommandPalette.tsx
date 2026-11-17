import { useNavigate } from "react-router-dom";
import { Keyboard, Moon, PanelLeft, Sun } from "lucide-react";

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
import { useUiStore } from "@/stores/ui-store";

export function CommandPalette() {
  const navigate = useNavigate();
  const commandOpen = useUiStore((state) => state.commandOpen);
  const setCommandOpen = useUiStore((state) => state.setCommandOpen);
  const setShortcutsOpen = useUiStore((state) => state.setShortcutsOpen);
  const { theme, toggleTheme } = useTheme();
  const { toggleSidebar } = useSidebar();

  const runAction = (action: () => void) => {
    setCommandOpen(false);
    action();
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
      </CommandList>
    </CommandDialog>
  );
}
