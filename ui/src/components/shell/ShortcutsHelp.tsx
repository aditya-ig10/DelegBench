import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Kbd, KbdGroup } from "@/components/ui/kbd";
import { GLOBAL_SHORTCUTS } from "@/lib/shortcuts";
import { useUiStore } from "@/stores/ui-store";

export function ShortcutsHelp() {
  const shortcutsOpen = useUiStore((state) => state.shortcutsOpen);
  const setShortcutsOpen = useUiStore((state) => state.setShortcutsOpen);

  return (
    <Dialog open={shortcutsOpen} onOpenChange={setShortcutsOpen}>
      <DialogContent data-testid="shortcuts-help" className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Keyboard shortcuts</DialogTitle>
          <DialogDescription>
            Shell shortcuts available from anywhere. Playback shortcuts arrive with the Live
            Simulation module.
          </DialogDescription>
        </DialogHeader>
        <ul className="divide-y divide-border/70 rounded-md border border-border/80">
          {GLOBAL_SHORTCUTS.map((shortcut) => (
            <li
              key={shortcut.label}
              className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-sm"
            >
              <div className="min-w-0">
                <span className="text-foreground">{shortcut.label}</span>
                <span className="ml-2 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                  {shortcut.scope}
                </span>
              </div>
              <KbdGroup className="ml-auto shrink-0">
                {shortcut.keys.map((key) => (
                  <Kbd key={key}>{key}</Kbd>
                ))}
              </KbdGroup>
            </li>
          ))}
        </ul>
      </DialogContent>
    </Dialog>
  );
}
