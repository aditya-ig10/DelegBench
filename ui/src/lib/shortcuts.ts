export interface ShortcutDefinition {
  keys: string[];
  label: string;
  scope: string;
}

export const GLOBAL_SHORTCUTS: ShortcutDefinition[] = [
  { keys: ["Ctrl/⌘", "K"], label: "Open command palette", scope: "Global" },
  { keys: ["?"], label: "Open keyboard shortcuts help", scope: "Global" },
  { keys: ["Ctrl/⌘", "B"], label: "Toggle sidebar", scope: "Global" },
  { keys: ["Esc"], label: "Close dialogs and sheets", scope: "Dialog" },
  { keys: ["↑", "↓"], label: "Move through command results", scope: "Command palette" },
  { keys: ["↵"], label: "Run selected command", scope: "Command palette" },
];
