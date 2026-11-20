import { create } from "zustand";

export interface UiState {
  commandOpen: boolean;
  shortcutsOpen: boolean;
  setCommandOpen: (open: boolean) => void;
  setShortcutsOpen: (open: boolean) => void;
  toggleCommand: () => void;
}

export const useUiStore = create<UiState>((set) => ({
  commandOpen: false,
  shortcutsOpen: false,
  setCommandOpen: (commandOpen) => set({ commandOpen }),
  setShortcutsOpen: (shortcutsOpen) => set({ shortcutsOpen }),
  toggleCommand: () => set((state) => ({ commandOpen: !state.commandOpen })),
}));
