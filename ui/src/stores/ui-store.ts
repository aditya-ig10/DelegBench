import { create } from "zustand";

const HIDDEN_RUNS_KEY = "delegbench.hiddenRuns";
const SEEN_GUIDES_KEY = "delegbench.seenGuides";

function readStringList(key: string): string[] {
  if (typeof window === "undefined") {
    return [];
  }
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((item): item is string => typeof item === "string")
      : [];
  } catch {
    return [];
  }
}

function writeStringList(key: string, items: string[]): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    if (items.length === 0) {
      window.localStorage.removeItem(key);
    } else {
      window.localStorage.setItem(key, JSON.stringify(items));
    }
  } catch {
    // Storage may be unavailable; in-memory state still applies.
  }
}

export interface UiState {
  commandOpen: boolean;
  shortcutsOpen: boolean;
  guideOpen: boolean;
  seenGuides: string[];
  hiddenRunIds: string[];
  setCommandOpen: (open: boolean) => void;
  setShortcutsOpen: (open: boolean) => void;
  setGuideOpen: (open: boolean) => void;
  markGuideSeen: (pathname: string) => void;
  resetSeenGuides: () => void;
  toggleCommand: () => void;
  hideRuns: (ids: string[]) => void;
  restoreHiddenRuns: () => void;
}

export const useUiStore = create<UiState>((set) => ({
  commandOpen: false,
  shortcutsOpen: false,
  guideOpen: false,
  seenGuides: readStringList(SEEN_GUIDES_KEY),
  hiddenRunIds: readStringList(HIDDEN_RUNS_KEY),
  setCommandOpen: (commandOpen) => set({ commandOpen }),
  setShortcutsOpen: (shortcutsOpen) => set({ shortcutsOpen }),
  setGuideOpen: (guideOpen) => set({ guideOpen }),
  markGuideSeen: (pathname) =>
    set((state) => {
      if (state.seenGuides.includes(pathname)) {
        return state;
      }
      const next = [...state.seenGuides, pathname];
      writeStringList(SEEN_GUIDES_KEY, next);
      return { seenGuides: next };
    }),
  resetSeenGuides: () => {
    writeStringList(SEEN_GUIDES_KEY, []);
    set({ seenGuides: [] });
  },
  toggleCommand: () => set((state) => ({ commandOpen: !state.commandOpen })),
  hideRuns: (ids) =>
    set((state) => {
      const merged = Array.from(new Set([...state.hiddenRunIds, ...ids]));
      writeStringList(HIDDEN_RUNS_KEY, merged);
      return { hiddenRunIds: merged };
    }),
  restoreHiddenRuns: () => {
    writeStringList(HIDDEN_RUNS_KEY, []);
    set({ hiddenRunIds: [] });
  },
}));
