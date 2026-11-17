import { create } from "zustand";

export const PLAYBACK_SPEED_MIN = 0.25;
export const PLAYBACK_SPEED_MAX = 16;
export const PLAYBACK_SPEEDS = [0.25, 0.5, 1, 2, 4, 8, 16] as const;

export interface PlaybackState {
  runId: string | null;
  playing: boolean;
  speed: number;
  cursor: number;
  eventCount: number;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  compareEnabled: boolean;
  compareRunId: string | null;
  setRunId: (runId: string | null) => void;
  setPlaying: (playing: boolean) => void;
  play: () => void;
  pause: () => void;
  togglePlaying: () => void;
  setSpeed: (speed: number) => void;
  setCursor: (cursor: number) => void;
  step: (delta: number, max?: number) => void;
  setEventCount: (count: number) => void;
  selectNode: (nodeId: string | null) => void;
  selectEdge: (edgeId: string | null) => void;
  clearSelection: () => void;
  setCompareEnabled: (enabled: boolean) => void;
  setCompareRunId: (runId: string | null) => void;
  reset: () => void;
}

export const initialPlaybackState = {
  runId: null,
  playing: false,
  speed: 1,
  cursor: 0,
  eventCount: 0,
  selectedNodeId: null,
  selectedEdgeId: null,
  compareEnabled: false,
  compareRunId: null,
} as const;

function clampSpeed(speed: number): number {
  if (!Number.isFinite(speed)) {
    return 1;
  }
  return Math.min(PLAYBACK_SPEED_MAX, Math.max(PLAYBACK_SPEED_MIN, speed));
}

function clampCursor(value: number, max: number): number {
  if (!Number.isFinite(value)) {
    return 0;
  }
  const upper = Number.isFinite(max) ? Math.max(0, Math.trunc(max)) : 0;
  return Math.min(Math.max(Math.trunc(value), 0), upper);
}

export const usePlaybackStore = create<PlaybackState>((set) => ({
  ...initialPlaybackState,
  setRunId: (runId) =>
    set((state) => ({
      runId,
      playing: false,
      cursor: 0,
      eventCount: 0,
      selectedNodeId: null,
      selectedEdgeId: null,
      compareRunId: state.compareRunId === runId ? null : state.compareRunId,
    })),
  setPlaying: (playing) => set({ playing }),
  play: () => set({ playing: true }),
  pause: () => set({ playing: false }),
  togglePlaying: () => set((state) => ({ playing: !state.playing })),
  setSpeed: (speed) => set({ speed: clampSpeed(speed) }),
  setCursor: (cursor) => set((state) => ({ cursor: clampCursor(cursor, state.eventCount) })),
  step: (delta, max) =>
    set((state) => {
      const upper = max === undefined ? state.eventCount : max;
      return { cursor: clampCursor(state.cursor + delta, upper) };
    }),
  setEventCount: (count) =>
    set((state) => {
      const nextCount = Number.isFinite(count) ? Math.max(0, Math.trunc(count)) : 0;
      return { eventCount: nextCount, cursor: clampCursor(state.cursor, nextCount) };
    }),
  selectNode: (nodeId) => set({ selectedNodeId: nodeId, selectedEdgeId: null }),
  selectEdge: (edgeId) => set({ selectedEdgeId: edgeId, selectedNodeId: null }),
  clearSelection: () => set({ selectedNodeId: null, selectedEdgeId: null }),
  setCompareEnabled: (enabled) =>
    set((state) => ({
      compareEnabled: enabled,
      compareRunId: enabled ? state.compareRunId : null,
    })),
  setCompareRunId: (runId) =>
    set((state) => ({
      compareRunId: runId !== null && runId === state.runId ? null : runId,
    })),
  reset: () => set({ ...initialPlaybackState }),
}));
