import { beforeEach, describe, expect, it } from "vitest";

import { PLAYBACK_SPEED_MAX, PLAYBACK_SPEED_MIN, usePlaybackStore } from "@/stores/playback-store";
import { useUiStore } from "@/stores/ui-store";

describe("playback store", () => {
  beforeEach(() => {
    usePlaybackStore.getState().reset();
  });

  it("starts with an idle playback state", () => {
    const state = usePlaybackStore.getState();
    expect(state.runId).toBeNull();
    expect(state.playing).toBe(false);
    expect(state.speed).toBe(1);
    expect(state.cursor).toBe(0);
    expect(state.compareEnabled).toBe(false);
    expect(state.selectedNodeId).toBeNull();
  });

  it("clamps speed to the supported 0.25x–16x range", () => {
    const store = usePlaybackStore.getState();
    store.setSpeed(0.01);
    expect(usePlaybackStore.getState().speed).toBe(PLAYBACK_SPEED_MIN);
    store.setSpeed(100);
    expect(usePlaybackStore.getState().speed).toBe(PLAYBACK_SPEED_MAX);
    store.setSpeed(Number.NaN);
    expect(usePlaybackStore.getState().speed).toBe(1);
    store.setSpeed(4);
    expect(usePlaybackStore.getState().speed).toBe(4);
  });

  it("clamps cursor to event bounds and steps correctly", () => {
    const store = usePlaybackStore.getState();
    store.setEventCount(10);
    store.setCursor(4);
    expect(usePlaybackStore.getState().cursor).toBe(4);
    store.setCursor(99);
    expect(usePlaybackStore.getState().cursor).toBe(10);
    store.setCursor(-5);
    expect(usePlaybackStore.getState().cursor).toBe(0);
    store.step(3);
    expect(usePlaybackStore.getState().cursor).toBe(3);
    store.step(-10);
    expect(usePlaybackStore.getState().cursor).toBe(0);
    store.step(50);
    expect(usePlaybackStore.getState().cursor).toBe(10);
    store.setCursor(8);
    store.setEventCount(5);
    expect(usePlaybackStore.getState().cursor).toBe(5);
  });

  it("resets playback when the selected run changes", () => {
    const store = usePlaybackStore.getState();
    store.setRunId("run-a");
    usePlaybackStore.setState({
      playing: true,
      eventCount: 20,
      cursor: 12,
      selectedNodeId: "agent-1",
      selectedEdgeId: "edge-1",
    });
    store.setRunId("run-b");
    const state = usePlaybackStore.getState();
    expect(state.runId).toBe("run-b");
    expect(state.playing).toBe(false);
    expect(state.cursor).toBe(0);
    expect(state.eventCount).toBe(0);
    expect(state.selectedNodeId).toBeNull();
    expect(state.selectedEdgeId).toBeNull();
  });

  it("keeps node and edge selection mutually exclusive", () => {
    const store = usePlaybackStore.getState();
    store.selectNode("agent-a");
    expect(usePlaybackStore.getState().selectedNodeId).toBe("agent-a");
    expect(usePlaybackStore.getState().selectedEdgeId).toBeNull();
    store.selectEdge("edge-a");
    expect(usePlaybackStore.getState().selectedNodeId).toBeNull();
    expect(usePlaybackStore.getState().selectedEdgeId).toBe("edge-a");
    store.clearSelection();
    expect(usePlaybackStore.getState().selectedEdgeId).toBeNull();
  });

  it("tracks compare mode and rejects comparing a run with itself", () => {
    const store = usePlaybackStore.getState();
    store.setRunId("run-a");
    store.setCompareEnabled(true);
    store.setCompareRunId("run-a");
    expect(usePlaybackStore.getState().compareRunId).toBeNull();
    store.setCompareRunId("run-b");
    expect(usePlaybackStore.getState().compareRunId).toBe("run-b");
    store.setCompareEnabled(false);
    expect(usePlaybackStore.getState().compareEnabled).toBe(false);
    expect(usePlaybackStore.getState().compareRunId).toBeNull();
  });

  it("toggles play state", () => {
    const store = usePlaybackStore.getState();
    store.play();
    expect(usePlaybackStore.getState().playing).toBe(true);
    store.togglePlaying();
    expect(usePlaybackStore.getState().playing).toBe(false);
    store.togglePlaying();
    expect(usePlaybackStore.getState().playing).toBe(true);
    store.pause();
    expect(usePlaybackStore.getState().playing).toBe(false);
  });
});

describe("ui store", () => {
  it("toggles command palette and shortcuts help independently", () => {
    const store = useUiStore.getState();
    expect(store.commandOpen).toBe(false);
    expect(store.shortcutsOpen).toBe(false);
    store.toggleCommand();
    expect(useUiStore.getState().commandOpen).toBe(true);
    store.setCommandOpen(false);
    expect(useUiStore.getState().commandOpen).toBe(false);
    store.setShortcutsOpen(true);
    expect(useUiStore.getState().shortcutsOpen).toBe(true);
  });
});
