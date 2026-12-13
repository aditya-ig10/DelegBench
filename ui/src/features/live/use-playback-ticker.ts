import { useEffect, useRef } from "react";

import { usePlaybackStore } from "@/stores/playback-store";

import { advancePlayback, syncCursorOnAppend } from "./timeline";

export interface UsePlaybackTickerOptions {
  /** Total number of events available to reveal (primary run, or max of compare pair). */
  timelineLength: number;
  /** True when the active run(s) will not produce more events. */
  terminal: boolean;
}

/**
 * Drives playback over the shared playback store:
 * - keeps `eventCount` in sync with the revealed timeline and stays pinned to the end
 *   when new events arrive while the user has not scrubbed back;
 * - advances `cursor` using requestAnimationFrame, paced by events/second × speed.
 */
export function usePlaybackTicker({ timelineLength, terminal }: UsePlaybackTickerOptions): void {
  const playing = usePlaybackStore((state) => state.playing);
  const lengthRef = useRef(timelineLength);
  const terminalRef = useRef(terminal);

  useEffect(() => {
    lengthRef.current = timelineLength;
  }, [timelineLength]);

  useEffect(() => {
    terminalRef.current = terminal;
  }, [terminal]);

  useEffect(() => {
    const store = usePlaybackStore.getState();
    const previousCount = store.eventCount;
    const previousCursor = store.cursor;
    const nextCount = Number.isFinite(timelineLength) ? Math.max(0, Math.trunc(timelineLength)) : 0;
    const nextCursor = syncCursorOnAppend(previousCursor, previousCount, nextCount);
    store.setEventCount(nextCount);
    if (nextCursor !== previousCursor) {
      store.setCursor(nextCursor);
    }
  }, [timelineLength]);

  useEffect(() => {
    if (!playing) {
      return;
    }
    let frame = 0;
    let last: number | null = null;
    let carry = 0;

    const tick = (now: number) => {
      const store = usePlaybackStore.getState();
      if (!store.playing) {
        return;
      }
      if (last === null) {
        last = now;
        frame = requestAnimationFrame(tick);
        return;
      }
      const elapsed = Math.min(250, Math.max(0, now - last));
      last = now;
      const result = advancePlayback(store.cursor, lengthRef.current, store.speed, elapsed, carry);
      carry = result.carry;
      if (result.cursor !== store.cursor) {
        store.setCursor(result.cursor);
      }
      if (result.reachedEnd && terminalRef.current) {
        store.setPlaying(false);
        return;
      }
      frame = requestAnimationFrame(tick);
    };

    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [playing]);
}
