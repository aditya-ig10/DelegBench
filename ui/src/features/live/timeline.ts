import { formatSimTime, isDenialEvent } from "./event-model";
import type { DecisionInfo, SimEvent } from "./types";

/** At 1x playback the UI reveals six recorded events per second. */
export const EVENTS_PER_SECOND_AT_1X = 6;

export interface DenialMark {
  index: number;
  /** Cursor value that reveals this denial (index + 1). */
  cursor: number;
  seq: number;
  reasonCode: string;
  requestId: string | null;
  attackId: string | null;
}

export interface PlaybackTickResult {
  cursor: number;
  carry: number;
  reachedEnd: boolean;
}

export function clampCursor(cursor: number, length: number): number {
  if (!Number.isFinite(cursor)) {
    return 0;
  }
  const max = Number.isFinite(length) ? Math.max(0, Math.trunc(length)) : 0;
  return Math.min(Math.max(Math.trunc(cursor), 0), max);
}

export function eventsPerMs(speed: number): number {
  const safeSpeed = Number.isFinite(speed) ? Math.max(0, speed) : 1;
  return (EVENTS_PER_SECOND_AT_1X * safeSpeed) / 1000;
}

/**
 * Advance the reveal cursor for an elapsed wall-clock slice. `carry` accumulates
 * fractional events between animation frames so high speeds stay accurate.
 */
export function advancePlayback(
  cursor: number,
  length: number,
  speed: number,
  elapsedMs: number,
  carry = 0,
): PlaybackTickResult {
  const safeLength = Math.max(0, Math.trunc(length));
  const start = clampCursor(cursor, safeLength);
  const elapsed = Number.isFinite(elapsedMs) ? Math.max(0, elapsedMs) : 0;
  const safeCarry = Number.isFinite(carry) ? Math.max(0, carry) : 0;
  const total = safeCarry + elapsed * eventsPerMs(speed);
  const whole = Math.floor(total);
  const nextCarry = total - whole;
  const next = Math.min(start + whole, safeLength);
  return { cursor: next, carry: nextCarry, reachedEnd: safeLength > 0 && next >= safeLength };
}

/** Reveal only the first `cursor` events. */
export function revealPrefix<T>(events: readonly T[], cursor: number): T[] {
  return events.slice(0, clampCursor(cursor, events.length));
}

/**
 * When new events stream in, stay pinned to the end only if the cursor was
 * already at the end before the append. A user who scrubbed back keeps position.
 */
export function syncCursorOnAppend(prevCursor: number, prevCount: number, newCount: number): number {
  const safePrevCount = Math.max(0, Math.trunc(prevCount));
  const safeNewCount = Math.max(0, Math.trunc(newCount));
  const safePrevCursor = clampCursor(prevCursor, safePrevCount);
  if (safePrevCursor >= safePrevCount) {
    return safeNewCount;
  }
  return Math.min(safePrevCursor, safeNewCount);
}

export function shouldRestartOnPlay(cursor: number, length: number): boolean {
  return length > 0 && clampCursor(cursor, length) >= length;
}

export function nextRevealCursor(cursor: number, length: number): number {
  return clampCursor(clampCursor(cursor, length) + 1, length);
}

export function previousRevealCursor(cursor: number, length: number): number {
  return clampCursor(clampCursor(cursor, length) - 1, length);
}

export function timeAtCursor(events: readonly SimEvent[], cursor: number): number | null {
  const revealed = clampCursor(cursor, events.length);
  if (revealed === 0) {
    return null;
  }
  return events[revealed - 1]?.tSim ?? null;
}

export function latestDecisionAtCursor(
  events: readonly SimEvent[],
  cursor: number,
): DecisionInfo | null {
  const revealed = clampCursor(cursor, events.length);
  for (let index = revealed - 1; index >= 0; index -= 1) {
    const decision = events[index]?.decision;
    if (decision) {
      return decision;
    }
  }
  return null;
}

export function listDenials(
  events: readonly SimEvent[],
  predicate: ((event: SimEvent) => boolean) | null = null,
): DenialMark[] {
  const marks: DenialMark[] = [];
  events.forEach((event, index) => {
    if (isDenialEvent(event) && event.decision && (!predicate || predicate(event))) {
      marks.push({
        index,
        cursor: index + 1,
        seq: event.seq,
        reasonCode: event.decision.reasonCode,
        requestId: event.decision.requestId,
        attackId: event.decision.attackId,
      });
    }
  });
  return marks;
}

/**
 * Find the cursor position of the next denied decision at or after `cursor`,
 * wrapping around to the first denial when `wrap` is true (default).
 */
export function findNextDenialCursor(
  events: readonly SimEvent[],
  cursor: number,
  options: { wrap?: boolean; predicate?: ((event: SimEvent) => boolean) | null } = {},
): number | null {
  const marks = listDenials(events, options.predicate ?? null);
  if (marks.length === 0) {
    return null;
  }
  const start = clampCursor(cursor, events.length);
  const forward = marks.find((mark) => mark.index >= start);
  if (forward) {
    return forward.cursor;
  }
  if (options.wrap === false) {
    return null;
  }
  return marks[0]?.cursor ?? null;
}

export function timelineProgress(cursor: number, length: number): number {
  if (length <= 0) {
    return 0;
  }
  return clampCursor(cursor, length) / length;
}

export function cursorValueText(events: readonly SimEvent[], cursor: number): string {
  const total = events.length;
  const revealed = clampCursor(cursor, total);
  if (total === 0) {
    return "No events yet";
  }
  if (revealed === 0) {
    return `Before event 1 of ${total}`;
  }
  const last = events[revealed - 1];
  return `Event ${revealed} of ${total} · seq ${last?.seq ?? "—"} · t_sim ${formatSimTime(last?.tSim)}`;
}
