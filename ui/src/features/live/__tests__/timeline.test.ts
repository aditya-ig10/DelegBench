import { describe, expect, it } from "vitest";

import { parseEvent } from "../event-model";
import {
  advancePlayback,
  clampCursor,
  cursorValueText,
  eventsPerMs,
  findNextDenialCursor,
  latestDecisionAtCursor,
  listDenials,
  nextRevealCursor,
  previousRevealCursor,
  revealPrefix,
  shouldRestartOnPlay,
  syncCursorOnAppend,
  timeAtCursor,
  timelineProgress,
} from "../timeline";
import type { SimEvent } from "../types";

function event(
  seq: number,
  type: string,
  payload: Record<string, unknown> = {},
  tSim = 0,
): SimEvent {
  const parsed = parseEvent({
    run_id: "run-t",
    seq,
    t_sim: tSim,
    t_wall_ns: seq,
    type,
    actor: "gateway",
    payload,
  });
  if (!parsed) {
    throw new Error("bad fixture");
  }
  return parsed;
}

function decisionEvent(
  seq: number,
  decision: "allow" | "deny",
  reasonCode: string,
  requestId: string,
  options: { attackId?: string; tSim?: number } = {},
): SimEvent {
  return event(
    seq,
    "decision",
    {
      request_id: requestId,
      decision,
      reason_code: reasonCode,
      outcome: decision === "deny" ? "TP" : "TN",
      attack_id: options.attackId ?? null,
    },
    options.tSim ?? 0,
  );
}

describe("clampCursor / revealPrefix", () => {
  it("clamps non-finite and out-of-range values", () => {
    expect(clampCursor(5, 10)).toBe(5);
    expect(clampCursor(-2, 10)).toBe(0);
    expect(clampCursor(99, 10)).toBe(10);
    expect(clampCursor(Number.NaN, 10)).toBe(0);
    expect(clampCursor(3.9, 10)).toBe(3);
    expect(clampCursor(3, -5)).toBe(0);
  });

  it("reveals only the prefix before the cursor", () => {
    const events = [1, 2, 3, 4];
    expect(revealPrefix(events, 0)).toEqual([]);
    expect(revealPrefix(events, 2)).toEqual([1, 2]);
    expect(revealPrefix(events, 99)).toEqual(events);
  });
});

describe("playback pacing", () => {
  it("reveals six events per second at 1x and scales by speed", () => {
    expect(eventsPerMs(1)).toBe(0.006);
    expect(eventsPerMs(2)).toBe(0.012);
    const oneSecond = advancePlayback(0, 100, 1, 1000);
    expect(oneSecond.cursor).toBe(6);
    expect(oneSecond.carry).toBeCloseTo(0, 5);
    expect(oneSecond.reachedEnd).toBe(false);
    expect(advancePlayback(0, 100, 16, 1000).cursor).toBe(96);
  });

  it("carries fractional events between frames", () => {
    const first = advancePlayback(0, 100, 1, 250);
    expect(first.cursor).toBe(1);
    expect(first.carry).toBeCloseTo(0.5, 5);
    const second = advancePlayback(first.cursor, 100, 1, 100, first.carry);
    expect(second.cursor).toBe(2);
    expect(second.carry).toBeCloseTo(0.1, 5);
  });

  it("never advances past the end and reports reachedEnd", () => {
    const result = advancePlayback(9, 10, 4, 1000);
    expect(result.cursor).toBe(10);
    expect(result.reachedEnd).toBe(true);
    expect(advancePlayback(0, 0, 1, 1000)).toEqual({ cursor: 0, carry: 0, reachedEnd: false });
  });

  it("ignores negative elapsed time and treats non-finite speed as 1x", () => {
    expect(advancePlayback(2, 10, 1, -500).cursor).toBe(2);
    expect(eventsPerMs(Number.NaN)).toBe(0.006);
  });

  it("stays pinned to the end on append unless the user scrubbed back", () => {
    expect(syncCursorOnAppend(0, 0, 10)).toBe(10);
    expect(syncCursorOnAppend(10, 10, 15)).toBe(15);
    expect(syncCursorOnAppend(4, 10, 15)).toBe(4);
    expect(syncCursorOnAppend(10, 10, 5)).toBe(5);
    expect(syncCursorOnAppend(8, 10, 5)).toBe(5);
  });

  it("restarts from the beginning when play is pressed at the end", () => {
    expect(shouldRestartOnPlay(10, 10)).toBe(true);
    expect(shouldRestartOnPlay(4, 10)).toBe(false);
    expect(shouldRestartOnPlay(0, 0)).toBe(false);
    expect(nextRevealCursor(9, 10)).toBe(10);
    expect(nextRevealCursor(10, 10)).toBe(10);
    expect(previousRevealCursor(0, 10)).toBe(0);
    expect(previousRevealCursor(5, 10)).toBe(4);
    expect(timelineProgress(5, 10)).toBe(0.5);
    expect(timelineProgress(5, 0)).toBe(0);
  });
});

describe("cursor readouts", () => {
  const events = [
    event(0, "run_started", { systems: ["vdap"] }),
    decisionEvent(1, "allow", "allowed", "req-0"),
    decisionEvent(2, "deny", "out_of_scope", "req-1", { tSim: 97.5 }),
    decisionEvent(3, "deny", "revoked", "req-2", { attackId: "use_after_revoke" }),
    decisionEvent(4, "allow", "allowed", "req-3"),
  ];

  it("reads the simulated time of the last revealed event", () => {
    expect(timeAtCursor(events, 0)).toBeNull();
    expect(timeAtCursor(events, 1)).toBe(0);
    expect(timeAtCursor(events, 3)).toBe(97.5);
    expect(timeAtCursor(events, 99)).toBe(0);
  });

  it("finds the latest revealed decision", () => {
    expect(latestDecisionAtCursor(events, 0)).toBeNull();
    expect(latestDecisionAtCursor(events, 1)).toBeNull();
    expect(latestDecisionAtCursor(events, 2)?.requestId).toBe("req-0");
    expect(latestDecisionAtCursor(events, 3)?.requestId).toBe("req-1");
    expect(latestDecisionAtCursor(events, 4)?.requestId).toBe("req-2");
    expect(latestDecisionAtCursor(events, 5)?.requestId).toBe("req-3");
  });

  it("lists denials and finds the next one with wrap-around", () => {
    const marks = listDenials(events);
    expect(marks).toHaveLength(2);
    expect(marks[0]).toMatchObject({
      index: 2,
      cursor: 3,
      seq: 2,
      reasonCode: "out_of_scope",
      requestId: "req-1",
      attackId: null,
    });
    expect(marks[1]).toMatchObject({ cursor: 4, reasonCode: "revoked", attackId: "use_after_revoke" });

    expect(findNextDenialCursor(events, 0)).toBe(3);
    expect(findNextDenialCursor(events, 2)).toBe(3);
    expect(findNextDenialCursor(events, 3)).toBe(4);
    expect(findNextDenialCursor(events, 4)).toBe(3);
    expect(findNextDenialCursor(events, 5)).toBe(3);
    expect(findNextDenialCursor(events, 5, { wrap: false })).toBeNull();
    expect(findNextDenialCursor(events, 0, { predicate: (entry) => entry.decision?.attackId === "use_after_revoke" })).toBe(4);
    expect(findNextDenialCursor(events.slice(0, 2), 0)).toBeNull();
    expect(findNextDenialCursor([], 0)).toBeNull();
  });

  it("builds an accessible cursor description", () => {
    expect(cursorValueText([], 0)).toBe("No events yet");
    expect(cursorValueText(events, 0)).toBe("Before event 1 of 5");
    expect(cursorValueText(events, 2)).toBe("Event 2 of 5 · seq 1 · t_sim 0 s");
    expect(cursorValueText(events, 99)).toBe("Event 5 of 5 · seq 4 · t_sim 0 s");
  });
});
