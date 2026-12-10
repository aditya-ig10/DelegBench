import { useCallback, useEffect, useRef, useState } from "react";

import { api } from "@/api/client";

import { isTerminalStatus, mergeEvents, parseSseEvent } from "./event-model";
import type { RunStatus, SimEvent } from "./types";

export type StreamStatus =
  | "idle"
  | "connecting"
  | "open"
  | "reconnecting"
  | "complete"
  | "error";

export interface RunEventStream {
  events: SimEvent[];
  status: StreamStatus;
  error: string | null;
  finished: boolean;
  retry: () => void;
}

export interface UseRunEventStreamOptions {
  /** Run status from the runs API; used only as a hint when the stream closes. */
  runStatus?: RunStatus | null;
}

const MAX_TERMINAL_REOPENS = 2;
const TERMINAL_REOPEN_DELAY_MS = 700;
const LIVE_REOPEN_DELAY_MS = 1500;
const EVENT_SOURCE_CLOSED = 2;

interface StreamState {
  runId: string | null;
  events: SimEvent[];
}

interface StreamUiState {
  runId: string | null;
  attempt: number;
  status: StreamStatus;
  error: string | null;
  finished: boolean;
}

const INITIAL_UI_STATE: StreamUiState = {
  runId: null,
  attempt: 0,
  status: "idle",
  error: null,
  finished: false,
};

/**
 * Subscribe to a run's SSE event stream and expose the deduplicated, sorted event
 * list. Completed runs replay from the store and end with `run_finished`; live runs
 * reconnect via the browser's EventSource and are deduplicated by sequence number.
 */
export function useRunEventStream(
  runId: string | null,
  options: UseRunEventStreamOptions = {},
): RunEventStream {
  const { runStatus = null } = options;
  const [state, setState] = useState<StreamState>({ runId: null, events: [] });
  const [ui, setUi] = useState<StreamUiState>(INITIAL_UI_STATE);
  const [attempt, setAttempt] = useState(0);

  const runStatusRef = useRef<RunStatus | null>(runStatus);
  useEffect(() => {
    runStatusRef.current = runStatus;
  }, [runStatus]);

  const retry = useCallback(() => {
    setAttempt((value) => value + 1);
  }, []);

  useEffect(() => {
    if (!runId) {
      return;
    }

    let cancelled = false;
    let source: EventSource | null = null;
    let reopenTimer: number | null = null;
    let terminalReopens = 0;
    let checkingTerminal = false;
    let sawFinished = false;
    const activeRunId: string = runId;
    const activeAttempt = attempt;

    const updateUi = (patch: Partial<Pick<StreamUiState, "status" | "error" | "finished">>) => {
      setUi((previous) => {
        const current =
          previous.runId === activeRunId && previous.attempt === activeAttempt;
        return {
          runId: activeRunId,
          attempt: activeAttempt,
          status: patch.status ?? (current ? previous.status : "connecting"),
          error:
            patch.error !== undefined ? patch.error : current ? previous.error : null,
          finished:
            patch.finished !== undefined
              ? patch.finished
              : current
                ? previous.finished
                : false,
        };
      });
    };

    const clearReopenTimer = () => {
      if (reopenTimer !== null) {
        window.clearTimeout(reopenTimer);
        reopenTimer = null;
      }
    };

    const scheduleReconnect = (delay: number) => {
      clearReopenTimer();
      reopenTimer = window.setTimeout(() => {
        reopenTimer = null;
        if (!cancelled) {
          connect();
        }
      }, delay);
    };

    const finishStream = () => {
      sawFinished = true;
      if (source) {
        source.onopen = null;
        source.onmessage = null;
        source.onerror = null;
        source.close();
        source = null;
      }
      clearReopenTimer();
      if (!cancelled) {
        updateUi({ status: "complete", finished: true, error: null });
      }
    };

    const handleTerminalClose = () => {
      if (cancelled || sawFinished) {
        return;
      }
      if (runStatusRef.current === "failed" || runStatusRef.current === "cancelled") {
        // Terminal runs without run_finished: do not loop forever on a closed stream.
        if (terminalReopens >= MAX_TERMINAL_REOPENS) {
          finishStream();
          return;
        }
      }
      if (terminalReopens < MAX_TERMINAL_REOPENS) {
        terminalReopens += 1;
        updateUi({ status: "reconnecting" });
        scheduleReconnect(TERMINAL_REOPEN_DELAY_MS);
        return;
      }
      // The finite replay ended without run_finished; treat the stream as complete
      // so the revealed events remain usable and the run status banner tells the story.
      updateUi({ status: "complete", finished: true });
    };

    const connect = () => {
      if (cancelled) {
        return;
      }
      let es: EventSource;
      try {
        es = new EventSource(api.runEventsUrl(activeRunId, { replay: true }));
      } catch {
        if (!cancelled) {
          updateUi({
            status: "error",
            error: "Could not open the event stream for this run.",
          });
        }
        return;
      }
      source = es;

      es.onopen = () => {
        if (cancelled || source !== es) {
          return;
        }
        updateUi({ status: "open", error: null });
      };

      es.onmessage = (message: MessageEvent<string>) => {
        if (cancelled || source !== es) {
          return;
        }
        const event = parseSseEvent(message.data, activeRunId);
        if (!event) {
          return;
        }
        setState((previous) => {
          const base = previous.runId === activeRunId ? previous.events : [];
          const merged = mergeEvents(base, [event]);
          return merged === base ? previous : { runId: activeRunId, events: merged };
        });
        if (event.type === "run_finished" || event.runFinished) {
          finishStream();
        }
      };

      es.onerror = () => {
        if (cancelled || sawFinished || source !== es) {
          return;
        }
        es.onopen = null;
        es.onmessage = null;
        es.onerror = null;
        es.close();
        source = null;

        const terminalHint = isTerminalStatus(runStatusRef.current);
        if (!terminalHint && es.readyState !== EVENT_SOURCE_CLOSED) {
          // The browser will retry on its own; surface the transient state.
          updateUi({ status: "reconnecting" });
          return;
        }
        if (terminalHint) {
          handleTerminalClose();
          return;
        }
        if (checkingTerminal) {
          return;
        }
        checkingTerminal = true;
        updateUi({ status: "reconnecting" });
        void (async () => {
          try {
            const info = await api.getRun(activeRunId);
            if (cancelled || sawFinished) {
              return;
            }
            if (isTerminalStatus(info.status)) {
              runStatusRef.current = info.status;
              handleTerminalClose();
              return;
            }
            updateUi({ status: "reconnecting" });
            scheduleReconnect(LIVE_REOPEN_DELAY_MS);
          } catch {
            if (cancelled || sawFinished) {
              return;
            }
            updateUi({
              status: "error",
              error: "Lost connection to the event stream. Check that the API is running.",
            });
          } finally {
            checkingTerminal = false;
          }
        })();
      };
    };

    connect();

    return () => {
      cancelled = true;
      clearReopenTimer();
      if (source) {
        source.onopen = null;
        source.onmessage = null;
        source.onerror = null;
        source.close();
        source = null;
      }
    };
  }, [runId, attempt]);

  const isCurrent = runId !== null && ui.runId === runId && ui.attempt === attempt;
  const events = state.runId === runId ? state.events : [];
  return {
    events,
    status: !runId ? "idle" : isCurrent ? ui.status : "connecting",
    error: isCurrent ? ui.error : null,
    finished: isCurrent ? ui.finished : false,
    retry,
  };
}
