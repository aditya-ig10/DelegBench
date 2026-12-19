import { useEffect, useRef, useState } from "react";

import { api } from "@/api/client";

import { parseRunEvent, type RunEvent } from "./feed-model";

export type RunEventStreamStatus = "idle" | "connecting" | "open" | "error" | "closed";

export interface UseRunEventsResult {
  status: RunEventStreamStatus;
  /** Number of valid Event JSON frames received in this subscription. */
  eventCount: number;
  error: string | null;
}

export interface UseRunEventsOptions {
  runId: string | null;
  enabled: boolean;
  /** True once GET /runs/{id} reports a terminal status. Used to close after the final drain. */
  terminal?: boolean;
  onEvent: (event: RunEvent) => void;
}

interface StreamState {
  key: string;
  status: RunEventStreamStatus;
  eventCount: number;
  error: string | null;
}

const INITIAL_STATE: StreamState = { key: "", status: "idle", eventCount: 0, error: null };
const UNSUPPORTED_MESSAGE =
  "This browser does not support EventSource; the feed falls back to decision records.";
const INTERRUPTED_MESSAGE =
  "Event stream interrupted; the browser will retry. Published decision records remain available.";

/**
 * Subscribes to GET /runs/{id}/events (SSE) with replay=true so events emitted
 * before the stream attached are still delivered in seq order. Only valid
 * JSON Event frames are forwarded. The stream closes after `run_finished`, when
 * unmounted, or once the run is terminal and the API ends the response; the
 * API's terminal drain ends the SSE body, so closing avoids replay reconnects.
 */
export function useRunEvents({
  runId,
  enabled,
  terminal = false,
  onEvent,
}: UseRunEventsOptions): UseRunEventsResult {
  const handlerRef = useRef(onEvent);
  useEffect(() => {
    handlerRef.current = onEvent;
  }, [onEvent]);

  const terminalRef = useRef(terminal);
  useEffect(() => {
    terminalRef.current = terminal;
  }, [terminal]);

  const supportsEventSource =
    typeof window !== "undefined" && typeof window.EventSource !== "undefined";
  const active = Boolean(enabled && runId && supportsEventSource);
  const streamKey = active && runId ? `${runId}:1` : "";

  const [state, setState] = useState<StreamState>(INITIAL_STATE);
  const sourceRef = useRef<EventSource | null>(null);
  const finishedRef = useRef(false);

  useEffect(() => {
    if (!active || !runId) {
      return;
    }
    const key = `${runId}:1`;
    finishedRef.current = false;
    let closedByUs = false;
    const source = new EventSource(api.runEventsUrl(runId, { replay: true }));
    sourceRef.current = source;

    source.onopen = () => {
      if (closedByUs) {
        return;
      }
      setState((previous) => ({
        key,
        status: "open",
        eventCount: previous.key === key ? previous.eventCount : 0,
        error: null,
      }));
    };

    source.onmessage = (message: MessageEvent<string>) => {
      if (closedByUs) {
        return;
      }
      const event = parseRunEvent(message.data);
      if (!event) {
        return;
      }
      const isFinal = event.type === "run_finished";
      if (isFinal) {
        closedByUs = true;
        finishedRef.current = true;
        if (sourceRef.current === source) {
          sourceRef.current = null;
        }
        source.close();
      }
      setState((previous) => {
        const base =
          previous.key === key
            ? previous
            : { key, status: "open" as const, eventCount: 0, error: null };
        const eventCount = base.eventCount + 1;
        if (isFinal) {
          return { key, status: "closed", eventCount, error: null };
        }
        return {
          key,
          status: base.status === "idle" ? "open" : base.status,
          eventCount,
          error: base.error,
        };
      });
      handlerRef.current(event);
    };

    source.onerror = () => {
      if (closedByUs || finishedRef.current || source.readyState === EventSource.CLOSED) {
        return;
      }
      if (terminalRef.current) {
        closedByUs = true;
        if (sourceRef.current === source) {
          sourceRef.current = null;
        }
        source.close();
        setState((previous) => ({
          key,
          status: "closed",
          eventCount: previous.key === key ? previous.eventCount : 0,
          error: null,
        }));
        return;
      }
      setState((previous) => ({
        key,
        status: "error",
        eventCount: previous.key === key ? previous.eventCount : 0,
        error: INTERRUPTED_MESSAGE,
      }));
    };

    return () => {
      closedByUs = true;
      if (sourceRef.current === source) {
        sourceRef.current = null;
      }
      source.close();
    };
  }, [active, runId]);

  // When the API ends a terminal run's SSE body, EventSource reports a
  // connection error before the next poll confirms completion. Close it
  // without setting state; the derived status below reports "closed".
  useEffect(() => {
    if (terminal && state.key === streamKey && state.status === "error" && sourceRef.current) {
      const source = sourceRef.current;
      sourceRef.current = null;
      source.close();
    }
  }, [terminal, state.key, state.status, streamKey]);

  if (!enabled || !runId) {
    return { status: "idle", eventCount: 0, error: null };
  }
  if (!supportsEventSource) {
    return { status: "error", eventCount: 0, error: UNSUPPORTED_MESSAGE };
  }
  if (state.key !== streamKey) {
    return { status: "connecting", eventCount: 0, error: null };
  }
  if (terminal && state.status === "error") {
    return { status: "closed", eventCount: state.eventCount, error: null };
  }
  return { status: state.status, eventCount: state.eventCount, error: state.error };
}
