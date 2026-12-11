import {
  ChevronLeft,
  ChevronRight,
  Columns2,
  Pause,
  Play,
  RotateCcw,
  SkipForward,
} from "lucide-react";

import type { RunInfo } from "@/api/client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Slider } from "@/components/ui/slider";
import { Switch } from "@/components/ui/switch";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { usePlaybackStore } from "@/stores/playback-store";

import {
  cursorValueText,
  findNextDenialCursor,
  listDenials,
  timelineProgress,
} from "../timeline";
import type { SimEvent } from "../types";

const PLAYBACK_SPEED_OPTIONS = [0.25, 0.5, 1, 2, 4, 8, 16] as const;

export interface PlaybackLensOptions {
  systems: string[];
  suites: string[];
  seeds: number[];
}

export interface PlaybackLensValue {
  system: string | null;
  suite: string | null;
  seed: number | null;
}

export interface PlaybackControlsProps {
  events: readonly SimEvent[];
  lensOptions: PlaybackLensOptions;
  lens: PlaybackLensValue;
  onLensChange: (lens: PlaybackLensValue) => void;
  compareEnabled: boolean;
  onCompareEnabledChange: (enabled: boolean) => void;
  compareRunId: string | null;
  compareCandidates: readonly RunInfo[];
  onCompareRunChange: (runId: string | null) => void;
  totalRawEvents: number;
}

export function PlaybackControls({
  events,
  lensOptions,
  lens,
  onLensChange,
  compareEnabled,
  onCompareEnabledChange,
  compareRunId,
  compareCandidates,
  onCompareRunChange,
  totalRawEvents,
}: PlaybackControlsProps) {
  const playing = usePlaybackStore((state) => state.playing);
  const speed = usePlaybackStore((state) => state.speed);
  const cursor = usePlaybackStore((state) => state.cursor);
  const eventCount = usePlaybackStore((state) => state.eventCount);
  const play = usePlaybackStore((state) => state.play);
  const pause = usePlaybackStore((state) => state.pause);
  const setSpeed = usePlaybackStore((state) => state.setSpeed);
  const setCursor = usePlaybackStore((state) => state.setCursor);
  const step = usePlaybackStore((state) => state.step);

  const denials = listDenials(events);
  const end = Math.max(0, events.length);
  const atEnd = eventCount > 0 && cursor >= eventCount;
  const nextDenial = findNextDenialCursor(events, cursor);

  const togglePlay = () => {
    if (playing) {
      pause();
      return;
    }
    if (atEnd) {
      setCursor(0);
    }
    play();
  };

  return (
    <section
      aria-label="Playback controls"
      data-testid="playback-controls"
      className="space-y-3 rounded-lg border border-border/80 bg-card px-4 py-3"
    >
      <div className="flex flex-wrap items-center gap-2">
        <Button
          type="button"
          size="sm"
          onClick={togglePlay}
          disabled={end === 0}
          data-testid="playback-toggle"
          aria-label={playing ? "Pause playback" : "Play playback"}
          className="gap-1.5"
        >
          {playing ? (
            <Pause className="size-3.5" aria-hidden="true" />
          ) : (
            <Play className="size-3.5" aria-hidden="true" />
          )}
          {playing ? "Pause" : "Play"}
        </Button>
        <Tooltip>
          <TooltipTrigger asChild>
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              aria-label="Step back one event"
              disabled={cursor <= 0}
              onClick={() => step(-1)}
              data-testid="playback-step-back"
            >
              <ChevronLeft className="size-3.5" aria-hidden="true" />
            </Button>
          </TooltipTrigger>
          <TooltipContent>Step back one event</TooltipContent>
        </Tooltip>
        <Tooltip>
          <TooltipTrigger asChild>
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              aria-label="Step forward one event"
              disabled={cursor >= end}
              onClick={() => {
                pause();
                step(1, end);
              }}
              data-testid="playback-step-forward"
            >
              <ChevronRight className="size-3.5" aria-hidden="true" />
            </Button>
          </TooltipTrigger>
          <TooltipContent>Step forward one event</TooltipContent>
        </Tooltip>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={nextDenial === null}
          onClick={() => {
            if (nextDenial !== null) {
              pause();
              setCursor(nextDenial);
            }
          }}
          data-testid="playback-next-denial"
          className="gap-1.5"
        >
          <SkipForward className="size-3.5" aria-hidden="true" />
          Next denial
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          aria-label="Restart playback"
          disabled={cursor <= 0}
          onClick={() => {
            pause();
            setCursor(0);
          }}
          data-testid="playback-restart"
        >
          <RotateCcw className="size-3.5" aria-hidden="true" />
        </Button>

        <div className="ml-auto flex items-center gap-2">
          <Badge
            variant="outline"
            data-testid="playback-denial-count"
            className="font-mono text-[10px] font-normal tabular-nums text-muted-foreground"
          >
            {denials.length} denial{denials.length === 1 ? "" : "s"}
          </Badge>
          <label className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
            <span className="sr-only sm:not-sr-only">Speed</span>
            <Select value={String(speed)} onValueChange={(value) => setSpeed(Number(value))}>
              <SelectTrigger
                size="sm"
                aria-label="Playback speed"
                data-testid="playback-speed"
                className="h-7 w-[72px] font-mono text-[11px]"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {PLAYBACK_SPEED_OPTIONS.map((option) => (
                  <SelectItem key={option} value={String(option)}>
                    {option}×
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </label>
        </div>
      </div>

      <div className="space-y-1.5">
        <Slider
          min={0}
          max={Math.max(1, eventCount)}
          step={1}
          value={[Math.min(cursor, Math.max(1, eventCount))]}
          onValueChange={(values) => {
            pause();
            setCursor(values[0] ?? 0);
          }}
          disabled={eventCount === 0}
          aria-label="Playback position"
          data-testid="playback-scrubber"
        />
        <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] tabular-nums text-muted-foreground">
          <span data-testid="playback-cursor-text">{cursorValueText(events, cursor)}</span>
          <span>
            {lensOptions.systems.length > 1 || lensOptions.suites.length > 1 ?
              `${events.length} of ${totalRawEvents} events in lens` :
              `${events.length} events`}{" "}
            · {Math.round(timelineProgress(cursor, eventCount) * 100)}%
          </span>
        </div>
      </div>

      <div className="flex flex-wrap items-end gap-x-4 gap-y-2 border-t border-border/60 pt-3">
        <LensSelect
          label="System"
          value={lens.system}
          options={lensOptions.systems}
          onChange={(system) => onLensChange({ ...lens, system })}
          testId="lens-system"
        />
        <LensSelect
          label="Suite"
          value={lens.suite}
          options={lensOptions.suites}
          onChange={(suite) => onLensChange({ ...lens, suite })}
          testId="lens-suite"
        />
        <label className="space-y-1">
          <span className="block font-mono text-[9px] uppercase tracking-[0.14em] text-muted-foreground">
            Seed
          </span>
          <Select
            value={lens.seed === null ? "" : String(lens.seed)}
            onValueChange={(value) => onLensChange({ ...lens, seed: Number(value) })}
          >
            <SelectTrigger
              size="sm"
              aria-label="Seed lens"
              data-testid="lens-seed"
              className="h-7 w-24 font-mono text-[11px]"
            >
              <SelectValue placeholder="—" />
            </SelectTrigger>
            <SelectContent>
              {lensOptions.seeds.map((seed) => (
                <SelectItem key={seed} value={String(seed)}>
                  {seed}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </label>

        <div className="ml-auto flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
            <Switch
              checked={compareEnabled}
              onCheckedChange={onCompareEnabledChange}
              disabled={compareCandidates.length === 0 && !compareEnabled}
              aria-label="Compare with another run"
              data-testid="compare-toggle"
            />
            <Columns2 className="size-3.5" aria-hidden="true" />
            Compare
          </label>
          {compareEnabled ? (
            <Select
              value={compareRunId ?? undefined}
              onValueChange={(value) => onCompareRunChange(value)}
            >
              <SelectTrigger
                size="sm"
                aria-label="Compare run"
                data-testid="compare-run-select"
                className="h-7 w-48 font-mono text-[11px]"
              >
                <SelectValue placeholder="Pick compatible run" />
              </SelectTrigger>
              <SelectContent>
                {compareCandidates.map((run) => (
                  <SelectItem key={run.run_id} value={run.run_id}>
                    {run.run_id} · {run.config.systems.join(",")}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          ) : null}
        </div>
      </div>
    </section>
  );
}

function LensSelect({
  label,
  value,
  options,
  onChange,
  testId,
}: {
  label: string;
  value: string | null;
  options: readonly string[];
  onChange: (value: string | null) => void;
  testId: string;
}) {
  if (options.length === 0) {
    return null;
  }
  return (
    <label className="space-y-1">
      <span className="block font-mono text-[9px] uppercase tracking-[0.14em] text-muted-foreground">
        {label}
      </span>
      <Select
        value={value ?? undefined}
        onValueChange={(next) => onChange(next)}
      >
        <SelectTrigger
          size="sm"
          aria-label={`${label} lens`}
          data-testid={testId}
          className="h-7 w-40 font-mono text-[11px] sm:w-48"
        >
          <SelectValue placeholder="—" />
        </SelectTrigger>
        <SelectContent>
          {options.map((option) => (
            <SelectItem key={option} value={option}>
              {option}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </label>
  );
}
