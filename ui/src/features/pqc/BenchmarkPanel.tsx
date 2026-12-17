import { Activity, Loader2, Play } from "lucide-react";
import { useState } from "react";

import { usePqcBenchmarkMutation } from "@/api/hooks";
import { EmptyState } from "@/components/states/EmptyState";
import { ErrorState } from "@/components/states/ErrorState";
import { LoadingState } from "@/components/states/LoadingState";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

import { BenchmarkChartsView } from "./BenchmarkCharts";
import type { PqcBenchmarkRequest } from "./types";

const DEPTH_OPTIONS = Array.from({ length: 16 }, (_, index) => index + 1);

function parseNonNegativeInt(value: string, fallback: number): number {
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed < 0) {
    return fallback;
  }
  return parsed;
}

function buildBenchmarkRequest(input: {
  mode: "quick" | "full";
  profile: "host" | "edge";
  maxDepth: number;
  seed: number;
}): PqcBenchmarkRequest {
  return {
    iterations: input.mode === "quick" ? 25 : 1000,
    warmup: input.mode === "quick" ? 3 : 50,
    max_depth: Math.min(16, Math.max(1, input.maxDepth)),
    seed: Math.max(0, input.seed),
    profile: input.profile,
  };
}

export function BenchmarkPanel() {
  const [mode, setMode] = useState<"quick" | "full">("quick");
  const [profile, setProfile] = useState<"host" | "edge">("host");
  const [maxDepth, setMaxDepth] = useState("8");
  const [seed, setSeed] = useState("0");
  const [lastRequest, setLastRequest] = useState<PqcBenchmarkRequest | null>(null);
  const benchmark = usePqcBenchmarkMutation();

  const runBenchmark = () => {
    const request = buildBenchmarkRequest({
      mode,
      profile,
      maxDepth: Number.parseInt(maxDepth, 10) || 8,
      seed: parseNonNegativeInt(seed, 0),
    });
    setLastRequest(request);
    benchmark.mutate(request);
  };

  const pendingRequest = lastRequest ?? buildBenchmarkRequest({ mode, profile, maxDepth: 8, seed: 0 });

  return (
    <Card className="gap-0 overflow-hidden border-border/80 py-0">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/70 px-4 py-3">
        <div className="flex items-center gap-2">
          <Activity className="size-4 text-muted-foreground" aria-hidden="true" />
          <h2 className="text-sm font-medium tracking-tight">Host benchmark</h2>
        </div>
        <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          POST /pqc/benchmark
        </span>
      </div>

      <div className="border-b border-border/70 bg-muted/10 px-4 py-4">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <div className="space-y-1">
            <label
              htmlFor="pqc-benchmark-profile"
              className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
            >
              benchmark profile
            </label>
            <Select value={mode} onValueChange={(value) => setMode(value === "full" ? "full" : "quick")}>
              <SelectTrigger id="pqc-benchmark-profile" size="sm" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="quick">quick · 25 iter / 3 warmup</SelectItem>
                <SelectItem value="full">full · 1000 iter / 50 warmup</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <label
              htmlFor="pqc-benchmark-host-profile"
              className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
            >
              request profile
            </label>
            <Select
              value={profile}
              onValueChange={(value) => setProfile(value === "edge" ? "edge" : "host")}
            >
              <SelectTrigger id="pqc-benchmark-host-profile" size="sm" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="host">host</SelectItem>
                <SelectItem value="edge">edge</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <label
              htmlFor="pqc-benchmark-max-depth"
              className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
            >
              max depth
            </label>
            <Select value={maxDepth} onValueChange={setMaxDepth}>
              <SelectTrigger id="pqc-benchmark-max-depth" size="sm" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {DEPTH_OPTIONS.map((depth) => (
                  <SelectItem key={depth} value={String(depth)}>
                    {depth}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <label
              htmlFor="pqc-benchmark-seed"
              className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
            >
              seed
            </label>
            <Input
              id="pqc-benchmark-seed"
              type="number"
              min={0}
              step={1}
              inputMode="numeric"
              value={seed}
              onChange={(event) => setSeed(event.target.value)}
              className="h-8 font-mono text-xs tabular-nums"
            />
          </div>

          <div className="flex items-end">
            <Button
              type="button"
              size="sm"
              className="w-full"
              onClick={runBenchmark}
              disabled={benchmark.isPending}
            >
              {benchmark.isPending ? (
                <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" aria-hidden="true" />
              ) : (
                <Play className="size-3.5" aria-hidden="true" />
              )}
              {benchmark.isPending ? "Benchmarking…" : benchmark.data ? "Run again" : "Run benchmark"}
            </Button>
          </div>
        </div>
        <p className="mt-3 text-[11px] leading-relaxed text-muted-foreground">
          Quick profile requests 25 iterations after 3 warmup iterations with a user-chosen max
          depth. The API runs the real benchmark and returns sizes, timings, per-depth token bytes
          and (when present) <code className="font-mono">result.kem</code>. Nothing is computed or
          cached in the browser.
        </p>
      </div>

      <div className="px-4 py-4">
        {benchmark.isPending ? (
          <LoadingState
            label={`Running real PQC benchmark (${pendingRequest.profile} profile, ${pendingRequest.iterations} iterations, depth ≤ ${pendingRequest.max_depth})…`}
            rows={4}
          />
        ) : benchmark.isError ? (
          <ErrorState
            title="PQC benchmark failed"
            error={benchmark.error}
            message="The benchmark request to POST /pqc/benchmark failed. Check the API logs and retry; no placeholder timings are shown."
            onRetry={runBenchmark}
            retryLabel="Retry benchmark"
          />
        ) : benchmark.data ? (
          <BenchmarkChartsView result={benchmark.data} />
        ) : (
          <EmptyState
            icon={Activity}
            title="No PQC benchmark result yet"
            description="Charts populate only from a real POST /pqc/benchmark response. Choose a profile and run the benchmark to measure this host."
            hint={
              <>
                Quick profile: 25 iterations · 3 warmup · max depth{" "}
                <code className="font-mono text-foreground">{maxDepth}</code> · seed{" "}
                <code className="font-mono text-foreground">{seed || "0"}</code>
              </>
            }
            action={
              <Button type="button" size="sm" variant="outline" onClick={runBenchmark}>
                <Play className="size-3.5" aria-hidden="true" />
                Run benchmark
              </Button>
            }
          />
        )}
      </div>
    </Card>
  );
}
