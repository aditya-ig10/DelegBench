import { Cpu, FlaskConical, RefreshCw, ShieldAlert } from "lucide-react";
import { useState } from "react";

import { usePqcSuitesQuery } from "@/api/hooks";
import { PageHeader } from "@/components/shell/PageHeader";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { BenchmarkPanel } from "@/features/pqc/BenchmarkPanel";
import { KemLab } from "@/features/pqc/KemLab";
import { SignatureLab } from "@/features/pqc/SignatureLab";
import { SuitePicker } from "@/features/pqc/SuitePicker";
import { cn } from "@/lib/utils";

/** Default selection so the in-browser verification demo opens on a suite the browser can verify. */
const PREFERRED_SUITE_ID = "mldsa44";

export function PqcLabPage() {
  const suitesQuery = usePqcSuitesQuery();
  const [selectedSuiteId, setSelectedSuiteId] = useState<string | null>(null);

  const suites = suitesQuery.data?.suites ?? [];
  const fallbackSuite =
    suites.find((suite) => suite.suite_id === PREFERRED_SUITE_ID && suite.available) ??
    suites.find((suite) => suite.available) ??
    suites[0] ??
    null;
  const selectedSuite =
    suites.find((suite) => suite.suite_id === selectedSuiteId) ?? fallbackSuite;

  return (
    <>
      <PageHeader
        kicker="post-quantum lab · N17"
        title="PQC Lab"
        description="Crypto agility as data: survey registered signature suites, run a real host benchmark, verify a delegation signature inside this browser with @noble/post-quantum, and inspect a sealed hybrid KEM envelope. Charts render only from API responses — nothing is extrapolated or filled in."
        actions={
          <>
            <Badge
              variant="outline"
              className="h-6 border-border px-2 font-mono text-[10px] tracking-wider text-muted-foreground"
            >
              @noble/post-quantum · browser verify
            </Badge>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void suitesQuery.refetch()}
              disabled={suitesQuery.isFetching}
            >
              <RefreshCw
                className={cn(
                  "size-3.5",
                  suitesQuery.isFetching && "animate-spin motion-reduce:animate-none",
                )}
                aria-hidden="true"
              />
              Refresh suites
            </Button>
          </>
        }
      />

      <Alert
        data-testid="pqc-host-banner"
        className="border-warn/50 bg-warn/5"
      >
        <Cpu className="size-4 text-warn" aria-hidden="true" />
        <AlertTitle>
          Host-measured numbers only; run <code className="font-mono">pqc-bench --profile edge</code>{" "}
          on target hardware and import.
        </AlertTitle>
        <AlertDescription className="text-xs leading-relaxed">
          Sizes, timings and token growth below come from{" "}
          <code className="font-mono">GET /pqc/suites</code>,{" "}
          <code className="font-mono">POST /pqc/benchmark</code> and the live{" "}
          <code className="font-mono">POST /pqc/lab/*</code> endpoints on the host serving this UI.
          They describe that machine only and are never extrapolated to edge devices. DelegBench is
          a research simulation, not production cryptography: lab keys live in API process memory
          for this session, are never persisted, and secret keys are never sent to the browser.
        </AlertDescription>
      </Alert>

      <SuitePicker
        data={suitesQuery.data}
        isPending={suitesQuery.isPending}
        isError={suitesQuery.isError}
        error={suitesQuery.error}
        onRetry={() => void suitesQuery.refetch()}
        selectedSuiteId={selectedSuite?.suite_id ?? null}
        onSelect={setSelectedSuiteId}
      />

      <section aria-label="Host benchmark charts" className="flex flex-col gap-3">
        <div className="flex items-center gap-2">
          <FlaskConical className="size-4 text-muted-foreground" aria-hidden="true" />
          <h2 className="text-xs font-mono uppercase tracking-[0.16em] text-muted-foreground">
            Benchmark measurements · sizes · timings with p99 · token growth
          </h2>
        </div>
        <BenchmarkPanel />
      </section>

      <section aria-label="Interactive signature verification" className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <ShieldAlert className="size-4 text-muted-foreground" aria-hidden="true" />
          <h2 className="font-mono text-xs uppercase tracking-[0.16em] text-muted-foreground">
            Signature lab · keygen → sign → verify in browser → tamper / hybrid downgrade
          </h2>
        </div>
        <SignatureLab
          key={selectedSuite?.suite_id ?? "no-suite"}
          suite={selectedSuite}
          suitesPending={suitesQuery.isPending}
        />
      </section>

      <section aria-label="Sealed KEM envelope" className="flex flex-col gap-3">
        <h2 className="font-mono text-xs uppercase tracking-[0.16em] text-muted-foreground">
          KEM transport · sealed envelope byte breakdown
        </h2>
        <KemLab />
      </section>
    </>
  );
}
