import { Cpu, FlaskConical, RefreshCw, ShieldAlert } from "lucide-react";
import { useState } from "react";

import { usePqcSuitesQuery } from "@/api/hooks";
import { PageHeader } from "@/components/shell/PageHeader";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { BenchmarkPanel } from "@/features/pqc/BenchmarkPanel";
import { KemLab } from "@/features/pqc/KemLab";
import { SignatureLab } from "@/features/pqc/SignatureLab";
import { SuitePicker } from "@/features/pqc/SuitePicker";
import { cn } from "@/lib/utils";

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
        title="PQC Lab"
        description="Compare signature suites, run host benchmarks, and verify signatures in the browser."
        actions={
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
        }
      />

      <Alert data-testid="pqc-host-banner" className="rounded-lg border-border bg-card">
        <Cpu className="size-4 text-warn" aria-hidden="true" />
        <AlertTitle>
          Host-measured numbers only; run <code className="font-mono">pqc-bench --profile edge</code>{" "}
          on target hardware and import.
        </AlertTitle>
        <AlertDescription className="text-xs text-muted-foreground">
          Measurements describe the machine serving this API. Lab keys live in memory only and
          secret keys are never sent to the browser.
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
          <h2 className="text-sm font-medium text-foreground">Benchmark measurements</h2>
        </div>
        <BenchmarkPanel />
      </section>

      <section aria-label="Interactive signature verification" className="flex flex-col gap-3">
        <div className="flex items-center gap-2">
          <ShieldAlert className="size-4 text-muted-foreground" aria-hidden="true" />
          <h2 className="text-sm font-medium text-foreground">Signature verification lab</h2>
        </div>
        <SignatureLab
          key={selectedSuite?.suite_id ?? "no-suite"}
          suite={selectedSuite}
          suitesPending={suitesQuery.isPending}
        />
      </section>

      <section aria-label="Sealed KEM envelope" className="flex flex-col gap-3">
        <h2 className="text-sm font-medium text-foreground">KEM envelope breakdown</h2>
        <KemLab />
      </section>
    </>
  );
}
