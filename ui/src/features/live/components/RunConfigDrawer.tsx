import { Loader2, Play, ShieldPlus } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { toast } from "sonner";

import type { RunConfig, RunInfo } from "@/api/client";
import { useCreateRunMutation } from "@/api/hooks";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { LoadingState } from "@/components/states/LoadingState";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";

import {
  ATTACK_MODES,
  NARROWING_STRATEGIES,
  PRESET_DEFAULTS,
  WORKLOAD_PRESETS,
  applyPreset,
  validateFormDraft,
  type LiveRunFormDraft,
} from "../run-config";

export interface RunConfigCatalog {
  systems: Array<{ name: string; version: string; reimplementation: boolean; reference: boolean }>;
  suites: string[];
  attacks: Array<{
    id: string;
    class_id: string;
    class_number: number;
    description: string;
    required_defense_cap: string;
  }>;
}

export interface RunConfigDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  catalog: RunConfigCatalog | null;
  loading?: boolean;
  defaultDraft: LiveRunFormDraft;
  onCreated: (run: RunInfo, config: RunConfig) => void;
}

const FIELD_LABEL = "text-[11px] font-medium uppercase tracking-wider text-muted-foreground";

export function RunConfigDrawer(props: RunConfigDrawerProps) {
  return (
    <Sheet open={props.open} onOpenChange={props.onOpenChange}>
      <SheetContent side="right" className="w-full sm:max-w-lg">
        <SheetHeader>
          <SheetTitle className="flex items-center gap-2">
            <ShieldPlus className="size-4 text-vdap" aria-hidden="true" />
            New simulation run
          </SheetTitle>
          <SheetDescription>
            POSTs a real RunConfig to the harness. The API runs the workload and attacks, then
            streams recorded events back into playback. Nothing is simulated in the browser.
          </SheetDescription>
        </SheetHeader>
        {props.open ? (
          props.catalog ? (
            <RunConfigForm
              catalog={props.catalog}
              defaultDraft={props.defaultDraft}
              onCancel={() => props.onOpenChange(false)}
              onCreated={props.onCreated}
            />
          ) : (
            <div className="px-4 py-6">
              <LoadingState
                label={props.loading === false ? "Catalog unavailable" : "Loading simulation catalog…"}
                rows={5}
              />
            </div>
          )
        ) : null}
      </SheetContent>
    </Sheet>
  );
}

function RunConfigForm({
  catalog,
  defaultDraft,
  onCancel,
  onCreated,
}: {
  catalog: RunConfigCatalog;
  defaultDraft: LiveRunFormDraft;
  onCancel: () => void;
  onCreated: (run: RunInfo, config: RunConfig) => void;
}) {
  const [draft, setDraft] = useState<LiveRunFormDraft>(defaultDraft);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const createRun = useCreateRunMutation();
  const attacksByClass = useMemo(() => {
    const groups = new Map<string, typeof catalog.attacks>();
    for (const attack of catalog.attacks) {
      const list = groups.get(attack.class_id) ?? [];
      list.push(attack);
      groups.set(attack.class_id, list);
    }
    return [...groups.entries()].sort((a, b) => (a[1][0]?.class_number ?? 0) - (b[1][0]?.class_number ?? 0));
  }, [catalog]);

  const update = (patch: Partial<LiveRunFormDraft>) => {
    setDraft((previous) => ({ ...previous, ...patch }));
  };

  const toggleInList = (key: "systems" | "suites" | "selectedAttacks", value: string, checked: boolean) => {
    setDraft((previous) => {
      const current = previous[key];
      const next = checked
        ? current.includes(value)
          ? current
          : [...current, value]
        : current.filter((item) => item !== value);
      return { ...previous, [key]: next };
    });
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    const result = validateFormDraft(draft);
    if (!result.ok) {
      setErrors(result.errors);
      toast.error("Run configuration is incomplete", {
        description: Object.values(result.errors)[0] ?? "Fix the highlighted fields.",
      });
      return;
    }
    setErrors({});
    createRun.mutate(result.config, {
      onSuccess: (run) => {
        toast.success(`Run ${run.run_id} created`, {
          description: "Live events and decision records stream from the harness as they are written.",
        });
        onCreated(run, result.config);
      },
      onError: (error) => {
        toast.error("Could not create run", { description: error.message });
      },
    });
  };

  return (
    <form onSubmit={submit} className="flex min-h-0 flex-1 flex-col" noValidate>
      <div className="flex-1 space-y-5 overflow-y-auto px-4 pb-4">
        <fieldset className="space-y-2">
          <legend className={FIELD_LABEL}>Systems under test</legend>
          <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
            {catalog.systems.map((system) => (
              <label
                key={system.name}
                className="flex cursor-pointer items-center gap-2 rounded-md border border-border/70 bg-muted/20 px-2.5 py-1.5 text-xs"
              >
                <Checkbox
                  checked={draft.systems.includes(system.name)}
                  onCheckedChange={(checked) =>
                    toggleInList("systems", system.name, checked === true)
                  }
                  aria-label={`Include ${system.name}`}
                />
                <span className="min-w-0 flex-1 truncate font-mono">{system.name}</span>
                {system.reference ? (
                  <Badge variant="outline" className="h-4 border-vdap/60 px-1 font-mono text-[9px] text-vdap">
                    ref
                  </Badge>
                ) : null}
                {system.reimplementation ? (
                  <Badge
                    variant="outline"
                    className="h-4 border-warn/60 px-1 font-mono text-[9px]"
                    title="Reimplementation, not the original code"
                  >
                    reimpl
                  </Badge>
                ) : null}
              </label>
            ))}
          </div>
          {errors.systems ? <p className="text-[11px] text-deny">{errors.systems}</p> : null}
        </fieldset>

        <fieldset className="space-y-2">
          <legend className={FIELD_LABEL}>PQC suites</legend>
          <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
            {catalog.suites.map((suite) => (
              <label
                key={suite}
                className="flex cursor-pointer items-center gap-2 rounded-md border border-border/70 bg-muted/20 px-2.5 py-1.5 font-mono text-xs"
              >
                <Checkbox
                  checked={draft.suites.includes(suite)}
                  onCheckedChange={(checked) => toggleInList("suites", suite, checked === true)}
                  aria-label={`Include suite ${suite}`}
                />
                <span className="truncate">{suite}</span>
              </label>
            ))}
          </div>
          {errors.suites ? <p className="text-[11px] text-deny">{errors.suites}</p> : null}
        </fieldset>

        <div className="grid grid-cols-2 gap-3">
          <label className="space-y-1.5">
            <span className={FIELD_LABEL}>Workload preset</span>
            <Select
              value={draft.workloadPreset}
              onValueChange={(value) =>
                setDraft((previous) =>
                  applyPreset(previous, value as LiveRunFormDraft["workloadPreset"]),
                )
              }
            >
              <SelectTrigger aria-label="Workload preset" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {WORKLOAD_PRESETS.map((preset) => (
                  <SelectItem key={preset} value={preset}>
                    {preset}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </label>
          <label className="space-y-1.5">
            <span className={FIELD_LABEL}>Narrowing strategy</span>
            <Select
              value={draft.narrowingStrategy}
              onValueChange={(value) =>
                setDraft((previous) => ({
                  ...previous,
                  narrowingStrategy: value as LiveRunFormDraft["narrowingStrategy"],
                }))
              }
            >
              <SelectTrigger aria-label="Narrowing strategy" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {NARROWING_STRATEGIES.map((strategy) => (
                  <SelectItem key={strategy} value={strategy}>
                    {strategy}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </label>
        </div>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <NumberField
            label="Depth"
            value={draft.depth}
            onChange={(value) => update({ depth: value })}
            error={errors.depth}
            min={1}
            max={16}
          />
          <NumberField
            label="Fan-out"
            value={draft.fanOut}
            onChange={(value) => update({ fanOut: value })}
            error={errors.fanOut}
            min={1}
            max={10}
          />
          <NumberField
            label="Seed"
            value={draft.seed}
            onChange={(value) => update({ seed: value })}
            error={errors.seed}
            min={0}
            max={2 ** 31 - 1}
          />
          <NumberField
            label="Seeds"
            value={draft.nSeeds}
            onChange={(value) => update({ nSeeds: value })}
            error={errors.nSeeds}
            min={1}
            max={20}
          />
        </div>
        <p className="font-mono text-[10px] text-muted-foreground">
          {draft.workloadPreset !== "custom"
            ? `Preset defaults: depth ${PRESET_DEFAULTS[draft.workloadPreset].depth}, fan-out ${PRESET_DEFAULTS[draft.workloadPreset].fanOut}. Editing a value keeps the preset label; choose custom once values differ.`
            : "Custom geometry: depth and fan-out are taken from the fields above."}
        </p>

        <fieldset className="space-y-2">
          <legend className={FIELD_LABEL}>Attacks</legend>
          <Select
            value={draft.attackMode}
            onValueChange={(value) =>
              update({ attackMode: value as LiveRunFormDraft["attackMode"] })
            }
          >
            <SelectTrigger aria-label="Attack mode" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {ATTACK_MODES.map((mode) => (
                <SelectItem key={mode} value={mode}>
                  {mode === "all"
                    ? "All attacks"
                    : mode === "selected"
                      ? "Selected attack classes"
                      : "No attacks (benign only)"}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          {draft.attackMode === "selected" ? (
            <div className="max-h-52 space-y-1 overflow-y-auto rounded-md border border-border/70 p-2">
              {attacksByClass.map(([classId, attacks]) => {
                const selected = draft.selectedAttacks.includes(classId);
                return (
                  <label
                    key={classId}
                    className="flex cursor-pointer items-start gap-2 rounded px-1.5 py-1 text-xs hover:bg-muted/40"
                  >
                    <Checkbox
                      checked={selected}
                      onCheckedChange={(checked) =>
                        toggleInList("selectedAttacks", classId, checked === true)
                      }
                      aria-label={`Include attack class ${classId}`}
                      className="mt-0.5"
                    />
                    <span className="min-w-0">
                      <span className="block font-mono text-[11px] text-foreground">
                        {classId}
                      </span>
                      <span className="block truncate text-[10px] text-muted-foreground">
                        {attacks[0]?.description} · requires {attacks[0]?.required_defense_cap}
                      </span>
                    </span>
                  </label>
                );
              })}
              {errors.selectedAttacks ? (
                <p className="px-1 text-[11px] text-deny">{errors.selectedAttacks}</p>
              ) : null}
            </div>
          ) : null}

          <div className="flex items-center justify-between gap-3 rounded-md border border-border/70 bg-muted/20 px-2.5 py-2">
            <div>
              <p className="text-xs font-medium text-foreground">Adaptive attacker</p>
              <p className="text-[10px] text-muted-foreground">
                UCB bandit search; encodes budget curves at the listed query budgets.
              </p>
            </div>
            <Switch
              checked={draft.includeAdaptive}
              onCheckedChange={(checked) => update({ includeAdaptive: checked })}
              aria-label="Include adaptive attacker"
            />
          </div>
          {draft.includeAdaptive ? (
            <label className="block space-y-1.5">
              <span className={FIELD_LABEL}>Query budgets</span>
              <Input
                value={draft.budgetInput}
                onChange={(event) => update({ budgetInput: event.target.value })}
                aria-label="Adaptive query budgets"
                aria-invalid={Boolean(errors.budgetInput)}
                placeholder="10, 100, 1000, 10000"
                className="font-mono text-xs"
              />
              {errors.budgetInput ? (
                <p className="text-[11px] text-deny">{errors.budgetInput}</p>
              ) : null}
            </label>
          ) : null}

          <div className="flex items-center justify-between gap-3 rounded-md border border-border/70 bg-muted/20 px-2.5 py-2">
            <div>
              <p className="text-xs font-medium text-foreground">Include post-freeze attacks</p>
              <p className="text-[10px] text-muted-foreground">
                Reported separately from the frozen suite when present.
              </p>
            </div>
            <Switch
              checked={draft.includePostFreeze}
              onCheckedChange={(checked) => update({ includePostFreeze: checked })}
              aria-label="Include post-freeze attacks"
            />
          </div>
        </fieldset>

        {createRun.isError ? (
          <Alert variant="destructive">
            <AlertTitle>Run could not be created</AlertTitle>
            <AlertDescription>{createRun.error.message}</AlertDescription>
          </Alert>
        ) : null}
      </div>

      <SheetFooter className="border-t border-border/70">
        <Button type="button" variant="outline" onClick={onCancel} disabled={createRun.isPending}>
          Cancel
        </Button>
        <Button type="submit" disabled={createRun.isPending} data-testid="start-run-button">
          {createRun.isPending ? (
            <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
          ) : (
            <Play className="size-3.5" aria-hidden="true" />
          )}
          {createRun.isPending ? "Creating run…" : "Start run"}
        </Button>
      </SheetFooter>
    </form>
  );
}

function NumberField({
  label,
  value,
  onChange,
  error,
  min,
  max,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  error?: string;
  min: number;
  max: number;
}) {
  const id = `run-${label.toLowerCase().replace(/\s+/g, "-")}`;
  return (
    <label htmlFor={id} className="space-y-1.5">
      <span className={FIELD_LABEL}>{label}</span>
      <Input
        id={id}
        type="number"
        inputMode="numeric"
        min={min}
        max={max}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        aria-invalid={Boolean(error)}
        className="font-mono text-xs tabular-nums"
      />
      {error ? <p className="text-[11px] text-deny">{error}</p> : null}
    </label>
  );
}
