import { Crosshair, Play, ShieldAlert, ShieldQuestion } from "lucide-react";

import { getErrorMessage } from "@/api/client";
import { EmptyState } from "@/components/states/EmptyState";
import { ErrorState } from "@/components/states/ErrorState";
import { LoadingState } from "@/components/states/LoadingState";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Slider } from "@/components/ui/slider";
import { Switch } from "@/components/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";

import {
  BUDGET_PRESETS,
  DEFAULT_BUDGET,
  budgetFromPresetIndex,
  budgetPresetIndex,
  frozenAttacks,
  groupAttacksByClass,
  parseBudgetInput,
  type AttackClassGroup,
  type AttackLabDraft,
  type AttackSelectionKind,
} from "../attack-config";
import type { AttackInfo, ProtocolInfo } from "../types";

export interface AttackConfigPanelProps {
  protocols: ProtocolInfo[];
  protocolsLoading: boolean;
  protocolsError: unknown;
  onRetryProtocols: () => void;
  suites: string[];
  attacks: AttackInfo[];
  attacksLoading: boolean;
  attacksError: unknown;
  onRetryAttacks: () => void;
  draft: AttackLabDraft;
  onChange: (patch: Partial<AttackLabDraft>) => void;
  validationErrors: string[];
  onLaunch: () => void;
  launching: boolean;
  launchError: unknown;
}

function toggleInArray(values: readonly string[], value: string, checked: boolean): string[] {
  if (checked) {
    return values.includes(value) ? [...values] : [...values, value];
  }
  return values.filter((item) => item !== value);
}

export function AttackConfigPanel({
  protocols,
  protocolsLoading,
  protocolsError,
  onRetryProtocols,
  suites,
  attacks,
  attacksLoading,
  attacksError,
  onRetryAttacks,
  draft,
  onChange,
  validationErrors,
  onLaunch,
  launching,
  launchError,
}: AttackConfigPanelProps) {
  const frozen = frozenAttacks(attacks);
  const classGroups: AttackClassGroup[] = groupAttacksByClass(
    Array.from(new Set(frozen.map((attack) => attack.class_id))),
    attacks,
  );
  const selectedProtocol = protocols.find((protocol) => protocol.name === draft.system);
  const budgetPresetValue = BUDGET_PRESETS.map(String).includes(draft.budgetInput.trim())
    ? draft.budgetInput.trim()
    : "";
  const sliderIndex = budgetPresetIndex(draft.budgetInput);
  const adaptiveMode = draft.selectionMode === "adaptive";
  const adaptiveActive = adaptiveMode || draft.includeAdaptive;
  const budgetValid = parseBudgetInput(draft.budgetInput) !== null;

  return (
    <Card className="gap-0 py-0 lg:sticky lg:top-4">
      <CardHeader className="border-b border-border/70 px-4 py-3">
        <CardTitle className="flex items-center gap-2 text-sm">
          <Crosshair className="size-4 text-muted-foreground" aria-hidden="true" />
          Configure attack run
        </CardTitle>
        <CardDescription className="text-xs leading-relaxed">
          Launch a quick harness run for one protocol and suite, then watch the real attempt feed
          and the published adaptive budget curve.
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-5 px-4 py-4">
        <section aria-labelledby="attack-target-heading" className="space-y-3">
          <h3
            id="attack-target-heading"
            className="font-mono text-[10px] font-medium tracking-[0.14em] text-muted-foreground uppercase"
          >
            Target
          </h3>

          {protocolsLoading ? (
            <LoadingState label="Loading protocol systems…" rows={1} />
          ) : protocolsError ? (
            <ErrorState
              title="Could not load protocol systems"
              error={protocolsError}
              onRetry={onRetryProtocols}
            />
          ) : protocols.length === 0 ? (
            <EmptyState
              icon={ShieldQuestion}
              title="No protocol systems registered"
              description="The API returned no protocols, so no attack run can target one."
            />
          ) : (
            <div className="space-y-1.5">
              <label
                htmlFor="attack-protocol-select"
                className="text-xs font-medium text-foreground"
              >
                Protocol system
              </label>
              <Select
                value={draft.system || undefined}
                onValueChange={(value) => onChange({ system: value })}
              >
                <SelectTrigger id="attack-protocol-select" className="w-full">
                  <SelectValue placeholder="Select a protocol" />
                </SelectTrigger>
                <SelectContent>
                  {protocols.map((protocol) => (
                    <SelectItem key={protocol.name} value={protocol.name}>
                      <span className="font-mono">{protocol.name}</span>
                      {protocol.reimplementation ? (
                        <span className="text-muted-foreground"> · reimplementation</span>
                      ) : null}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {selectedProtocol ? (
                <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                  <Badge variant="outline" className="font-mono text-[10px]">
                    v{selectedProtocol.version}
                  </Badge>
                  {selectedProtocol.reimplementation ? (
                    <Badge
                      variant="outline"
                      className="gap-1 border-warn/50 bg-warn/10 text-[10px] text-foreground"
                    >
                      <ShieldAlert className="size-3 text-warn" aria-hidden="true" />
                      reimplementation
                    </Badge>
                  ) : null}
                  {selectedProtocol.is_reference ? (
                    <Badge
                      variant="outline"
                      className="border-vdap/45 bg-vdap/10 font-mono text-[10px] text-foreground"
                    >
                      reference
                    </Badge>
                  ) : null}
                </div>
              ) : null}
            </div>
          )}

          <div className="space-y-1.5">
            <label htmlFor="attack-suite-select" className="text-xs font-medium text-foreground">
              Crypto suite
            </label>
            <Select
              value={draft.suite || undefined}
              onValueChange={(value) => onChange({ suite: value })}
            >
              <SelectTrigger id="attack-suite-select" className="w-full">
                <SelectValue placeholder="Select a suite" />
              </SelectTrigger>
              <SelectContent>
                {suites.map((suite) => (
                  <SelectItem key={suite} value={suite}>
                    <span className="font-mono">{suite}</span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </section>

        <section aria-labelledby="attack-selection-heading" className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3
              id="attack-selection-heading"
              className="font-mono text-[10px] font-medium tracking-[0.14em] text-muted-foreground uppercase"
            >
              Attacks
            </h3>
            <ToggleGroup
              type="single"
              variant="outline"
              size="sm"
              value={draft.selectionMode}
              aria-label="Attack selection mode"
              onValueChange={(value) => {
                if (value === "selected" || value === "all" || value === "adaptive") {
                  onChange(
                    value === "adaptive"
                      ? { selectionMode: value, includeAdaptive: true }
                      : { selectionMode: value },
                  );
                }
              }}
            >
              <ToggleGroupItem value="selected" className="text-[11px]">
                Selected
              </ToggleGroupItem>
              <ToggleGroupItem value="all" className="text-[11px]">
                All
              </ToggleGroupItem>
              <ToggleGroupItem value="adaptive" className="text-[11px]">
                Adaptive only
              </ToggleGroupItem>
            </ToggleGroup>
          </div>

          {adaptiveMode ? (
            <p className="rounded-md border border-border/70 bg-muted/30 px-3 py-2 text-xs leading-relaxed text-muted-foreground">
              Adaptive-only mode dispatches no class-specific attacks
              (<span className="font-mono">attack_toggles.mode=&quot;none&quot;</span>,{" "}
              <span className="font-mono">include_adaptive=true</span>). The adaptive curve is
              distinct from class-specific attempts and is reported only from real harness results.
            </p>
          ) : draft.selectionMode === "all" ? (
            <p className="rounded-md border border-border/70 bg-muted/30 px-3 py-2 text-xs leading-relaxed text-muted-foreground">
              Every non-post-freeze attack is included. Post-freeze attacks stay excluded (
              <span className="font-mono">include_post_freeze=false</span>).
            </p>
          ) : (
            <div className="space-y-3">
              <ToggleGroup
                type="single"
                variant="outline"
                size="sm"
                value={draft.selectionKind}
                aria-label="Attack selection granularity"
                onValueChange={(value) => {
                  if (value === "class" || value === "attacks") {
                    onChange({ selectionKind: value as AttackSelectionKind });
                  }
                }}
                className="w-full"
              >
                <ToggleGroupItem value="class" className="flex-1 text-[11px]">
                  By class
                </ToggleGroupItem>
                <ToggleGroupItem value="attacks" className="flex-1 text-[11px]">
                  By attack
                </ToggleGroupItem>
              </ToggleGroup>

              {attacksLoading ? (
                <LoadingState label="Loading attack catalog…" rows={3} />
              ) : attacksError ? (
                <ErrorState
                  title="Could not load attacks"
                  error={attacksError}
                  onRetry={onRetryAttacks}
                />
              ) : frozen.length === 0 ? (
                <EmptyState
                  icon={ShieldQuestion}
                  title="No attacks available"
                  description="The API returned no non-post-freeze attacks to select."
                />
              ) : draft.selectionKind === "class" ? (
                <ul className="space-y-2" aria-label="Attack classes">
                  {classGroups.map((group) => {
                    const checked = draft.selectedClasses.includes(group.classId);
                    const inputId = `attack-class-${group.classId}`;
                    return (
                      <li
                        key={group.classId}
                        className="flex items-start gap-2 rounded-md border border-border/60 px-2.5 py-2"
                      >
                        <Checkbox
                          id={inputId}
                          checked={checked}
                          aria-label={`Select attack class ${group.classId}`}
                          onCheckedChange={(value) =>
                            onChange({
                              selectedClasses: toggleInArray(
                                draft.selectedClasses,
                                group.classId,
                                value === true,
                              ),
                            })
                          }
                          className="mt-0.5"
                        />
                        <div className="min-w-0 space-y-0.5">
                          <label
                            htmlFor={inputId}
                            className="block font-mono text-xs leading-snug text-foreground"
                          >
                            {group.classId}
                          </label>
                          <p className="text-[11px] leading-snug text-muted-foreground">
                            {group.attacks.length} attack
                            {group.attacks.length === 1 ? "" : "s"} ·{" "}
                            {group.attacks
                              .map((attack) => attack.required_defense_cap)
                              .filter((cap, index, all) => all.indexOf(cap) === index)
                              .join(", ")}
                          </p>
                          {group.classId === "semantic_fragmentation" ? (
                            <p className="text-[11px] leading-snug text-warn">
                              Semantic class: N/A is reported separately and is never counted as a
                              pass.
                            </p>
                          ) : null}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              ) : (
                <ul className="space-y-2" aria-label="Concrete attacks">
                  {frozen.map((attack) => {
                    const checked = draft.selectedAttacks.includes(attack.id);
                    const inputId = `attack-id-${attack.id}`;
                    return (
                      <li
                        key={attack.id}
                        className="flex items-start gap-2 rounded-md border border-border/60 px-2.5 py-2"
                      >
                        <Checkbox
                          id={inputId}
                          checked={checked}
                          aria-label={`Select attack ${attack.id}`}
                          onCheckedChange={(value) =>
                            onChange({
                              selectedAttacks: toggleInArray(
                                draft.selectedAttacks,
                                attack.id,
                                value === true,
                              ),
                            })
                          }
                          className="mt-0.5"
                        />
                        <div className="min-w-0 space-y-0.5">
                          <label
                            htmlFor={inputId}
                            className="block font-mono text-xs leading-snug text-foreground"
                          >
                            {attack.id}
                          </label>
                          <p className="text-[11px] leading-snug text-muted-foreground">
                            <span className="font-mono">{attack.class_id}</span> ·{" "}
                            {attack.required_defense_cap} · {attack.description}
                          </p>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          )}
        </section>

        <section aria-labelledby="attack-adaptive-heading" className="space-y-3">
          <h3
            id="attack-adaptive-heading"
            className="font-mono text-[10px] font-medium tracking-[0.14em] text-muted-foreground uppercase"
          >
            Adaptive attacker
          </h3>
          <div className="flex items-start justify-between gap-3 rounded-md border border-border/60 px-3 py-2.5">
            <div className="min-w-0 space-y-0.5">
              <p className="text-xs font-medium text-foreground">Include adaptive attacker</p>
              <p className="text-[11px] leading-snug text-muted-foreground">
                Sets <span className="font-mono">include_adaptive</span> and enables the budget
                curve below.
              </p>
            </div>
            <Switch
              id="attack-include-adaptive"
              checked={adaptiveMode ? true : draft.includeAdaptive}
              disabled={adaptiveMode}
              onCheckedChange={(checked) => onChange({ includeAdaptive: checked })}
              aria-label="Include adaptive attacker"
            />
          </div>

          <div className="space-y-2">
            <label
              htmlFor="attack-budget-input"
              className="block text-xs font-medium text-foreground"
            >
              Query budget per adaptive run
            </label>
            <div className="flex items-center gap-3">
              <Slider
                min={0}
                max={BUDGET_PRESETS.length - 1}
                step={1}
                value={[sliderIndex]}
                disabled={!adaptiveActive}
                aria-label="Query budget preset"
                aria-valuetext={`${BUDGET_PRESETS[sliderIndex].toLocaleString("en-US")} queries`}
                data-testid="budget-slider"
                onValueChange={(values) => {
                  const first = values[0];
                  if (typeof first === "number") {
                    onChange({ budgetInput: String(budgetFromPresetIndex(first)) });
                  }
                }}
                className="flex-1"
              />
              <span className="w-20 text-right font-mono text-xs tabular-nums text-foreground">
                {budgetValid ? Number(draft.budgetInput).toLocaleString("en-US") : "—"}
              </span>
            </div>
            <ToggleGroup
              type="single"
              variant="outline"
              size="sm"
              value={budgetPresetValue}
              aria-label="Budget presets"
              disabled={!adaptiveActive}
              onValueChange={(value) => {
                if (value) {
                  onChange({ budgetInput: value });
                }
              }}
            >
              {BUDGET_PRESETS.map((preset) => (
                <ToggleGroupItem
                  key={preset}
                  value={String(preset)}
                  className="font-mono text-[11px]"
                  data-testid={`budget-preset-${preset}`}
                >
                  {preset.toLocaleString("en-US")}
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
            <Input
              id="attack-budget-input"
              type="text"
              inputMode="numeric"
              pattern="[0-9]*"
              autoComplete="off"
              value={draft.budgetInput}
              disabled={!adaptiveActive}
              aria-invalid={!budgetValid}
              aria-describedby="attack-budget-hint"
              onChange={(event) => onChange({ budgetInput: event.target.value })}
              placeholder={String(DEFAULT_BUDGET)}
              className="font-mono text-xs"
            />
            <p id="attack-budget-hint" className="text-[11px] leading-snug text-muted-foreground">
              Slider steps through the contract presets 10, 100, 1,000 and 10,000; any whole number ≥
              1 is accepted and sent as{" "}
              <span className="font-mono">adaptive_budgets: [budget]</span>.
            </p>
          </div>
        </section>

        <Alert className="border-border/70 bg-muted/30">
          <ShieldQuestion className="size-4 text-muted-foreground" aria-hidden="true" />
          <AlertTitle className="text-xs">Fixed quick-run profile</AlertTitle>
          <AlertDescription className="text-[11px] leading-relaxed">
            workload <span className="font-mono">quick</span> · depth{" "}
            <span className="font-mono">4</span> · fan-out <span className="font-mono">3</span> · 1
            seed · narrowing <span className="font-mono">uniform</span> · post-freeze excluded.
          </AlertDescription>
        </Alert>
      </CardContent>

      <CardFooter className="flex flex-col items-stretch gap-2 border-t border-border/70 px-4 py-4">
        {validationErrors.length > 0 ? (
          <Alert variant="destructive" className="py-2">
            <ShieldAlert className="size-4" aria-hidden="true" />
            <AlertTitle className="text-xs">Fix the configuration before launching</AlertTitle>
            <AlertDescription>
              <ul className="mt-1 list-disc space-y-0.5 pl-4 text-xs">
                {validationErrors.map((error) => (
                  <li key={error}>{error}</li>
                ))}
              </ul>
            </AlertDescription>
          </Alert>
        ) : null}
        {launchError ? (
          <ErrorState title="Run could not be started" error={getErrorMessage(launchError)} />
        ) : null}
        <Button
          type="button"
          onClick={onLaunch}
          disabled={launching}
          className="w-full"
          data-testid="launch-attack-run"
        >
          <Play className="size-4" aria-hidden="true" />
          {launching ? "Launching…" : "Launch attack run"}
        </Button>
        <p className="text-[11px] leading-snug text-muted-foreground">
          POST <span className="font-mono">/runs</span> starts the run. Progress is polled from GET{" "}
          <span className="font-mono">/runs/&#123;id&#125;</span>, attempt events stream from GET{" "}
          <span className="font-mono">/runs/&#123;id&#125;/events</span> (SSE), and the adaptive curve
          is read from GET <span className="font-mono">/runs/&#123;id&#125;/summary</span> once the
          harness publishes it.
        </p>
      </CardFooter>
    </Card>
  );
}
