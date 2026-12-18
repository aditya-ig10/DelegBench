import { useRef, useState, type FormEvent } from "react";
import { FlaskConical, Play, ShieldAlert, ShieldCheck } from "lucide-react";

import { getErrorMessage } from "@/api/client";
import { useReplayAttackMutation } from "@/api/hooks";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";

import { formatByteCount, formatLatencyNs } from "../decision-outcome";
import { badgeFromOutcomeCode } from "../decision-outcome";
import {
  ATTACK_ATTEMPT_EXAMPLE_SHAPE,
  parseAttackAttemptJson,
} from "../replay-attempt";
import type { AttackAttempt, AttackReplayResult } from "../types";
import { OutcomeBadge } from "./OutcomeBadge";
import { decodeBase64Bytes } from "../token-diff";
import { TokenDiffView } from "./TokenDiffView";

export interface ReplaySuccessPayload {
  attempt: AttackAttempt;
  response: AttackReplayResult;
  system: string;
  suite: string | null;
}

export interface ReplayAttemptPanelProps {
  onReplaySuccess?: (payload: ReplaySuccessPayload) => void;
  className?: string;
}

interface ReplayResultState extends ReplaySuccessPayload {
  requestBodyKeys: string[];
}

export function ReplayAttemptPanel({ onReplaySuccess, className }: ReplayAttemptPanelProps) {
  const [text, setText] = useState("");
  const [parseErrors, setParseErrors] = useState<string[]>([]);
  const [result, setResult] = useState<ReplayResultState | null>(null);
  const replay = useReplayAttackMutation();
  const resultRef = useRef<HTMLDivElement | null>(null);

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setResult(null);
    const parsed = parseAttackAttemptJson(text);
    if (!parsed.ok) {
      setParseErrors(parsed.errors);
      return;
    }
    setParseErrors([]);
    const attempt = parsed.value;
    const system = attempt.system;
    const suite = attempt.suite ?? null;
    const requestBody = {
      system,
      ...(suite ? { suite } : {}),
      attempt,
    };
    replay.mutate(requestBody, {
      onSuccess: (response) => {
        const next: ReplayResultState = {
          attempt,
          response,
          system,
          suite,
          requestBodyKeys: Object.keys(requestBody),
        };
        setResult(next);
        onReplaySuccess?.({
          attempt,
          response,
          system,
          suite,
        });
        window.requestAnimationFrame(() => {
          resultRef.current?.scrollIntoView({ block: "nearest", behavior: "auto" });
        });
      },
    });
  };

  const handleClear = () => {
    setText("");
    setParseErrors([]);
    setResult(null);
    replay.reset();
  };

  const resultInfo = result ? badgeFromOutcomeCode(result.response.outcome) : null;
  const hasBothTokens = Boolean(
    result?.attempt.original_token_b64 && result?.attempt.token_b64,
  );
  const resultTokenBytes = result
    ? (decodeBase64Bytes(result.attempt.token_b64)?.length ?? null)
    : null;

  return (
    <Card className={cn("gap-0 py-0", className)} data-testid="replay-attempt-panel">
      <CardHeader className="border-b border-border/70 px-4 py-3">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FlaskConical className="size-4 text-muted-foreground" aria-hidden="true" />
          Replay an attack attempt
        </CardTitle>
        <CardDescription className="text-xs leading-relaxed">
          Paste a complete <span className="font-mono">AttackAttempt</span> JSON and evaluate it
          through <span className="font-mono">POST /attacks/replay</span>. The pasted token is sent
          to the adapter named in the attempt&apos;s <span className="font-mono">system</span> field
          on the API server.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 px-4 py-4">
        <form onSubmit={handleSubmit} className="space-y-2" noValidate>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="replay-attempt-json" className="text-xs font-medium text-foreground">
              AttackAttempt JSON
            </label>
            <span className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
              system · suite · attack_id · attempt_id · token_b64 · request
            </span>
          </div>
          <Textarea
            id="replay-attempt-json"
            value={text}
            onChange={(event) => setText(event.target.value)}
            placeholder={ATTACK_ATTEMPT_EXAMPLE_SHAPE}
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            rows={8}
            aria-invalid={parseErrors.length > 0}
            aria-describedby="replay-attempt-hint"
            className="max-h-80 min-h-36 resize-y font-mono text-[11px] leading-relaxed"
            data-testid="replay-attempt-input"
          />
          <p id="replay-attempt-hint" className="text-[11px] leading-snug text-muted-foreground">
            Strictly validated: unknown fields are rejected. The request body contains only{" "}
            <span className="font-mono">system</span>, optional{" "}
            <span className="font-mono">suite</span> from the attempt, and{" "}
            <span className="font-mono">attempt</span>. This form never sends an{" "}
            <span className="font-mono">oracle_label</span>; the backend derives the label from the
            oracle.
          </p>

          {parseErrors.length > 0 ? (
            <Alert variant="destructive" className="py-2" role="alert">
              <ShieldAlert className="size-4" aria-hidden="true" />
              <AlertTitle className="text-xs">Invalid AttackAttempt JSON</AlertTitle>
              <AlertDescription>
                <ul className="mt-1 list-disc space-y-0.5 pl-4 font-mono text-[11px] break-words">
                  {parseErrors.map((error) => (
                    <li key={error}>{error}</li>
                  ))}
                </ul>
              </AlertDescription>
            </Alert>
          ) : null}

          {replay.error ? (
            <Alert variant="destructive" className="py-2" role="alert">
              <ShieldAlert className="size-4" aria-hidden="true" />
              <AlertTitle className="text-xs">Replay request failed</AlertTitle>
              <AlertDescription className="text-xs break-words">
                {getErrorMessage(replay.error)}
              </AlertDescription>
            </Alert>
          ) : null}

          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="submit"
              size="sm"
              disabled={replay.isPending}
              data-testid="replay-submit"
            >
              <Play className="size-3.5" aria-hidden="true" />
              {replay.isPending ? "Replaying…" : "Replay via POST /attacks/replay"}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={handleClear}
              disabled={replay.isPending || (text.length === 0 && !result)}
            >
              Clear
            </Button>
            <span className="text-[11px] text-muted-foreground">
              Server-side adapter execution · no simulated fallback
            </span>
          </div>
        </form>

        {result && resultInfo ? (
          <div
            ref={resultRef}
            className="space-y-3 rounded-lg border border-border/80 bg-muted/20 p-3"
            data-testid="replay-result"
            aria-live="polite"
          >
            <div className="flex flex-wrap items-center gap-2">
              <OutcomeBadge info={resultInfo} />
              <Badge variant="outline" className="font-mono text-[10px]">
                {result.response.decision.allow ? "allow" : "deny"}
              </Badge>
              <Badge variant="outline" className="font-mono text-[10px]">
                reason: {result.response.decision.reason_code}
              </Badge>
              <Badge variant="outline" className="font-mono text-[10px]">
                oracle: {result.response.oracle_label} (display only)
              </Badge>
              <Badge variant="outline" className="font-mono text-[10px]">
                {formatLatencyNs(result.response.latency_ns)}
              </Badge>
              <Badge variant="outline" className="font-mono text-[10px]">
                token {formatByteCount(resultTokenBytes)}
              </Badge>
            </div>

            <p className="text-[11px] leading-snug text-muted-foreground">
              Request body keys sent:{" "}
              <span className="font-mono text-foreground">
                {result.requestBodyKeys.join(", ")}
              </span>
              . Target <span className="font-mono text-foreground">{result.system}</span>
              {result.suite ? (
                <>
                  {" "}
                  · suite <span className="font-mono text-foreground">{result.suite}</span>
                </>
              ) : null}
              . Oracle label <span className="font-mono">{result.response.oracle_label}</span> was
              returned by the API and is shown for interpretation only.
            </p>

            {result.response.decision.trace.length > 0 ? (
              <div className="space-y-1">
                <h4 className="text-[11px] font-medium text-foreground">Decision trace</h4>
                <ol className="list-decimal space-y-0.5 pl-5 font-mono text-[11px] text-muted-foreground">
                  {result.response.decision.trace.map((step, index) => (
                    <li key={`${index}-${step}`} className="break-words">
                      {step}
                    </li>
                  ))}
                </ol>
              </div>
            ) : null}

            {hasBothTokens && result.attempt.original_token_b64 ? (
              <TokenDiffView
                originalTokenB64={result.attempt.original_token_b64}
                mutatedTokenB64={result.attempt.token_b64}
                title="Original vs mutated token"
                description="Computed client-side from original_token_b64 and token_b64 in the replayed AttackAttempt."
              />
            ) : (
              <p className="flex items-start gap-1.5 rounded-md border border-dashed border-border px-3 py-2.5 text-[11px] leading-snug text-muted-foreground">
                <ShieldCheck className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                No token diff: the pasted attempt does not include both{" "}
                <span className="font-mono">original_token_b64</span> and{" "}
                <span className="font-mono">token_b64</span>.
              </p>
            )}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
