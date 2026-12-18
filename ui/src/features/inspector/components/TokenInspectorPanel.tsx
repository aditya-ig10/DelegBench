import { useCallback, useMemo, useState, type FormEvent } from "react";
import { ScanSearch, ShieldAlert, ShieldQuestion } from "lucide-react";

import type { TokenInspectRequest } from "@/api/client";
import { useInspectTokenMutation, useProtocolsQuery } from "@/api/hooks";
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { EmptyState } from "@/components/states/EmptyState";
import { ErrorState } from "@/components/states/ErrorState";
import { LoadingState } from "@/components/states/LoadingState";

import {
  encodingLabel,
  normalizeTokenInput,
  type NormalizedTokenInput,
} from "../encoding";
import { inspectionErrorTitle } from "../format";
import { TokenInspectionView } from "./TokenInspectionView";

interface SubmissionMeta {
  system: string;
  normalized: NormalizedTokenInput;
}

export function TokenInspectorPanel() {
  const protocolsQuery = useProtocolsQuery();
  const inspect = useInspectTokenMutation();

  const [system, setSystem] = useState("");
  const [tokenInput, setTokenInput] = useState("");
  const [validationErrors, setValidationErrors] = useState<string[]>([]);
  const [lastRequest, setLastRequest] = useState<TokenInspectRequest | null>(null);
  const [submission, setSubmission] = useState<SubmissionMeta | null>(null);

  const protocols = useMemo(() => protocolsQuery.data?.protocols ?? [], [protocolsQuery.data]);
  const protocolsLoaded = Boolean(protocolsQuery.data);
  const defaultSystem = useMemo(() => {
    const preferred = protocols.find((protocol) => protocol.name === "vdap");
    return preferred?.name ?? protocols[0]?.name ?? "";
  }, [protocols]);
  const effectiveSystem =
    system && (protocols.length === 0 || protocols.some((protocol) => protocol.name === system))
      ? system
      : defaultSystem;

  const preview = useMemo(
    () => (tokenInput.trim().length > 0 ? normalizeTokenInput(tokenInput) : null),
    [tokenInput],
  );

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const errors: string[] = [];
    if (effectiveSystem.trim().length === 0) {
      errors.push(
        protocolsLoaded && protocols.length === 0
          ? "No protocol system is available to inspect against."
          : "Choose a protocol system.",
      );
    }
    const normalized = normalizeTokenInput(tokenInput);
    if (!normalized.ok) {
      errors.push(...normalized.errors);
    }
    setValidationErrors(errors);
    if (errors.length > 0 || !normalized.ok) {
      inspect.reset();
      setLastRequest(null);
      setSubmission(null);
      return;
    }
    const request: TokenInspectRequest = {
      system: effectiveSystem.trim(),
      token_b64: normalized.value.tokenB64,
    };
    setLastRequest(request);
    setSubmission({ system: request.system, normalized: normalized.value });
    inspect.mutate(request);
  };

  const handleClear = () => {
    setTokenInput("");
    setValidationErrors([]);
    setLastRequest(null);
    setSubmission(null);
    inspect.reset();
  };

  const handleRetry = useCallback(() => {
    if (lastRequest) {
      inspect.mutate(lastRequest);
    }
  }, [inspect, lastRequest]);

  const selectedProtocol = protocols.find((protocol) => protocol.name === effectiveSystem);

  return (
    <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,390px)_minmax(0,1fr)]">
      <Card className="gap-0 py-0 xl:sticky xl:top-4">
        <CardHeader className="border-b border-border/70 px-4 py-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            <ScanSearch className="size-4 text-muted-foreground" aria-hidden="true" />
            Decode a token
          </CardTitle>
          <CardDescription className="text-xs leading-relaxed">
            Sends <span className="font-mono">POST /tokens/inspect</span> with a protocol system and
            a standard base64 token. Everything below comes from the adapter&apos;s structured
            deserialization.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4 px-4 py-4">
          <form onSubmit={handleSubmit} className="space-y-4" noValidate>
            <div className="space-y-1.5">
              <label htmlFor="inspect-system-select" className="text-xs font-medium text-foreground">
                Protocol system
              </label>
              {protocolsQuery.isLoading ? (
                <LoadingState label="Loading protocol systems…" rows={1} />
              ) : protocolsQuery.error ? (
                <ErrorState
                  title="Could not load protocol systems"
                  error={protocolsQuery.error}
                  onRetry={() => {
                    void protocolsQuery.refetch();
                  }}
                />
              ) : protocols.length === 0 ? (
                <EmptyState
                  icon={ShieldQuestion}
                  title="No protocol systems registered"
                  description="The API returned no protocols, so there is no adapter to inspect against."
                />
              ) : (
                <>
                  <Select value={effectiveSystem || undefined} onValueChange={setSystem}>
                    <SelectTrigger id="inspect-system-select" className="w-full" data-testid="inspect-system-select">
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
                </>
              )}
            </div>

            <div className="space-y-1.5">
              <label htmlFor="inspect-token-input" className="text-xs font-medium text-foreground">
                Token input
              </label>
              <Textarea
                id="inspect-token-input"
                value={tokenInput}
                onChange={(event) => setTokenInput(event.target.value)}
                placeholder="Paste base64 / base64url, or a raw JSON token object"
                spellCheck={false}
                autoCapitalize="off"
                autoCorrect="off"
                rows={8}
                aria-invalid={validationErrors.length > 0}
                aria-describedby="inspect-token-hint"
                className="max-h-80 min-h-36 resize-y font-mono text-[11px] leading-relaxed"
                data-testid="inspect-token-input"
              />
              <p id="inspect-token-hint" className="text-[11px] leading-snug text-muted-foreground">
                Base64url is converted to standard base64 with padding before submission. Wrapping
                whitespace and a <span className="font-mono">data:…;base64,</span> prefix are removed.
                Raw JSON is encoded as UTF-8 bytes.
              </p>

              {preview?.ok ? (
                <div
                  className="rounded-md border border-border/70 bg-muted/20 px-2.5 py-2 text-[11px] leading-snug text-muted-foreground"
                  data-testid="token-encoding-preview"
                >
                  <p className="flex flex-wrap items-center gap-1.5">
                    Detected input:
                    <Badge variant="outline" className="font-mono text-[10px]">
                      {encodingLabel(preview.value.encoding)}
                    </Badge>
                    <span>
                      → {preview.value.tokenB64.length.toLocaleString("en-US")} base64 chars sent as{" "}
                      <span className="font-mono">token_b64</span>
                    </span>
                  </p>
                  {preview.value.notes.length > 0 ? (
                    <ul className="mt-1 list-disc space-y-0.5 pl-4">
                      {preview.value.notes.map((note) => (
                        <li key={note}>{note}</li>
                      ))}
                    </ul>
                  ) : null}
                </div>
              ) : null}
            </div>

            {validationErrors.length > 0 ? (
              <Alert
                variant="destructive"
                className="py-2"
                role="alert"
                data-testid="inspector-validation-errors"
              >
                <ShieldAlert className="size-4" aria-hidden="true" />
                <AlertTitle className="text-xs">Fix the input before inspecting</AlertTitle>
                <AlertDescription>
                  <ul className="mt-1 list-disc space-y-0.5 pl-4 text-xs">
                    {validationErrors.map((error) => (
                      <li key={error}>{error}</li>
                    ))}
                  </ul>
                </AlertDescription>
              </Alert>
            ) : null}

            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="submit"
                disabled={inspect.isPending || (protocolsLoaded && protocols.length === 0)}
                data-testid="inspect-submit"
              >
                <ScanSearch className="size-4" aria-hidden="true" />
                {inspect.isPending ? "Inspecting…" : "Inspect token"}
              </Button>
              <Button
                type="button"
                variant="outline"
                onClick={handleClear}
                disabled={inspect.isPending || (tokenInput.length === 0 && validationErrors.length === 0)}
              >
                Clear
              </Button>
            </div>
          </form>

          <div className="space-y-1.5 rounded-md border border-border/70 bg-muted/25 px-3 py-2.5 text-[11px] leading-relaxed text-muted-foreground">
            <p className="font-medium text-foreground">Where does the token come from?</p>
            <p>
              Runs, events, and decision records expose token byte counts only — never serialized
              token payloads. Paste base64 produced by an adapter&apos;s{" "}
              <span className="font-mono">serialize()</span> call (for example from a harness script
              or test).
            </p>
            <p>
              DelegBench is a simulation: keys live in memory, and nothing here is production-ready.
              Do not paste real credentials.
            </p>
          </div>
        </CardContent>
      </Card>

      <div className="min-w-0 space-y-4">
        {inspect.isPending ? (
          <Card className="px-4 py-4">
            <LoadingState label="Decoding token via POST /tokens/inspect…" rows={5} />
          </Card>
        ) : inspect.error ? (
          <ErrorState
            title={inspectionErrorTitle(inspect.error)}
            error={inspect.error}
            onRetry={lastRequest ? handleRetry : undefined}
            retryLabel="Retry inspection"
          />
        ) : inspect.data ? (
          <>
            <div
              className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-border/70 bg-muted/20 px-3 py-2 text-[11px] text-muted-foreground"
              data-testid="inspection-submission-meta"
            >
              <span>
                Inspected <span className="font-mono text-foreground">{inspect.data.system}</span>
              </span>
              {submission ? (
                <>
                  <span>
                    input detected as{" "}
                    <span className="font-mono text-foreground">
                      {encodingLabel(submission.normalized.encoding)}
                    </span>
                  </span>
                  <span>
                    POST body keys:{" "}
                    <span className="font-mono text-foreground">system, token_b64</span>
                  </span>
                </>
              ) : null}
              {submission && submission.normalized.notes.length > 0 ? (
                <span>normalization notes: {submission.normalized.notes.join(" ")}</span>
              ) : null}
            </div>
            <TokenInspectionView inspection={inspect.data} />
          </>
        ) : (
          <EmptyState
            icon={ScanSearch}
            title="No token decoded yet"
            description="Paste a base64, base64url, or raw JSON token on the left and choose its protocol system. Structured link cards, scope diffs, expiry timeline, and generic hex/JSON stay empty until the API returns an inspection."
            hint="The inspector never fabricates links or signature status: absent fields are labelled “not reported”."
          />
        )}
      </div>
    </div>
  );
}
