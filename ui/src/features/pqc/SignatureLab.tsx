import {
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  Loader2,
  MinusCircle,
  PenLine,
  ShieldAlert,
  ShieldCheck,
  XCircle,
  type LucideIcon,
} from "lucide-react";
import { useMemo, useState } from "react";

import { usePqcKeygenMutation, usePqcSignMutation } from "@/api/hooks";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { EmptyState } from "@/components/states/EmptyState";
import { ErrorState } from "@/components/states/ErrorState";
import { LoadingState } from "@/components/states/LoadingState";

import {
  isHybridSuite,
  verifySignedMessage,
  type ComponentStatus,
  type OverallStatus,
  type TamperTarget,
} from "./browserVerify";
import { textToBase64, truncateMiddle } from "./format";
import {
  DEFAULT_DOMAIN_TAG,
  type PqcKeygenResponse,
  type PqcSignResponse,
  type PqcSuiteInfo,
} from "./types";

const DEFAULT_PAYLOAD = JSON.stringify(
  {
    v: 1,
    iss: "agent:root",
    sub: "agent:researcher",
    scope: {
      resource: "repo://delegbench/docs/*",
      actions: ["read"],
    },
    not_before: 1767225600,
    exp: 1893456000,
    depth: 1,
    max_depth: 4,
    jti: "lab-demo-link-0001",
    parent_hash: null,
  },
  null,
  2,
);

const OVERALL_META: Record<
  OverallStatus,
  { label: string; icon: LucideIcon; boxClass: string; iconClass: string }
> = {
  verified: {
    label: "Verified in browser",
    icon: CheckCircle2,
    boxClass: "border-allow/60 bg-allow/10",
    iconClass: "text-allow",
  },
  failed: {
    label: "Verification failed",
    icon: XCircle,
    boxClass: "border-deny/60 bg-deny/10",
    iconClass: "text-deny",
  },
  incomplete: {
    label: "Partially verified — hybrid requires both halves",
    icon: AlertTriangle,
    boxClass: "border-warn/60 bg-warn/10",
    iconClass: "text-warn",
  },
  unavailable: {
    label: "Not verifiable in this browser bundle",
    icon: MinusCircle,
    boxClass: "border-border bg-muted/30",
    iconClass: "text-muted-foreground",
  },
};

const CHECK_META: Record<ComponentStatus, { label: string; icon: LucideIcon; className: string }> = {
  verified: { label: "Verified", icon: CheckCircle2, className: "text-allow" },
  failed: { label: "Failed", icon: XCircle, className: "text-deny" },
  unavailable: { label: "Unavailable", icon: MinusCircle, className: "text-muted-foreground" },
  skipped: { label: "Disabled", icon: ShieldAlert, className: "text-warn" },
};

function ComponentKeySummary({ response }: { response: PqcKeygenResponse }) {
  const components = response.components ?? [];
  return (
    <div
      data-testid="keygen-summary"
      className="space-y-2 rounded-md border border-border/70 bg-muted/10 p-3"
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
        <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          key_id
        </span>
        <span className="font-mono text-foreground">{response.key_id}</span>
        <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          public key
        </span>
        <span className="font-mono tabular-nums text-foreground">
          {response.public_key_bytes.toLocaleString("en-US")} B
        </span>
      </div>
      {components.length > 0 ? (
        <ul className="space-y-1.5" aria-label="Generated public key components">
          {components.map((component, index) => (
            <li
              key={`${component.algorithm}-${index}`}
              className="flex flex-wrap items-center justify-between gap-2 rounded-sm border border-border/60 bg-background/60 px-2 py-1.5"
            >
              <span className="font-mono text-[11px] text-foreground">{component.algorithm}</span>
              <span className="font-mono text-[10px] tabular-nums text-muted-foreground">
                {component.public_key_bytes.toLocaleString("en-US")} B
              </span>
              <code
                className="max-w-full break-all font-mono text-[10px] text-muted-foreground"
                title={component.public_key_b64}
              >
                {truncateMiddle(component.public_key_b64, 18, 10)}
              </code>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-[11px] text-muted-foreground">
          The API returned no per-component public keys for this suite.
        </p>
      )}
      <p className="text-[10px] leading-relaxed text-muted-foreground">
        Only public material is shown. Secret keys stay inside API process memory and are never
        returned to the browser.
      </p>
    </div>
  );
}

function SignResponseSummary({ response }: { response: PqcSignResponse }) {
  const components = response.components ?? [];
  return (
    <div
      data-testid="sign-summary"
      className="space-y-2 rounded-md border border-border/70 bg-muted/10 p-3"
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
        <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          suite
        </span>
        <span className="font-mono text-foreground">{response.suite_id}</span>
        <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          domain tag
        </span>
        <code className="font-mono text-[11px] text-foreground">{response.domain_tag}</code>
      </div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
        <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          signature bytes
        </span>
        <span className="font-mono tabular-nums text-foreground">
          {response.signature_bytes.toLocaleString("en-US")} B
        </span>
        <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          signed message
        </span>
        <code
          className="max-w-full break-all font-mono text-[10px] text-muted-foreground"
          title={response.signed_message_b64}
        >
          {truncateMiddle(response.signed_message_b64, 30, 12)}
        </code>
      </div>
      {components.length > 0 ? (
        <ul className="space-y-1.5" aria-label="Signature components">
          {components.map((component, index) => (
            <li
              key={`${component.algorithm}-${index}`}
              className="flex flex-wrap items-center justify-between gap-2 rounded-sm border border-border/60 bg-background/60 px-2 py-1.5"
            >
              <span className="font-mono text-[11px] text-foreground">{component.algorithm}</span>
              <span className="font-mono text-[10px] tabular-nums text-muted-foreground">
                {component.signature_bytes.toLocaleString("en-US")} B
              </span>
              <code
                className="max-w-full break-all font-mono text-[10px] text-muted-foreground"
                title={component.signature_b64}
              >
                {truncateMiddle(component.signature_b64, 18, 10)}
              </code>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

export interface SignatureLabProps {
  suite: PqcSuiteInfo | null;
  suitesPending?: boolean;
}

export function SignatureLab({ suite, suitesPending = false }: SignatureLabProps) {
  const keygenMutation = usePqcKeygenMutation();
  const signMutation = usePqcSignMutation();

  const [payloadText, setPayloadText] = useState(DEFAULT_PAYLOAD);
  const [domainTag, setDomainTag] = useState(DEFAULT_DOMAIN_TAG);
  const [keygenResponse, setKeygenResponse] = useState<PqcKeygenResponse | null>(null);
  const [signResponse, setSignResponse] = useState<PqcSignResponse | null>(null);
  const [tamper, setTamper] = useState<TamperTarget>("none");
  const [disablePq, setDisablePq] = useState(false);
  const [disableClassical, setDisableClassical] = useState(false);

  const suiteId = suite?.suite_id ?? null;
  const hybridDemo =
    suite?.hybrid === true ||
    suite?.suite_id === "hybrid-ed25519-mldsa65" ||
    isHybridSuite(suiteId ?? "", signResponse?.components ?? []) ||
    (keygenResponse?.components?.length ?? 0) > 1;

  const verification = useMemo(() => {
    if (!signResponse || !keygenResponse || !suiteId) {
      return null;
    }
    return verifySignedMessage({
      suiteId,
      domainTag: signResponse.domain_tag,
      signedMessageB64: signResponse.signed_message_b64,
      signatureB64: signResponse.signature_b64,
      signatureComponents: signResponse.components ?? [],
      keygenComponents: keygenResponse.components ?? [],
      publicKeyB64: keygenResponse.public_key_b64,
      toggles: { pqEnabled: !disablePq, classicalEnabled: !disableClassical },
      tamper,
    });
  }, [
    signResponse,
    keygenResponse,
    suiteId,
    disablePq,
    disableClassical,
    tamper,
  ]);

  if (suitesPending) {
    return (
      <Card className="gap-0 overflow-hidden border-border/80 py-0">
        <div className="px-4 py-5">
          <LoadingState label="Waiting for the suite registry before opening the signing demo…" rows={3} />
        </div>
      </Card>
    );
  }

  if (!suite) {
    return (
      <Card className="gap-0 overflow-hidden border-border/80 py-0">
        <div className="px-4 py-5">
          <EmptyState
            icon={KeyRound}
            title="Select a suite to open the signing demo"
            description="Pick a suite card above, then generate a keypair and sign a payload through the API before verifying in the browser."
          />
        </div>
      </Card>
    );
  }

  const generateKeypair = () => {
    if (!suite) {
      return;
    }
    signMutation.reset();
    setSignResponse(null);
    setTamper("none");
    setDisablePq(false);
    setDisableClassical(false);
    keygenMutation.mutate(
      { suite_id: suite.suite_id },
      {
        onSuccess: (response) => {
          setKeygenResponse(response);
        },
      },
    );
  };

  const signPayload = () => {
    if (!keygenResponse || !suite) {
      return;
    }
    signMutation.mutate(
      {
        key_id: keygenResponse.key_id,
        payload_b64: textToBase64(payloadText),
        domain_tag: domainTag.trim() || DEFAULT_DOMAIN_TAG,
      },
      {
        onSuccess: (response) => {
          setSignResponse(response);
          setTamper("none");
        },
      },
    );
  };

  const onPayloadChange = (value: string) => {
    setPayloadText(value);
    if (signResponse) {
      setSignResponse(null);
      setTamper("none");
    }
  };

  const onDomainTagChange = (value: string) => {
    setDomainTag(value);
    if (signResponse) {
      setSignResponse(null);
      setTamper("none");
    }
  };

  const overallMeta = verification ? OVERALL_META[verification.overall] : null;
  const OverallIcon = overallMeta?.icon;

  return (
    <Card className="gap-0 overflow-hidden border-border/80 py-0">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/70 px-4 py-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="size-4 text-muted-foreground" aria-hidden="true" />
          <h2 className="text-sm font-medium tracking-tight">In-browser signature verification</h2>
          <Badge
            variant="outline"
            className="h-5 border-vdap/40 bg-vdap/10 px-1.5 font-mono text-[10px]"
          >
            {suite.name}
          </Badge>
        </div>
        <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          POST /pqc/lab/keygen · /pqc/lab/sign · @noble/post-quantum
        </span>
      </div>

      <div className="space-y-4 px-4 py-4">
        <Alert className="border-border/80 bg-muted/20">
          <ShieldAlert className="size-4 text-warn" aria-hidden="true" />
          <AlertTitle>Simulation only — lab keys live in API memory</AlertTitle>
          <AlertDescription>
            Keypairs are generated per request in the API process, held in memory for this lab
            session only, and never persisted. Secret keys are never returned to the browser.
            Verification below runs on the returned public key, signed message and signature — it is
            not production cryptography.
          </AlertDescription>
        </Alert>

        {!suite.available ? (
          <Alert variant="destructive">
            <AlertTriangle className="size-4" aria-hidden="true" />
            <AlertTitle>Suite marked unavailable</AlertTitle>
            <AlertDescription>
              The registry reports {suite.name} is not available on the active backend. Key
              generation is disabled.
            </AlertDescription>
          </Alert>
        ) : null}

        <div className="grid gap-4 lg:grid-cols-2">
          <section aria-labelledby="lab-keygen-heading" className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h3
                id="lab-keygen-heading"
                className="font-mono text-[11px] uppercase tracking-wider text-foreground/90"
              >
                1 · Generate keypair
              </h3>
              <Button
                type="button"
                size="sm"
                variant={keygenResponse ? "outline" : "default"}
                onClick={generateKeypair}
                disabled={keygenMutation.isPending || !suite.available}
              >
                {keygenMutation.isPending ? (
                  <Loader2
                    className="size-3.5 animate-spin motion-reduce:animate-none"
                    aria-hidden="true"
                  />
                ) : (
                  <KeyRound className="size-3.5" aria-hidden="true" />
                )}
                {keygenMutation.isPending
                  ? "Generating…"
                  : keygenResponse
                    ? "Regenerate keypair"
                    : "Generate keypair"}
              </Button>
            </div>
            <p className="text-[11px] leading-relaxed text-muted-foreground">
              Calls POST /pqc/lab/keygen for suite{" "}
              <code className="font-mono text-foreground">{suite.suite_id}</code> and returns the
              public key and per-component public keys only.
            </p>
            {keygenMutation.isPending ? (
              <LoadingState label="Generating keypair via POST /pqc/lab/keygen…" rows={2} />
            ) : keygenMutation.isError ? (
              <ErrorState
                title="Key generation failed"
                error={keygenMutation.error}
                onRetry={generateKeypair}
                retryLabel="Retry keygen"
              />
            ) : keygenResponse ? (
              <ComponentKeySummary response={keygenResponse} />
            ) : (
              <p className="rounded-md border border-dashed border-border/70 px-3 py-2 text-[11px] text-muted-foreground">
                No keypair yet. Generate one to enable signing.
              </p>
            )}
          </section>

          <section aria-labelledby="lab-sign-heading" className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h3
                id="lab-sign-heading"
                className="font-mono text-[11px] uppercase tracking-wider text-foreground/90"
              >
                2 · Sign payload
              </h3>
              <Button
                type="button"
                size="sm"
                variant={signResponse ? "outline" : "default"}
                onClick={signPayload}
                disabled={
                  !keygenResponse ||
                  keygenMutation.isPending ||
                  signMutation.isPending ||
                  !suite.available
                }
              >
                {signMutation.isPending ? (
                  <Loader2
                    className="size-3.5 animate-spin motion-reduce:animate-none"
                    aria-hidden="true"
                  />
                ) : (
                  <PenLine className="size-3.5" aria-hidden="true" />
                )}
                {signMutation.isPending ? "Signing…" : signResponse ? "Sign again" : "Sign payload"}
              </Button>
            </div>
            <div className="space-y-1">
              <label
                htmlFor="pqc-lab-payload"
                className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
              >
                payload (UTF-8, signed as domain_tag ‖ suite_id ‖ payload)
              </label>
              <Textarea
                id="pqc-lab-payload"
                value={payloadText}
                onChange={(event) => onPayloadChange(event.target.value)}
                rows={6}
                spellCheck={false}
                className="max-h-52 min-h-32 font-mono text-[11px] leading-relaxed"
              />
            </div>
            <div className="space-y-1">
              <label
                htmlFor="pqc-lab-domain-tag"
                className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
              >
                domain tag (FIPS 204 context)
              </label>
              <Input
                id="pqc-lab-domain-tag"
                value={domainTag}
                onChange={(event) => onDomainTagChange(event.target.value)}
                spellCheck={false}
                className="h-8 font-mono text-xs"
              />
            </div>
            {signMutation.isPending ? (
              <LoadingState label="Signing payload via POST /pqc/lab/sign…" rows={2} />
            ) : signMutation.isError ? (
              <ErrorState
                title="Signing failed"
                error={signMutation.error}
                onRetry={signPayload}
                retryLabel="Retry signing"
              />
            ) : signResponse ? (
              <SignResponseSummary response={signResponse} />
            ) : (
              <p className="rounded-md border border-dashed border-border/70 px-3 py-2 text-[11px] text-muted-foreground">
                {keygenResponse
                  ? "Keypair ready. Sign the payload to run in-browser verification."
                  : "Generate a keypair first; the API key_id is required to sign."}
              </p>
            )}
          </section>
        </div>

        <section aria-labelledby="lab-verify-heading" className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3
              id="lab-verify-heading"
              className="font-mono text-[11px] uppercase tracking-wider text-foreground/90"
            >
              3 · Verify in browser · tamper &amp; hybrid downgrade controls
            </h3>
            {verification ? (
              <div className="flex flex-wrap items-center gap-2">
                <span
                  id="pqc-tamper-label"
                  className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
                >
                  tamper control
                </span>
                <ToggleGroup
                  type="single"
                  value={tamper}
                  onValueChange={(value) => {
                    if (value === "none" || value === "message" || value === "signature") {
                      setTamper(value);
                    }
                  }}
                  aria-labelledby="pqc-tamper-label"
                  variant="outline"
                  size="sm"
                >
                  <ToggleGroupItem
                    value="none"
                    data-testid="tamper-none"
                    className="px-2 text-[11px]"
                  >
                    No tamper
                  </ToggleGroupItem>
                  <ToggleGroupItem
                    value="message"
                    data-testid="tamper-message"
                    className="px-2 text-[11px]"
                  >
                    Flip message byte
                  </ToggleGroupItem>
                  <ToggleGroupItem
                    value="signature"
                    data-testid="tamper-signature"
                    className="px-2 text-[11px]"
                  >
                    Flip signature byte
                  </ToggleGroupItem>
                </ToggleGroup>
              </div>
            ) : null}
          </div>

          {hybridDemo ? (
            <div className="space-y-2 rounded-md border border-border/70 bg-muted/10 p-3">
              <p className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                hybrid downgrade demonstration
              </p>
              <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
                <div className="flex items-center gap-2">
                  <Switch
                    id="disable-pq-half"
                    data-testid="toggle-disable-pq"
                    aria-label="Disable PQ half"
                    checked={disablePq}
                    onCheckedChange={setDisablePq}
                    disabled={!signResponse}
                  />
                  <label htmlFor="disable-pq-half" className="text-xs text-foreground">
                    Disable PQ half
                  </label>
                </div>
                <div className="flex items-center gap-2">
                  <Switch
                    id="disable-classical-half"
                    data-testid="toggle-disable-classical"
                    aria-label="Disable classical half"
                    checked={disableClassical}
                    onCheckedChange={setDisableClassical}
                    disabled={!signResponse}
                  />
                  <label htmlFor="disable-classical-half" className="text-xs text-foreground">
                    Disable classical half
                  </label>
                </div>
              </div>
              <p className="text-[11px] leading-relaxed text-muted-foreground">
                Verification-side demonstration — the signed blob is not re-issued. A hybrid
                signature is accepted only when both component signatures verify, so switching
                either half off mirrors a verifier that would accept a single component and must
                fail (downgrade rejection). The browser bundle can verify the ML-DSA-65 half; the
                Ed25519 half is reported as unavailable because no Ed25519 verifier is exported by
                the installed @noble/post-quantum and @noble/curves is not installed — DelegBench
                does not hand-roll cryptography. With both halves enabled the result is therefore
                “partially verified”, never a fake full pass.
              </p>
            </div>
          ) : null}

          {!signResponse || !verification || !overallMeta || !OverallIcon ? (
            <p className="rounded-md border border-dashed border-border/70 px-3 py-3 text-[11px] text-muted-foreground">
              Sign a payload to verify the returned signed message and signature components in this
              browser. Verification uses @noble/post-quantum only; no server round trip is made.
            </p>
          ) : (
            <div className="space-y-3">
              <div
                role="status"
                aria-live="polite"
                data-testid="browser-verify-result"
                data-status={verification.overall}
                className={`flex items-start gap-3 rounded-md border px-3 py-3 ${overallMeta.boxClass}`}
              >
                <OverallIcon className={`mt-0.5 size-4 shrink-0 ${overallMeta.iconClass}`} aria-hidden="true" />
                <div className="min-w-0 space-y-1">
                  <p className="text-sm font-medium text-foreground">{overallMeta.label}</p>
                  <p className="text-xs leading-relaxed text-foreground/90">
                    {verification.summary}
                  </p>
                  {verification.tampered ? (
                    <p className="font-mono text-[10px] text-muted-foreground">
                      tampered target={verification.tampered.target} offset=
                      {verification.tampered.offset} (flipped 1 byte)
                    </p>
                  ) : null}
                  {!verification.structureOk ? (
                    <p
                      data-testid="verify-structure"
                      className="font-mono text-[10px] leading-relaxed text-deny"
                    >
                      hybrid/structure check: {verification.structureDetail}
                    </p>
                  ) : null}
                </div>
              </div>

              <ul className="space-y-1.5" aria-label="Browser verification component checks">
                {verification.checks.map((check, index) => {
                  const meta = CHECK_META[check.status];
                  const CheckIcon = meta.icon;
                  return (
                    <li
                      key={`${check.algorithm}-${index}`}
                      data-testid={`verify-check-${check.half}-${index}`}
                      data-status={check.status}
                      className="flex flex-wrap items-start justify-between gap-2 rounded-md border border-border/70 bg-card px-3 py-2"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-[11px] text-foreground">
                            {check.algorithm}
                          </span>
                          <Badge
                            variant="outline"
                            className="h-4 border-border px-1 font-mono text-[9px] uppercase"
                          >
                            {check.half === "pq" ? "PQ half" : "classical half"}
                          </Badge>
                        </div>
                        <p className="text-[11px] leading-relaxed text-muted-foreground">
                          {check.detail}
                        </p>
                      </div>
                      <span
                        className={`inline-flex shrink-0 items-center gap-1 font-mono text-[10px] uppercase tracking-wider ${meta.className}`}
                      >
                        <CheckIcon className="size-3.5" aria-hidden="true" />
                        {meta.label}
                      </span>
                    </li>
                  );
                })}
              </ul>

              <p className="text-[10px] leading-relaxed text-muted-foreground">
                Browser verifier: @noble/post-quantum (ML-DSA-44/65/87, SLH-DSA-SHA2-128s) using
                the returned domain tag as the FIPS 204/205 context. Ed25519 verification is not
                available in this bundle. Results reflect only the controls above.
              </p>
            </div>
          )}
        </section>
      </div>
    </Card>
  );
}
