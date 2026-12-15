import { LockKeyhole, Loader2, PackageCheck } from "lucide-react";
import { useState } from "react";

import { usePqcKemSealMutation } from "@/api/hooks";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { EmptyState } from "@/components/states/EmptyState";
import { ErrorState } from "@/components/states/ErrorState";
import { LoadingState } from "@/components/states/LoadingState";

import {
  buildKemBreakdown,
  formatBytes,
  textToBase64,
  truncateMiddle,
} from "./format";
import type { KemSealResponse } from "./types";

const DEFAULT_PLAINTEXT = JSON.stringify(
  {
    delegation: {
      iss: "agent:root",
      sub: "agent:worker",
      scope: "repo://delegbench/*",
      actions: ["read"],
    },
  },
  null,
  2,
);

const DEFAULT_AAD = "DELEGBENCH/v1/kem-envelope";

function SealedEnvelopeView({ response }: { response: KemSealResponse }) {
  const breakdown = buildKemBreakdown(response);
  const total = response.blob_bytes;
  const components = response.components ?? [];
  const totalLabel = formatBytes(total);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <PackageCheck className="size-4 text-muted-foreground" aria-hidden="true" />
          <span className="font-mono text-[11px] text-foreground">{totalLabel} sealed blob</span>
          <span className="font-mono text-[10px] text-muted-foreground">
            {truncateMiddle(response.blob_b64, 22, 10)}
          </span>
        </div>
        <div className="flex flex-wrap gap-1">
          {components.map((component) => (
            <Badge
              key={component}
              variant="outline"
              className="h-5 border-border px-1.5 font-mono text-[10px]"
            >
              {component}
            </Badge>
          ))}
        </div>
      </div>

      <div
        role="img"
        aria-label={`Sealed envelope byte breakdown, total ${totalLabel}`}
        className="flex h-3 w-full overflow-hidden rounded-sm border border-border/70 bg-muted"
      >
        {breakdown.rows.map((row) => {
          const percent = total > 0 ? Math.min(100, (row.bytes / total) * 100) : 0;
          return (
            <div
              key={row.key}
              style={{ width: `${percent}%`, backgroundColor: row.color }}
              title={`${row.label}: ${formatBytes(row.bytes)}`}
            />
          );
        })}
      </div>

      <div className="overflow-x-auto rounded-md border border-border/70">
        <Table>
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead className="h-8 text-[10px] uppercase tracking-wider">Section</TableHead>
              <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                bytes
              </TableHead>
              <TableHead className="h-8 text-right text-[10px] uppercase tracking-wider">
                share of blob
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {breakdown.rows.map((row) => (
              <TableRow key={row.key} data-testid={`kem-row-${row.key}`}>
                <TableCell className="py-2">
                  <span className="inline-flex items-center gap-2 text-[11px] text-foreground">
                    <span
                      className="inline-block size-2.5 rounded-[2px]"
                      style={{ backgroundColor: row.color }}
                      aria-hidden="true"
                    />
                    {row.label}
                  </span>
                </TableCell>
                <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums">
                  {formatBytes(row.bytes)}
                </TableCell>
                <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums text-muted-foreground">
                  {total > 0 ? `${((row.bytes / total) * 100).toFixed(1)}%` : "—"}
                </TableCell>
              </TableRow>
            ))}
            <TableRow className="hover:bg-transparent" data-testid="kem-row-total">
              <TableCell className="py-2 text-[11px] font-medium text-foreground">
                Sealed blob total (blob_bytes)
              </TableCell>
              <TableCell className="py-2 text-right font-mono text-[11px] font-medium tabular-nums">
                {formatBytes(total)}
              </TableCell>
              <TableCell className="py-2 text-right font-mono text-[11px] tabular-nums text-muted-foreground">
                100.0%
              </TableCell>
            </TableRow>
          </TableBody>
        </Table>
      </div>

      <p className="text-[11px] leading-relaxed text-muted-foreground">
        Byte counts are read directly from the seal response:{" "}
        <code className="font-mono">x25519_share_bytes</code> ={" "}
        {response.x25519_share_bytes.toLocaleString("en-US")} B,{" "}
        <code className="font-mono">mlkem_ciphertext_bytes</code> ={" "}
        {response.mlkem_ciphertext_bytes.toLocaleString("en-US")} B,{" "}
        <code className="font-mono">aead_ciphertext_bytes</code> ={" "}
        {response.aead_ciphertext_bytes.toLocaleString("en-US")} B. The envelope magic, per-component
        length prefixes and AEAD nonce are not reported separately by the API; their combined
        remainder inside <code className="font-mono">blob_bytes</code> is shown as overhead.
      </p>

      <details className="rounded-md border border-border/70">
        <summary className="cursor-pointer px-3 py-2 text-xs text-muted-foreground hover:text-foreground">
          Show sealed blob (base64)
        </summary>
        <pre className="max-h-40 overflow-auto border-t border-border/70 px-3 py-2 font-mono text-[10px] leading-relaxed break-all whitespace-pre-wrap text-muted-foreground">
          {response.blob_b64}
        </pre>
      </details>
    </div>
  );
}

export function KemLab() {
  const sealMutation = usePqcKemSealMutation();
  const [plaintext, setPlaintext] = useState(DEFAULT_PLAINTEXT);
  const [aad, setAad] = useState(DEFAULT_AAD);

  const sealEnvelope = () => {
    sealMutation.mutate({
      plaintext_b64: textToBase64(plaintext),
      aad_b64: aad.length > 0 ? textToBase64(aad) : null,
    });
  };

  return (
    <Card className="gap-0 overflow-hidden border-border/80 py-0">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/70 px-4 py-3">
        <div className="flex items-center gap-2">
          <LockKeyhole className="size-4 text-muted-foreground" aria-hidden="true" />
          <h2 className="text-sm font-medium tracking-tight">Hybrid KEM sealed envelope</h2>
          <Badge variant="outline" className="h-5 border-border px-1.5 font-mono text-[10px]">
            X25519 + ML-KEM-768 + AES-256-GCM
          </Badge>
        </div>
        <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          POST /pqc/lab/kem/seal
        </span>
      </div>

      <div className="space-y-4 px-4 py-4">
        <p className="text-[11px] leading-relaxed text-muted-foreground">
          The API generates an in-memory hybrid X25519 + ML-KEM-768 gateway keypair per call, derives
          an AES-256-GCM key with HKDF-SHA256 over both shared secrets and a transcript hash, and
          seals the plaintext with the supplied AAD. Only the sealed blob and its byte breakdown come
          back; keys live in memory and the UI never decrypts the envelope.
        </p>

        <div className="grid gap-3 lg:grid-cols-2">
          <div className="space-y-1">
            <label
              htmlFor="pqc-kem-plaintext"
              className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
            >
              plaintext (UTF-8, base64-encoded in the browser)
            </label>
            <Textarea
              id="pqc-kem-plaintext"
              value={plaintext}
              onChange={(event) => setPlaintext(event.target.value)}
              rows={5}
              spellCheck={false}
              className="max-h-48 min-h-28 font-mono text-[11px] leading-relaxed"
            />
          </div>
          <div className="space-y-3">
            <div className="space-y-1">
              <label
                htmlFor="pqc-kem-aad"
                className="block font-mono text-[10px] uppercase tracking-wider text-muted-foreground"
              >
                associated data / AAD (optional, not encrypted but authenticated)
              </label>
              <Input
                id="pqc-kem-aad"
                value={aad}
                onChange={(event) => setAad(event.target.value)}
                spellCheck={false}
                className="h-8 font-mono text-xs"
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="sm"
                onClick={sealEnvelope}
                disabled={sealMutation.isPending}
              >
                {sealMutation.isPending ? (
                  <Loader2
                    className="size-3.5 animate-spin motion-reduce:animate-none"
                    aria-hidden="true"
                  />
                ) : (
                  <LockKeyhole className="size-3.5" aria-hidden="true" />
                )}
                {sealMutation.isPending ? "Sealing…" : sealMutation.data ? "Seal again" : "Seal envelope"}
              </Button>
              <span className="font-mono text-[10px] text-muted-foreground">
                envelope is simulated transport, not a production protocol
              </span>
            </div>
          </div>
        </div>

        <div>
          {sealMutation.isPending ? (
            <LoadingState label="Sealing envelope via POST /pqc/lab/kem/seal…" rows={3} />
          ) : sealMutation.isError ? (
            <ErrorState
              title="KEM seal failed"
              error={sealMutation.error}
              message="POST /pqc/lab/kem/seal did not return a sealed envelope. Check the API backend (ML-KEM-768 must be available) and retry."
              onRetry={sealEnvelope}
              retryLabel="Retry seal"
            />
          ) : sealMutation.data ? (
            <SealedEnvelopeView response={sealMutation.data} />
          ) : (
            <EmptyState
              icon={LockKeyhole}
              title="No sealed envelope yet"
              description="Seal a test plaintext to inspect the real byte breakdown returned by POST /pqc/lab/kem/seal. The envelope is never opened or fabricated in the browser."
              action={
                <Button type="button" size="sm" variant="outline" onClick={sealEnvelope}>
                  <LockKeyhole className="size-3.5" aria-hidden="true" />
                  Seal test envelope
                </Button>
              }
            />
          )}
        </div>
      </div>
    </Card>
  );
}
