import { AlertTriangle, Braces, CheckCircle2, FileDiff, XCircle } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { cn } from "@/lib/utils";

import {
  MAX_BYTE_DIFF_SCAN,
  MAX_VISUAL_DIFF_BYTES,
  describeTokenSizeDelta,
  diffByteSegments,
  diffTokenMaterial,
  type ByteDiffSegment,
  type JsonFieldChange,
} from "../token-diff";
import type { JsonValue } from "../replay-attempt";

export interface TokenDiffViewProps {
  originalTokenB64: string;
  mutatedTokenB64: string;
  title?: string;
  description?: string;
  className?: string;
}

const BYTES_PER_ROW = 16;
const MAX_LISTED_OFFSETS = 24;

function hexOffset(offset: number): string {
  return `0x${offset.toString(16).padStart(4, "0")}`;
}

function formatJsonValue(value: JsonValue | undefined): string {
  if (value === undefined) {
    return "—";
  }
  const text = JSON.stringify(value);
  if (text === undefined) {
    return String(value);
  }
  return text.length > 140 ? `${text.slice(0, 140)}…` : text;
}

function chunkSegments(segments: readonly ByteDiffSegment[]): ByteDiffSegment[][] {
  const rows: ByteDiffSegment[][] = [];
  for (let index = 0; index < segments.length; index += BYTES_PER_ROW) {
    rows.push(segments.slice(index, index + BYTES_PER_ROW));
  }
  return rows;
}

interface HexPanelProps {
  label: string;
  side: "original" | "mutated";
  rows: ByteDiffSegment[][];
  byteCount: number | null;
  decoded: boolean;
}

function HexPanel({ label, side, rows, byteCount, decoded }: HexPanelProps) {
  return (
    <div className="min-w-0 space-y-1.5" data-testid={`token-diff-panel-${side}`}>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h4 className="text-xs font-medium text-foreground">{label}</h4>
        <span className="font-mono text-[11px] text-muted-foreground">
          {decoded
            ? byteCount === null
              ? "decoded"
              : `${byteCount.toLocaleString("en-US")} B`
            : "not valid base64"}
        </span>
      </div>
      {!decoded || rows.length === 0 ? (
        <p className="rounded-md border border-dashed border-border px-3 py-4 text-xs text-muted-foreground">
          No decodable bytes to display.
        </p>
      ) : (
        <div className="overflow-x-auto rounded-md border border-border/70 bg-muted/15">
          <table className="w-full border-collapse font-mono text-[11px] tabular-nums">
            <caption className="sr-only">
              {label} hex bytes; changed bytes are underlined and marked with an asterisk
            </caption>
            <tbody>
              {rows.map((row) => (
                <tr key={`${side}-${row[0]?.offset ?? 0}`} className="border-b border-border/40 last:border-b-0">
                  <th
                    scope="row"
                    className="px-2 py-1 text-left align-top font-normal text-muted-foreground"
                  >
                    {hexOffset(row[0]?.offset ?? 0)}
                  </th>
                  <td className="px-2 py-1 align-top">
                    <div className="flex flex-wrap gap-x-1 gap-y-0.5">
                      {row.map((segment) => {
                        const value = side === "original" ? segment.original : segment.mutated;
                        return (
                          <span
                            key={segment.offset}
                            data-offset={segment.offset}
                            data-changed={segment.changed ? "true" : "false"}
                            title={
                              segment.changed
                                ? `offset ${hexOffset(segment.offset)} changed`
                                : `offset ${hexOffset(segment.offset)}`
                            }
                            aria-label={
                              segment.changed
                                ? `offset ${hexOffset(segment.offset)} changed, value ${value ?? "missing"}`
                                : undefined
                            }
                            className={cn(
                              "inline-block min-w-5 rounded-[2px] px-0.5 text-center",
                              value === null && "text-muted-foreground",
                              segment.changed
                                ? "bg-deny/15 font-semibold text-deny underline decoration-2 underline-offset-2"
                                : "text-foreground",
                            )}
                          >
                            {value ?? "--"}
                            {segment.changed ? (
                              <span aria-hidden="true" className="ml-0.5 text-[8px] align-super">
                                *
                              </span>
                            ) : null}
                          </span>
                        );
                      })}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function ChangeBadge({ change }: { change: JsonFieldChange["change"] }) {
  const label = change === "added" ? "added" : change === "removed" ? "removed" : "changed";
  const className =
    change === "added"
      ? "border-allow/50 bg-allow/10 text-foreground"
      : change === "removed"
        ? "border-deny/50 bg-deny/10 text-foreground"
        : "border-warn/50 bg-warn/10 text-foreground";
  return (
    <Badge variant="outline" className={cn("font-mono text-[10px]", className)}>
      {label}
    </Badge>
  );
}

export function TokenDiffView({
  originalTokenB64,
  mutatedTokenB64,
  title = "Token material diff",
  description = "Byte-level and JSON comparison of the replayed attempt's captured original token and its mutated token. All values are computed in the browser from the attempt payload.",
  className,
}: TokenDiffViewProps) {
  const material = diffTokenMaterial(originalTokenB64, mutatedTokenB64);
  const byteView = diffByteSegments(originalTokenB64, mutatedTokenB64);
  const rows = byteView ? chunkSegments(byteView.segments) : [];
  const changedOffsets = byteView
    ? byteView.segments.filter((segment) => segment.changed).map((segment) => segment.offset)
    : [];
  const listedOffsets = changedOffsets.slice(0, MAX_LISTED_OFFSETS);
  const hasByteDiff = material.originalDecoded && material.mutatedDecoded;

  return (
    <Card className={cn("gap-0 py-0", className)} data-testid="token-diff-view">
      <CardHeader className="border-b border-border/70 px-4 py-3">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileDiff className="size-4 text-muted-foreground" aria-hidden="true" />
          {title}
        </CardTitle>
        <CardDescription className="text-xs leading-relaxed">{description}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 px-4 py-4">
        <dl className="grid gap-2 text-xs sm:grid-cols-3">
          <div className="rounded-md border border-border/70 bg-muted/20 px-3 py-2">
            <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
              Size delta
            </dt>
            <dd className="mt-0.5 font-mono text-foreground">{describeTokenSizeDelta(material)}</dd>
          </div>
          <div className="rounded-md border border-border/70 bg-muted/20 px-3 py-2">
            <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
              Changed bytes in scanned prefix
            </dt>
            <dd className="mt-0.5 font-mono text-foreground">
              {material.changedBytes === null
                ? "unavailable"
                : material.changedBytes.toLocaleString("en-US")}
            </dd>
          </div>
          <div className="rounded-md border border-border/70 bg-muted/20 px-3 py-2">
            <dt className="font-mono text-[10px] tracking-wide text-muted-foreground uppercase">
              Verdict
            </dt>
            <dd className="mt-0.5 flex items-start gap-1.5 text-foreground">
              {material.identical === true ? (
                <>
                  <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-allow" aria-hidden="true" />
                  <span>No byte differences detected</span>
                </>
              ) : material.identical === false ? (
                <>
                  <XCircle className="mt-0.5 size-3.5 shrink-0 text-deny" aria-hidden="true" />
                  <span>Token material differs</span>
                </>
              ) : (
                <>
                  <AlertTriangle
                    className="mt-0.5 size-3.5 shrink-0 text-warn"
                    aria-hidden="true"
                  />
                  <span>
                    {hasByteDiff
                      ? "Undetermined within scanned prefix"
                      : "Not comparable (decode failed)"}
                  </span>
                </>
              )}
            </dd>
          </div>
        </dl>

        {material.byteScanTruncated ? (
          <p className="text-[11px] leading-snug text-muted-foreground">
            The shared prefix exceeds {MAX_BYTE_DIFF_SCAN.toLocaleString("en-US")} bytes; the
            changed-byte count only covers that scanned prefix.
          </p>
        ) : null}

        {!hasByteDiff ? (
          <div className="flex items-start gap-2 rounded-md border border-warn/50 bg-warn/5 px-3 py-2.5 text-xs">
            <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warn" aria-hidden="true" />
            <p className="leading-relaxed text-foreground">
              Byte and JSON diffs are unavailable because{" "}
              {!material.originalDecoded && !material.mutatedDecoded
                ? "neither token decodes as base64"
                : !material.originalDecoded
                  ? "the original token does not decode as base64"
                  : "the mutated token does not decode as base64"}
              . Sizes are reported only where the side decoded.
            </p>
          </div>
        ) : (
          <>
            <div className="flex flex-wrap items-start gap-x-4 gap-y-1.5 rounded-md border border-border/70 bg-muted/20 px-3 py-2 text-[11px]">
              <span className="inline-flex items-center gap-1.5 text-foreground">
                <span
                  aria-hidden="true"
                  className="inline-block rounded-[2px] bg-deny/15 px-1 font-mono font-semibold text-deny underline decoration-2 underline-offset-2"
                >
                  ff*
                </span>
                <span>changed byte (also underlined and marked with *)</span>
              </span>
              <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                <span aria-hidden="true" className="font-mono">
                  --
                </span>
                <span>byte missing on this side</span>
              </span>
              {changedOffsets.length > 0 ? (
                <span className="text-muted-foreground">
                  Changed offsets:{" "}
                  <span className="font-mono text-foreground">
                    {listedOffsets.map(hexOffset).join(", ")}
                    {changedOffsets.length > listedOffsets.length
                      ? ` +${changedOffsets.length - listedOffsets.length} more`
                      : ""}
                  </span>
                </span>
              ) : (
                <span className="text-muted-foreground">No changed offsets detected.</span>
              )}
            </div>

            <div className="grid gap-4 lg:grid-cols-2">
              <HexPanel
                label="Original token"
                side="original"
                rows={rows}
                byteCount={material.originalBytes}
                decoded={material.originalDecoded}
              />
              <HexPanel
                label="Mutated token"
                side="mutated"
                rows={rows}
                byteCount={material.mutatedBytes}
                decoded={material.mutatedDecoded}
              />
            </div>

            {byteView && byteView.truncated ? (
              <p className="text-[11px] leading-snug text-muted-foreground">
                Hex view shows the first {byteView.segments.length.toLocaleString("en-US")} of{" "}
                {byteView.totalBytes.toLocaleString("en-US")} bytes (cap{" "}
                {MAX_VISUAL_DIFF_BYTES.toLocaleString("en-US")}). The summary counts above still
                reflect the longer comparison.
              </p>
            ) : null}
          </>
        )}

        <section aria-labelledby="token-json-diff-heading" className="space-y-2">
          <h4
            id="token-json-diff-heading"
            className="flex items-center gap-1.5 text-xs font-medium text-foreground"
          >
            <Braces className="size-3.5 text-muted-foreground" aria-hidden="true" />
            JSON field diff
          </h4>
          {!material.jsonAvailable ? (
            <p className="rounded-md border border-dashed border-border px-3 py-3 text-xs text-muted-foreground">
              {hasByteDiff
                ? "Both tokens decoded as bytes, but at least one is not UTF-8 JSON. Only the hex diff is available."
                : "JSON diff requires both tokens to decode as base64."}
            </p>
          ) : material.jsonChanges.length === 0 ? (
            <p className="flex items-start gap-1.5 rounded-md border border-border/70 bg-muted/20 px-3 py-2.5 text-xs text-foreground">
              <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-allow" aria-hidden="true" />
              Both tokens decode as JSON with identical values.
            </p>
          ) : (
            <>
              <div className="overflow-x-auto rounded-md border border-border/70">
                <Table className="text-xs">
                  <TableHeader>
                    <TableRow>
                      <TableHead className="h-8">Field path</TableHead>
                      <TableHead className="h-8">Change</TableHead>
                      <TableHead className="h-8">Original</TableHead>
                      <TableHead className="h-8">Mutated</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {material.jsonChanges.map((change) => (
                      <TableRow key={`${change.path}-${change.change}`}>
                        <TableCell className="font-mono break-all">{change.path}</TableCell>
                        <TableCell>
                          <ChangeBadge change={change.change} />
                        </TableCell>
                        <TableCell className="max-w-[280px] font-mono break-all text-muted-foreground">
                          {formatJsonValue(change.original)}
                        </TableCell>
                        <TableCell className="max-w-[280px] font-mono break-all text-foreground">
                          {formatJsonValue(change.mutated)}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              {material.jsonTruncated ? (
                <p className="text-[11px] text-muted-foreground">
                  JSON diff truncated; not all changed fields are listed.
                </p>
              ) : null}
            </>
          )}
        </section>
      </CardContent>
    </Card>
  );
}
