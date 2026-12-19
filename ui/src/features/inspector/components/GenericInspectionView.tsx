import { useRef, useState } from "react";
import { Check, Copy, FileCode2, FileJson } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { EmptyState } from "@/components/states/EmptyState";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

import {
  copyTextToClipboard,
  formatHexLines,
  prettyPrintJson,
} from "../format";
import type { InspectionResult } from "../types";

export interface GenericInspectionViewProps {
  inspection: InspectionResult;
}

type CopyState = { kind: "idle" } | { kind: "copied"; label: string } | { kind: "failed"; label: string };

export function GenericInspectionView({ inspection }: GenericInspectionViewProps) {
  const [copyState, setCopyState] = useState<CopyState>({ kind: "idle" });
  const timerRef = useRef<number | null>(null);

  const hex = inspection.generic_hex && inspection.generic_hex.trim().length > 0
    ? inspection.generic_hex
    : null;
  const json =
    inspection.generic_json !== null && inspection.generic_json !== undefined
      ? inspection.generic_json
      : null;
  const hexLines = hex ? formatHexLines(hex) : [];
  const jsonText = json !== null ? prettyPrintJson(json) : null;

  if (!hex && json === null) {
    return (
      <Card className="gap-0 py-0" data-testid="generic-inspection-view">
        <CardHeader className="border-b border-border/70 px-4 py-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            <FileCode2 className="size-4 text-muted-foreground" aria-hidden="true" />
            Generic view
          </CardTitle>
          <CardDescription className="text-xs leading-relaxed">
            Raw token material returned by the backend when structured link decoding is not
            available.
          </CardDescription>
        </CardHeader>
        <CardContent className="px-4 py-4">
          <EmptyState
            icon={FileCode2}
            title="No generic view returned"
            description="POST /tokens/inspect did not include generic_hex or generic_json for this token."
          />
        </CardContent>
      </Card>
    );
  }

  const handleCopy = async (label: string, value: string) => {
    const ok = await copyTextToClipboard(value);
    setCopyState(
      ok ? { kind: "copied", label } : { kind: "failed", label },
    );
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }
    timerRef.current = window.setTimeout(() => setCopyState({ kind: "idle" }), 2500);
  };

  const defaultValue = hex ? "hex" : "json";

  return (
    <Card className="gap-0 py-0" data-testid="generic-inspection-view">
      <CardHeader className="border-b border-border/70 px-4 py-3">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileCode2 className="size-4 text-muted-foreground" aria-hidden="true" />
          Generic view
        </CardTitle>
        <CardDescription className="text-xs leading-relaxed">
          Raw material returned verbatim by <span className="font-mono">POST /tokens/inspect</span>.
          This view does not infer protocol fields.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 px-4 py-4">
        <Tabs defaultValue={defaultValue}>
          <TabsList>
            <TabsTrigger value="hex" disabled={!hex}>
              <FileCode2 className="size-3.5" aria-hidden="true" />
              Generic hex
            </TabsTrigger>
            <TabsTrigger value="json" disabled={json === null}>
              <FileJson className="size-3.5" aria-hidden="true" />
              Generic JSON
            </TabsTrigger>
          </TabsList>

          <TabsContent value="hex" className="space-y-2">
            {hex ? (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-[11px] text-muted-foreground">
                    {hexLines.length} line{hexLines.length === 1 ? "" : "s"} · 16 bytes per line ·
                    offset in hex
                  </p>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 text-[11px]"
                    onClick={() => {
                      void handleCopy("Hex", hex);
                    }}
                  >
                    {copyState.kind === "copied" && copyState.label === "Hex" ? (
                      <Check className="size-3" aria-hidden="true" />
                    ) : (
                      <Copy className="size-3" aria-hidden="true" />
                    )}
                    Copy hex
                  </Button>
                </div>
                <pre
                  className="max-h-80 overflow-auto rounded-md border border-border/70 bg-muted/20 p-3 font-mono text-[11px] leading-relaxed text-foreground"
                  data-testid="generic-hex"
                >
                  {hexLines.length > 0 ? hexLines.join("\n") : hex}
                </pre>
              </>
            ) : (
              <p className="text-xs text-muted-foreground">No generic hex was returned.</p>
            )}
          </TabsContent>

          <TabsContent value="json" className="space-y-2">
            {jsonText !== null ? (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-[11px] text-muted-foreground">
                    Pretty-printed from <span className="font-mono">generic_json</span>.
                  </p>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 text-[11px]"
                    onClick={() => {
                      void handleCopy("JSON", jsonText);
                    }}
                  >
                    {copyState.kind === "copied" && copyState.label === "JSON" ? (
                      <Check className="size-3" aria-hidden="true" />
                    ) : (
                      <Copy className="size-3" aria-hidden="true" />
                    )}
                    Copy JSON
                  </Button>
                </div>
                <pre
                  className="max-h-80 overflow-auto rounded-md border border-border/70 bg-muted/20 p-3 font-mono text-[11px] leading-relaxed text-foreground"
                  data-testid="generic-json"
                >
                  {jsonText}
                </pre>
              </>
            ) : (
              <p className="text-xs text-muted-foreground">No generic JSON was returned.</p>
            )}
          </TabsContent>
        </Tabs>

        <p role="status" aria-live="polite" className="min-h-4 text-[11px] text-muted-foreground">
          {copyState.kind === "copied"
            ? `${copyState.label} copied to clipboard.`
            : copyState.kind === "failed"
              ? `Could not copy ${copyState.label} to the clipboard.`
              : ""}
        </p>
      </CardContent>
    </Card>
  );
}
