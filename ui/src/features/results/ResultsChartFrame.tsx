import { Download } from "lucide-react";
import { useRef, type ReactNode } from "react";
import { toast } from "sonner";

import { ChartFrame, provenanceFromContract } from "@/components/provenance";
import { Button } from "@/components/ui/button";
import { exportElementAsPng } from "@/features/results/export";
import type { Provenance } from "@/features/results/model";

export interface ResultsChartFrameProps {
  title: string;
  description?: ReactNode;
  provenance: Provenance;
  source?: string;
  filename: string;
  children: ReactNode;
  actions?: ReactNode;
  contentClassName?: string;
  className?: string;
  exportable?: boolean;
}

export function ResultsChartFrame({
  title,
  description,
  provenance,
  source = "api",
  filename,
  children,
  actions,
  contentClassName,
  className,
  exportable = true,
}: ResultsChartFrameProps) {
  const frameRef = useRef<HTMLDivElement>(null);

  const handleExport = async () => {
    if (!frameRef.current) {
      return;
    }
    try {
      const result = await exportElementAsPng(frameRef.current, filename);
      if (result === "png") {
        toast.success(`${filename}.png exported`, {
          description: "Rendered client-side from the chart SVG.",
        });
      } else {
        toast.message(`${filename}.svg exported`, {
          description: "PNG rasterization was unavailable in this browser; saved SVG instead.",
        });
      }
    } catch (error) {
      toast.error("Could not export chart", {
        description: error instanceof Error ? error.message : "No chart SVG was found.",
      });
    }
  };

  const exportButton = exportable ? (
    <Button
      type="button"
      variant="ghost"
      size="icon-sm"
      aria-label={`Download ${title} as PNG`}
      title="Download chart as PNG (SVG fallback if PNG rasterization is unavailable)"
      onClick={() => void handleExport()}
    >
      <Download className="size-3.5" aria-hidden="true" />
    </Button>
  ) : null;

  return (
    <div
      ref={frameRef}
      className="min-w-0"
      data-chart-export={exportable ? "true" : undefined}
    >
      <ChartFrame
        title={title}
        description={description}
        provenance={provenanceFromContract(provenance, { source })}
        actions={
          actions || exportButton ? (
            <>
              {actions}
              {exportButton}
            </>
          ) : undefined
        }
        contentClassName={contentClassName}
        className={className}
      >
        {children}
      </ChartFrame>
    </div>
  );
}
