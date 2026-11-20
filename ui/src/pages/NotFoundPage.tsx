import { ArrowLeft, FileQuestion } from "lucide-react";
import { Link } from "react-router-dom";

import { PageHeader } from "@/components/shell/PageHeader";
import { EmptyState } from "@/components/states/EmptyState";
import { Button } from "@/components/ui/button";

export function NotFoundPage() {
  return (
    <>
      <PageHeader
        kicker="404 · unknown route"
        title="Surface not found"
        description="That route is not part of the DelegBench control room."
      />
      <EmptyState
        icon={FileQuestion}
        title="No such surface"
        description="Use the sidebar or the command palette (Ctrl/⌘ K) to jump to a known module."
        action={
          <Button asChild size="sm" variant="outline">
            <Link to="/">
              <ArrowLeft className="size-3.5" aria-hidden="true" />
              Back to Dashboard
            </Link>
          </Button>
        }
      />
    </>
  );
}
