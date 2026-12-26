import { ArrowLeft, FileQuestion } from "lucide-react";
import { Link } from "react-router-dom";

import { PageHeader } from "@/components/shell/PageHeader";
import { EmptyState } from "@/components/states/EmptyState";
import { Button } from "@/components/ui/button";

export function NotFoundPage() {
  return (
    <>
      <PageHeader
        title="Surface not found"
        description="That route does not exist in DelegBench."
      />
      <EmptyState
        icon={FileQuestion}
        title="No such surface"
        description="Use the sidebar or press Cmd/Ctrl+K to jump to a page."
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
