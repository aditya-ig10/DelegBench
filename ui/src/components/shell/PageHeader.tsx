import { motion } from "framer-motion";
import type { ReactNode } from "react";
import { useLocation } from "react-router-dom";

import { EASE_PREMIUM, SplitText } from "@/components/motion";
import { findNavItem } from "@/lib/navigation";

export interface PageHeaderProps {
  kicker?: string;
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
}

export function PageHeader({ title, description, actions }: PageHeaderProps) {
  const location = useLocation();
  const nav = findNavItem(location.pathname);
  const Icon = nav?.icon;

  return (
    <header className="flex flex-col gap-3 border-b border-border pb-5 sm:flex-row sm:items-end sm:justify-between sm:gap-6">
      <div className="min-w-0 space-y-1.5">
        <h1 className="flex items-center gap-2.5 font-display text-2xl leading-tight font-semibold tracking-tight text-foreground sm:text-3xl">
          {Icon ? (
            <motion.span
              initial={{ opacity: 0, scale: 0.8, rotate: -8 }}
              animate={{ opacity: 1, scale: 1, rotate: 0 }}
              transition={{ duration: 0.4, ease: EASE_PREMIUM }}
              className="inline-flex shrink-0"
              aria-hidden="true"
            >
              <Icon className="size-6 text-primary" />
            </motion.span>
          ) : null}
          <SplitText text={title} />
        </h1>
        {description ? (
          <motion.p
            initial={{ opacity: 0, y: 6, filter: "blur(4px)" }}
            animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
            transition={{ duration: 0.42, delay: 0.1, ease: EASE_PREMIUM }}
            className="max-w-2xl text-sm text-muted-foreground"
          >
            {description}
          </motion.p>
        ) : null}
      </div>
      {actions ? (
        <motion.div
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.36, delay: 0.14, ease: EASE_PREMIUM }}
          className="flex shrink-0 flex-wrap items-center gap-2"
        >
          {actions}
        </motion.div>
      ) : null}
    </header>
  );
}
