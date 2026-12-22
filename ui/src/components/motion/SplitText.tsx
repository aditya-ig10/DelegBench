import { motion, useReducedMotion } from "framer-motion";
import { useMemo } from "react";

import { cn } from "@/lib/utils";
import { EASE_PREMIUM } from "./constants";

export interface SplitTextProps {
  text: string;
  className?: string;
  /** Delay before the first word starts animating (seconds). */
  delay?: number;
  /** Stagger interval between consecutive words (seconds). */
  stagger?: number;
  /** Duration of each word's unblur + rise transition (seconds). */
  duration?: number;
  /** Animate when the section scrolls into view instead of immediately on mount. */
  inView?: boolean;
}

const CAN_OBSERVE = typeof window !== "undefined" && "IntersectionObserver" in window;

/**
 * Splits a display string into words that rise and unblur smoothly in sequence.
 * Screen readers receive the plain string once via `sr-only`.
 */
export function SplitText({
  text,
  className,
  delay = 0.04,
  stagger = 0.065,
  duration = 0.65,
  inView = false,
}: SplitTextProps) {
  const shouldReduceMotion = useReducedMotion();
  const words = useMemo(() => text.split(" "), [text]);

  if (shouldReduceMotion) {
    return <span className={className}>{text}</span>;
  }

  const useViewport = inView && CAN_OBSERVE;

  return (
    <span className={cn("inline-flex flex-wrap gap-x-[0.26em] align-baseline", className)}>
      <span className="sr-only">{text}</span>
      {words.map((word, index) => (
        <motion.span
          key={`${word}-${index}`}
          aria-hidden="true"
          className="inline-block will-change-[transform,opacity,filter]"
          initial={{ opacity: 0, y: 12, filter: "blur(8px)" }}
          {...(useViewport
            ? {
                whileInView: { opacity: 1, y: 0, filter: "blur(0px)" },
                viewport: { once: true, amount: "some" as const },
              }
            : {
                animate: { opacity: 1, y: 0, filter: "blur(0px)" },
              })}
          transition={{
            duration,
            delay: delay + index * stagger,
            ease: EASE_PREMIUM,
          }}
        >
          {word}
        </motion.span>
      ))}
    </span>
  );
}
