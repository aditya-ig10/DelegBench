import { motion, useReducedMotion } from "framer-motion";
import type { ReactNode } from "react";

import { cn } from "@/lib/utils";
import { EASE_PREMIUM } from "./constants";

const CAN_OBSERVE = typeof window !== "undefined" && "IntersectionObserver" in window;

export interface PageTransitionProps {
  children: ReactNode;
  className?: string;
}

export function PageTransition({ children, className }: PageTransitionProps) {
  const shouldReduceMotion = useReducedMotion();
  if (shouldReduceMotion) {
    return <div className={className}>{children}</div>;
  }
  return (
    <motion.div
      className={cn("flex w-full flex-col gap-7", className)}
      initial={{ opacity: 0, y: 10, filter: "blur(6px)" }}
      animate={{ opacity: 1, y: 0, filter: "none" }}
      transition={{ duration: 0.52, ease: EASE_PREMIUM }}
    >
      {children}
    </motion.div>
  );
}

export interface RevealProps {
  children: ReactNode;
  className?: string;
  delay?: number;
  y?: number;
  blur?: boolean;
  /** Reveal when the element scrolls into view instead of immediately on mount. */
  inView?: boolean;
}

export function Reveal({
  children,
  className,
  delay = 0,
  y = 10,
  blur = true,
  inView = false,
}: RevealProps) {
  const shouldReduceMotion = useReducedMotion();
  if (shouldReduceMotion) {
    return <div className={className}>{children}</div>;
  }
  const useViewport = inView && CAN_OBSERVE;
  return (
    <motion.div
      className={className}
      initial={{ opacity: 0, y, filter: blur ? "blur(4px)" : "blur(0px)" }}
      {...(useViewport
        ? {
            whileInView: { opacity: 1, y: 0, filter: "blur(0px)" },
            viewport: { once: true, amount: "some" as const },
          }
        : {
            animate: { opacity: 1, y: 0, filter: "blur(0px)" },
          })}
      transition={{ duration: 0.58, delay, ease: EASE_PREMIUM }}
    >
      {children}
    </motion.div>
  );
}

export interface StaggerGroupProps {
  children: ReactNode;
  className?: string;
  stagger?: number;
  delay?: number;
  inView?: boolean;
}

export function StaggerGroup({
  children,
  className,
  stagger = 0.05,
  delay = 0.04,
  inView = false,
}: StaggerGroupProps) {
  const shouldReduceMotion = useReducedMotion();
  if (shouldReduceMotion) {
    return <div className={className}>{children}</div>;
  }
  const useViewport = inView && CAN_OBSERVE;
  return (
    <motion.div
      className={className}
      initial="hidden"
      {...(useViewport
        ? {
            whileInView: "visible",
            viewport: { once: true, amount: "some" as const },
          }
        : {
            animate: "visible",
          })}
      variants={{
        hidden: {},
        visible: {
          transition: {
            delayChildren: delay,
            staggerChildren: stagger,
          },
        },
      }}
    >
      {children}
    </motion.div>
  );
}

export interface StaggerItemProps {
  children: ReactNode;
  className?: string;
}

export function StaggerItem({ children, className }: StaggerItemProps) {
  const shouldReduceMotion = useReducedMotion();
  if (shouldReduceMotion) {
    return <div className={className}>{children}</div>;
  }
  return (
    <motion.div
      className={className}
      variants={{
        hidden: { opacity: 0, y: 8, filter: "blur(4px)" },
        visible: {
          opacity: 1,
          y: 0,
          filter: "blur(0px)",
          transition: { duration: 0.5, ease: EASE_PREMIUM },
        },
      }}
    >
      {children}
    </motion.div>
  );
}
