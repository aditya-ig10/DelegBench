import {
  AnimatePresence,
  animate,
  motion,
  useMotionValue,
  useTransform,
} from "framer-motion";
import { ArrowLeft, ArrowRight, Compass, X } from "lucide-react";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useLocation } from "react-router-dom";

import { EASE_PREMIUM, SPRING_GLIDE } from "@/components/motion";
import { Button } from "@/components/ui/button";
import { findNavItem } from "@/lib/navigation";
import { useUiStore } from "@/stores/ui-store";
import { resolvePageGuideSteps, type GuideStep } from "./guide-steps";

interface SpotlightRect {
  top: number;
  left: number;
  width: number;
  height: number;
}

const PAD = 8;
const CARD_WIDTH = 360;
const MARGIN = 16;
const TOP_BAR_OFFSET = 72;

function measureTarget(selector: string | undefined): SpotlightRect | null {
  if (!selector || typeof document === "undefined") {
    return null;
  }
  const el = document.querySelector(selector);
  if (!(el instanceof HTMLElement)) {
    return null;
  }
  const rect = el.getBoundingClientRect();
  if (rect.width === 0 && rect.height === 0) {
    return null;
  }
  const rawTop = rect.top - PAD;
  const rawLeft = rect.left - PAD;
  const rawBottom = rect.bottom + PAD;
  const rawRight = rect.right + PAD;

  const top = Math.max(0, rawTop);
  const left = Math.max(0, rawLeft);
  const right = Math.min(window.innerWidth, rawRight);
  const bottom = Math.min(window.innerHeight, rawBottom);

  return {
    top,
    left,
    width: Math.max(0, right - left),
    height: Math.max(0, bottom - top),
  };
}

function computePopoverPosition(
  rect: SpotlightRect | null,
  cardHeight: number,
): { top: number; left: number; width: number } {
  const vw = typeof window === "undefined" ? 1280 : window.innerWidth;
  const vh = typeof window === "undefined" ? 720 : window.innerHeight;
  const width = Math.min(CARD_WIDTH, vw - MARGIN * 2);
  const h = Math.max(180, cardHeight);

  if (!rect || rect.width === 0 || rect.height === 0) {
    return {
      width,
      left: Math.max(MARGIN, (vw - width) / 2),
      top: Math.max(MARGIN, (vh - h) / 2),
    };
  }

  const gap = 14;
  const spaceBelow = vh - (rect.top + rect.height) - MARGIN;
  const spaceAbove = rect.top - MARGIN;
  const spaceRight = vw - (rect.left + rect.width) - MARGIN;
  const spaceLeft = rect.left - MARGIN;

  let top: number;
  let left: number;

  if (spaceBelow >= h + gap) {
    top = rect.top + rect.height + gap;
    left = rect.left;
  } else if (spaceAbove >= h + gap) {
    top = rect.top - h - gap;
    left = rect.left;
  } else if (spaceRight >= width + gap) {
    top = Math.max(TOP_BAR_OFFSET, rect.top);
    left = rect.left + rect.width + gap;
  } else if (spaceLeft >= width + gap) {
    top = Math.max(TOP_BAR_OFFSET, rect.top);
    left = rect.left - width - gap;
  } else {
    top = vh - h - MARGIN;
    left = (vw - width) / 2;
  }

  left = Math.min(Math.max(MARGIN, left), vw - width - MARGIN);
  top = Math.min(Math.max(MARGIN, top), vh - h - MARGIN);

  return { top, left, width };
}

function isInsideStickyHeader(el: HTMLElement): boolean {
  return Boolean(el.closest('[data-testid="top-bar"]'));
}

function GuideSession({ pathname, onClose }: { pathname: string; onClose: () => void }) {
  const pageTitle = findNavItem(pathname)?.title ?? "DelegBench";
  const [steps] = useState<GuideStep[]>(() => resolvePageGuideSteps(pathname));
  const [stepIndex, setStepIndex] = useState(0);
  const currentStep = steps[stepIndex] ?? null;

  const popoverRef = useRef<HTMLDivElement>(null);
  const cardHeightRef = useRef(216);
  const [hasTarget, setHasTarget] = useState(() => Boolean(measureTarget(steps[0]?.selector)));

  const [initialRect] = useState<SpotlightRect | null>(() => measureTarget(steps[0]?.selector));
  const [initialPop] = useState(() => computePopoverPosition(initialRect, 216));

  // Motion values for zero-seam, zero-lag scroll tracking + smooth step glides.
  const spotTop = useMotionValue(initialRect?.top ?? 0);
  const spotLeft = useMotionValue(initialRect?.left ?? 0);
  const spotWidth = useMotionValue(initialRect?.width ?? 0);
  const spotHeight = useMotionValue(initialRect?.height ?? 0);
  const spotBottom = useTransform([spotTop, spotHeight], ([t, h]: number[]) => (t ?? 0) + (h ?? 0));
  const spotRight = useTransform([spotLeft, spotWidth], ([l, w]: number[]) => (l ?? 0) + (w ?? 0));

  const popTop = useMotionValue(initialPop.top);
  const popLeft = useMotionValue(initialPop.left);
  const popWidth = useMotionValue(initialPop.width);

  const total = steps.length;
  const isFirst = stepIndex <= 0;
  const isLast = stepIndex >= total - 1;

  const goNext = useCallback(() => {
    if (isLast) {
      onClose();
    } else {
      setStepIndex((index) => Math.min(total - 1, index + 1));
    }
  }, [onClose, isLast, total]);

  const goPrev = useCallback(() => {
    setStepIndex((index) => Math.max(0, index - 1));
  }, []);

  const applyRect = useCallback(
    (rect: SpotlightRect | null, mode: "snap" | "glide") => {
      if (rect) {
        if (mode === "glide") {
          animate(spotTop, rect.top, SPRING_GLIDE);
          animate(spotLeft, rect.left, SPRING_GLIDE);
          animate(spotWidth, rect.width, SPRING_GLIDE);
          animate(spotHeight, rect.height, SPRING_GLIDE);
        } else {
          spotTop.set(rect.top);
          spotLeft.set(rect.left);
          spotWidth.set(rect.width);
          spotHeight.set(rect.height);
        }
      }
      const nextPop = computePopoverPosition(rect, cardHeightRef.current);
      if (mode === "glide") {
        animate(popTop, nextPop.top, SPRING_GLIDE);
        animate(popLeft, nextPop.left, SPRING_GLIDE);
        animate(popWidth, nextPop.width, SPRING_GLIDE);
      } else {
        popTop.set(nextPop.top);
        popLeft.set(nextPop.left);
        popWidth.set(nextPop.width);
      }
    },
    [popLeft, popTop, popWidth, spotHeight, spotLeft, spotTop, spotWidth],
  );

  // Measure real popover height whenever step content changes.
  useLayoutEffect(() => {
    if (popoverRef.current) {
      cardHeightRef.current = popoverRef.current.offsetHeight;
    }
  }, [stepIndex]);

  // Glide on step change; snap instantly with zero lag on manual scroll or resize.
  useEffect(() => {
    if (!currentStep) {
      return;
    }

    const selector = currentStep.selector;
    const el = selector ? document.querySelector(selector) : null;
    const modeRef = { current: "glide" as "glide" | "snap" };

    if (el instanceof HTMLElement && !isInsideStickyHeader(el)) {
      const rect = el.getBoundingClientRect();
      const tallTarget = rect.height > window.innerHeight * 0.62;
      if (tallTarget) {
        const targetY = window.scrollY + rect.top - TOP_BAR_OFFSET;
        window.scrollTo({ top: Math.max(0, targetY), behavior: "smooth" });
      } else if (rect.top < TOP_BAR_OFFSET || rect.bottom > window.innerHeight - 24) {
        if (typeof el.scrollIntoView === "function") {
          el.scrollIntoView({ behavior: "smooth", block: "center", inline: "nearest" });
        }
      }
    }

    const initial = measureTarget(selector);
    const rafInitial = window.requestAnimationFrame(() => {
      setHasTarget(Boolean(initial));
      applyRect(initial, "glide");
    });

    // Lock tightly to scroll/resize with zero spring lag.
    const onViewportChange = () => {
      modeRef.current = "snap";
      const next = measureTarget(selector);
      setHasTarget(Boolean(next));
      applyRect(next, "snap");
    };

    window.addEventListener("scroll", onViewportChange, { passive: true, capture: true });
    window.addEventListener("resize", onViewportChange, { passive: true });

    // Switch to direct tracking once the initial step glide settles.
    const settleTimer = window.setTimeout(() => {
      modeRef.current = "snap";
    }, 550);

    return () => {
      window.cancelAnimationFrame(rafInitial);
      window.clearTimeout(settleTimer);
      window.removeEventListener("scroll", onViewportChange, { capture: true });
      window.removeEventListener("resize", onViewportChange);
    };
  }, [currentStep, applyRect]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      } else if (event.key === "ArrowRight" || event.key === "Enter") {
        event.preventDefault();
        goNext();
      } else if (event.key === "ArrowLeft") {
        event.preventDefault();
        goPrev();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose, goNext, goPrev]);

  if (!currentStep) {
    return null;
  }

  return (
    <div
      className="fixed inset-0 z-[100]"
      role="dialog"
      aria-modal="true"
      aria-label="Interactive page guide"
      data-testid="guide-overlay"
    >
      {/* Seamless 4-panel frosted blur scrim synced directly via motion values */}
      {hasTarget ? (
        <motion.div
          aria-hidden="true"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.28, ease: EASE_PREMIUM }}
          className="fixed inset-0"
        >
          {/* Top scrim */}
          <motion.div
            className="fixed inset-x-0 top-0 bg-black/55 backdrop-blur-sm"
            style={{ height: spotTop }}
            onClick={onClose}
          />
          {/* Bottom scrim */}
          <motion.div
            className="fixed inset-x-0 bottom-0 bg-black/55 backdrop-blur-sm"
            style={{ top: spotBottom }}
            onClick={onClose}
          />
          {/* Left scrim */}
          <motion.div
            className="fixed left-0 bg-black/55 backdrop-blur-sm"
            style={{ top: spotTop, height: spotHeight, width: spotLeft }}
            onClick={onClose}
          />
          {/* Right scrim */}
          <motion.div
            className="fixed right-0 bg-black/55 backdrop-blur-sm"
            style={{ top: spotTop, height: spotHeight, left: spotRight }}
            onClick={onClose}
          />
          {/* Sharp neon-red cutout ring */}
          <motion.div
            className="pointer-events-none fixed rounded-lg border-2 border-primary"
            style={{
              top: spotTop,
              left: spotLeft,
              width: spotWidth,
              height: spotHeight,
            }}
          />
        </motion.div>
      ) : (
        <motion.div
          aria-hidden="true"
          className="fixed inset-0 bg-black/55 backdrop-blur-sm"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.28, ease: EASE_PREMIUM }}
          onClick={onClose}
        />
      )}

      {/* Structured floating guide card that glides smoothly between steps */}
      <motion.div
        ref={popoverRef}
        data-testid="guide-popover"
        initial={{ opacity: 0, scale: 0.96 }}
        animate={{ opacity: 1, scale: 1 }}
        exit={{ opacity: 0, scale: 0.96 }}
        transition={{ duration: 0.28, ease: EASE_PREMIUM }}
        style={{ top: popTop, left: popLeft, width: popWidth }}
        className="fixed z-[101] rounded-xl border border-border bg-card text-card-foreground shadow-xl"
      >
        <div className="space-y-4 p-4">
          {/* Segmented clickable pill progress */}
          <div className="flex items-center gap-1.5" role="group" aria-label="Guide progress">
            {steps.map((step, index) => {
              const isDone = index <= stepIndex;
              const isCurrent = index === stepIndex;
              return (
                <button
                  key={step.id}
                  type="button"
                  onClick={() => setStepIndex(index)}
                  aria-label={`Go to step ${index + 1}: ${step.title}`}
                  aria-current={isCurrent ? "step" : undefined}
                  className="relative h-1.5 flex-1 overflow-hidden rounded-full bg-primary/15 transition-colors hover:bg-primary/25 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <motion.span
                    aria-hidden="true"
                    className="block h-full w-full origin-left rounded-full bg-primary"
                    initial={false}
                    animate={{
                      scaleX: isDone ? 1 : 0,
                      opacity: isCurrent ? 1 : isDone ? 0.5 : 0,
                    }}
                    transition={SPRING_GLIDE}
                  />
                </button>
              );
            })}
          </div>

          {/* Step header + description */}
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0 flex-1">
              <AnimatePresence mode="wait" initial={false}>
                <motion.div
                  key={currentStep.id}
                  initial={{ opacity: 0, y: 6, filter: "blur(4px)" }}
                  animate={{ opacity: 1, y: 0, filter: "none" }}
                  exit={{ opacity: 0, y: -4, filter: "blur(3px)" }}
                  transition={{ duration: 0.24, ease: EASE_PREMIUM }}
                  className="space-y-1.5"
                >
                  <div className="flex items-center gap-1.5 font-sans text-xs font-medium text-primary">
                    <Compass className="size-3.5 shrink-0" aria-hidden="true" />
                    <span>
                      {pageTitle} · Step {stepIndex + 1} of {total}
                    </span>
                  </div>
                  <h2 className="font-sans text-base leading-snug font-semibold text-foreground">
                    {currentStep.title}
                  </h2>
                  <p className="text-[13px] leading-relaxed text-muted-foreground">
                    {currentStep.description}
                  </p>
                </motion.div>
              </AnimatePresence>
            </div>
            <Button
              type="button"
              variant="ghost"
              size="icon-xs"
              aria-label="Close guide"
              onClick={onClose}
              className="shrink-0 text-muted-foreground hover:text-foreground"
            >
              <X className="size-3.5" aria-hidden="true" />
            </Button>
          </div>

          {/* Controls footer */}
          <div className="flex items-center justify-between gap-2 border-t border-border pt-3">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={onClose}
              data-testid="guide-skip"
              className="h-8 px-2 text-xs text-muted-foreground hover:text-foreground"
            >
              Skip tour
            </Button>
            <div className="flex items-center gap-1.5">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={goPrev}
                disabled={isFirst}
                data-testid="guide-prev"
                className="h-8 px-2.5 text-xs"
              >
                <ArrowLeft className="size-3.5" aria-hidden="true" />
                Prev
              </Button>
              <Button
                type="button"
                size="sm"
                onClick={goNext}
                data-testid="guide-next"
                className="h-8 px-3 text-xs"
              >
                {isLast ? "Finish" : "Next"}
                {!isLast ? <ArrowRight className="size-3.5" aria-hidden="true" /> : null}
              </Button>
            </div>
          </div>
        </div>
      </motion.div>
    </div>
  );
}

export function GuideOverlay() {
  const guideOpen = useUiStore((state) => state.guideOpen);
  const setGuideOpen = useUiStore((state) => state.setGuideOpen);
  const seenGuides = useUiStore((state) => state.seenGuides);
  const markGuideSeen = useUiStore((state) => state.markGuideSeen);
  const location = useLocation();

  useEffect(() => {
    if (guideOpen) {
      return;
    }
    if (import.meta.env.MODE === "test") {
      return;
    }
    if (typeof navigator !== "undefined" && navigator.webdriver) {
      return;
    }
    if (seenGuides.includes(location.pathname)) {
      return;
    }
    const timer = window.setTimeout(() => {
      setGuideOpen(true);
    }, 700);
    return () => window.clearTimeout(timer);
  }, [guideOpen, location.pathname, seenGuides, setGuideOpen]);

  const handleClose = useCallback(() => {
    markGuideSeen(location.pathname);
    setGuideOpen(false);
  }, [location.pathname, markGuideSeen, setGuideOpen]);

  if (typeof document === "undefined") {
    return null;
  }

  return createPortal(
    <AnimatePresence>
      {guideOpen ? (
        <GuideSession key={location.pathname} pathname={location.pathname} onClose={handleClose} />
      ) : null}
    </AnimatePresence>,
    document.body,
  );
}
