import { useEffect, useId, useRef, useState } from "react";
import { useAIStatus } from "../hooks";

type AIStatusState =
  | "loading"
  | "not_configured"
  | "unavailable"
  | "exhausted"
  | "low"
  | "ready";

interface StatusPresentation {
  state: AIStatusState;
  dotClass: string;
  chipClass: string;
  fullLabel: string;
  shortLabel: string;
  title: string;
  description: string;
}

const LOW_QUOTA_THRESHOLD = 20;

export function AIStatusIndicator() {
  const { data: status, isLoading, error } = useAIStatus();
  const [isOpen, setIsOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const pointerInteractionRef = useRef(false);
  const popoverId = useId();

  const budget = status?.remaining_budget;
  const callsRemaining = budget?.user_hourly_remaining ?? (budget ? Object.values(budget)[0] : undefined);
  const hourlyLimit = status?.limits?.max_calls_per_user_per_hour;

  const presentation = ((): StatusPresentation => {
    if (isLoading) {
      return {
        state: "loading",
        dotClass: "bg-slate-400 animate-pulse",
        chipClass: "bg-surface-elevated text-slate-700 dark:text-slate-300",
        fullLabel: "Checking AI",
        shortLabel: "Checking AI",
        title: "Checking AI",
        description: "Verifying AI provider connectivity and quota.",
      };
    }

    if (error || !status) {
      return {
        state: "unavailable",
        dotClass: "bg-rose-500 dark:bg-rose-400",
        chipClass: "bg-rose-500/15 text-rose-800 dark:text-rose-200",
        fullLabel: "AI unavailable",
        shortLabel: "AI unavailable",
        title: "AI unavailable",
        description: "Unable to reach the AI status endpoint.",
      };
    }

    if (!status.configured) {
      return {
        state: "not_configured",
        dotClass: "bg-slate-400",
        chipClass: "bg-surface-elevated text-slate-700 dark:text-slate-300",
        fullLabel: "AI not configured",
        shortLabel: "Not configured",
        title: "AI not configured",
        description: "No AI provider API key is configured on the backend.",
      };
    }

    if (!status.enabled || status.provider_reachable !== true) {
      return {
        state: "unavailable",
        dotClass: "bg-rose-500 dark:bg-rose-400",
        chipClass: "bg-rose-500/15 text-rose-800 dark:text-rose-200",
        fullLabel: "AI unavailable",
        shortLabel: "AI unavailable",
        title: "AI unavailable",
        description: !status.enabled
          ? "AI features are disabled on the backend."
          : "The AI provider did not respond to the health check.",
      };
    }

    if (callsRemaining !== undefined && callsRemaining <= 0) {
      return {
        state: "exhausted",
        dotClass: "bg-rose-500 dark:bg-rose-400",
        chipClass: "bg-rose-500/15 text-rose-800 dark:text-rose-200",
        fullLabel: "No AI calls left",
        shortLabel: "No calls left",
        title: "Quota exhausted",
        description: "Hourly AI call quota has been reached.",
      };
    }

    if (callsRemaining !== undefined && callsRemaining < LOW_QUOTA_THRESHOLD) {
      return {
        state: "low",
        dotClass: "bg-amber-500 dark:bg-amber-400",
        chipClass: "bg-amber-500/15 text-amber-800 dark:text-amber-200",
        fullLabel: `AI low, ${callsRemaining} calls left`,
        shortLabel: `AI low (${callsRemaining})`,
        title: "Low AI quota",
        description: "AI provider is responding, but hourly quota is running low.",
      };
    }

    const callsSuffix = callsRemaining !== undefined ? `, ${callsRemaining} calls left` : "";
    const shortSuffix = callsRemaining !== undefined ? ` (${callsRemaining})` : "";

    return {
      state: "ready",
      dotClass: "bg-emerald-500 dark:bg-emerald-400",
      chipClass: "bg-surface-elevated text-slate-800 dark:text-slate-200",
      fullLabel: `AI ready${callsSuffix}`,
      shortLabel: `AI ready${shortSuffix}`,
      title: "AI ready",
      description: "AI provider verified and ready for assessment tasks.",
    };
  })();

  useEffect(() => {
    if (!isOpen) return;

    const handlePointerDown = (event: PointerEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setIsOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setIsOpen(false);
        triggerRef.current?.focus();
      }
    };

    document.addEventListener("pointerdown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("pointerdown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [isOpen]);

  const hasModel = Boolean(status?.model && status.model !== "none");

  return (
    <div
      ref={containerRef}
      className="relative min-w-0 max-w-full"
      onBlur={(event) => {
        const nextFocus = event.relatedTarget as Node | null;
        if (nextFocus && !containerRef.current?.contains(nextFocus)) {
          setIsOpen(false);
        }
      }}
    >
      <button
        ref={triggerRef}
        type="button"
        aria-expanded={isOpen}
        aria-haspopup="dialog"
        aria-controls={popoverId}
        onPointerDown={() => {
          pointerInteractionRef.current = true;
        }}
        onFocus={() => {
          if (!pointerInteractionRef.current) {
            setIsOpen(true);
          }
        }}
        onClick={() => {
          pointerInteractionRef.current = false;
          setIsOpen((prev) => !prev);
        }}
        className={`flex items-center gap-2 rounded-full px-3.5 py-1.5 text-xs font-medium transition-colors max-w-full min-w-0 hover:bg-surface-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:ring-offset-2 focus-visible:ring-offset-surface ${presentation.chipClass}`}
      >
        <span
          className={`h-2 w-2 rounded-full shrink-0 ${presentation.dotClass}`}
          aria-hidden="true"
        />
        {presentation.fullLabel === presentation.shortLabel ? (
          <span className="truncate">{presentation.fullLabel}</span>
        ) : (
          <>
            <span className="hidden sm:inline truncate">{presentation.fullLabel}</span>
            <span className="sm:hidden truncate" aria-hidden="true">
              {presentation.shortLabel}
            </span>
          </>
        )}
      </button>

      {isOpen && (
        <div
          id={popoverId}
          role="dialog"
          aria-label="AI status details"
          className="absolute right-0 top-full mt-2 z-50 w-64 max-w-[calc(100vw-2rem)] rounded-xl bg-surface-elevated p-4 text-xs text-slate-800 dark:text-slate-200 shadow-2xl"
        >
          <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
            <span
              className={`h-2 w-2 rounded-full shrink-0 ${presentation.dotClass}`}
              aria-hidden="true"
            />
            <span>{presentation.title}</span>
          </div>
          <p className="mt-1 text-slate-600 dark:text-slate-400 leading-relaxed">{presentation.description}</p>

          {(hasModel || hourlyLimit !== undefined) && (
            <dl className="mt-3 space-y-1.5 rounded-lg bg-surface-inset p-2.5">
              {hasModel && (
                <div className="flex items-center justify-between gap-3">
                  <dt className="text-slate-500 dark:text-slate-400">Model</dt>
                  <dd className="font-medium text-slate-900 dark:text-slate-100 truncate">{status?.model}</dd>
                </div>
              )}
              {hourlyLimit !== undefined && (
                <div className="flex items-center justify-between gap-3">
                  <dt className="text-slate-500 dark:text-slate-400">Hourly limit</dt>
                  <dd className="font-medium text-slate-900 dark:text-slate-100 tabular-nums">
                    {callsRemaining !== undefined
                      ? `${callsRemaining} / ${hourlyLimit} left`
                      : `${hourlyLimit} calls / hr`}
                  </dd>
                </div>
              )}
            </dl>
          )}
        </div>
      )}
    </div>
  );
}
