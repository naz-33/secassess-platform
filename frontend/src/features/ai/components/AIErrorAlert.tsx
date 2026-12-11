import { useState } from "react";
import { AlertCircle, ChevronDown, ChevronUp, RefreshCw } from "lucide-react";
import { Button } from "../../../components/Button";
import { formatAiTechnicalDetails, getAiErrorMessage } from "../utils";

interface AIErrorAlertProps {
  error: unknown;
  onRetry?: () => void;
  onDismiss?: () => void;
  isRetrying?: boolean;
}

export function AIErrorAlert({
  error,
  onRetry,
  onDismiss,
  isRetrying = false,
}: AIErrorAlertProps) {
  const [showDetails, setShowDetails] = useState(false);

  const { title, message, canRetry } = getAiErrorMessage(error);
  const technicalDetails = formatAiTechnicalDetails(error);

  return (
    <div
      role="alert"
      className="p-3.5 rounded-xl border-l-4 border-rose-500 dark:border-rose-400 bg-rose-500/10 text-xs text-rose-800 dark:text-rose-200 space-y-2"
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <AlertCircle className="h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400 mt-0.5" aria-hidden="true" />
          <div className="space-y-0.5">
            <p className="font-semibold text-rose-900 dark:text-rose-100">{title}</p>
            <p className="text-rose-800/90 dark:text-rose-200/90">{message}</p>
          </div>
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          {canRetry && onRetry && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={onRetry}
              disabled={isRetrying}
              isLoading={isRetrying}
              className="h-7 text-xs"
            >
              <RefreshCw className="h-3 w-3" aria-hidden="true" />
              <span>Try again</span>
            </Button>
          )}
          {onDismiss && (
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={onDismiss}
              className="h-7 text-xs text-rose-700 hover:text-rose-900 dark:text-rose-300 dark:hover:text-rose-100"
            >
              Dismiss
            </Button>
          )}
        </div>
      </div>

      {technicalDetails && (
        <div className="pl-6">
          <button
            type="button"
            onClick={() => setShowDetails((prev) => !prev)}
            aria-expanded={showDetails}
            className="inline-flex items-center gap-1 text-[11px] font-medium text-rose-700/90 hover:text-rose-900 dark:text-rose-300/90 dark:hover:text-rose-100 transition-colors"
          >
            {showDetails ? (
              <ChevronUp className="h-3 w-3" aria-hidden="true" />
            ) : (
              <ChevronDown className="h-3 w-3" aria-hidden="true" />
            )}
            <span>{showDetails ? "Hide technical details" : "Show technical details"}</span>
          </button>

          {showDetails && (
            <pre className="mt-2 rounded-lg bg-surface-inset p-2.5 font-mono text-[11px] text-rose-800/90 dark:text-rose-200/90 overflow-x-auto whitespace-pre-wrap break-words">
              {technicalDetails}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}
