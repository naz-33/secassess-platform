import { Sparkles, AlertCircle, Cpu } from "lucide-react";
import { useAIStatus } from "../hooks";

export function AIStatusIndicator() {
  const { data: status, isLoading, error } = useAIStatus();

  if (isLoading) {
    return (
      <div className="flex items-center gap-2 text-xs text-slate-400">
        <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
        <span>Checking AI engine...</span>
      </div>
    );
  }

  if (error || !status || !status.configured) {
    return (
      <div
        className="flex items-center gap-2 rounded-lg bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-300"
        title="AI features are disabled because no LLM provider or API key is configured on the backend."
      >
        <AlertCircle className="h-3.5 w-3.5 text-amber-400 shrink-0" />
        <span>AI not configured</span>
      </div>
    );
  }

  const budget = status.remaining_budget;
  const callsRemaining = budget ? Object.values(budget)[0] : undefined;

  return (
    <div className="flex items-center gap-2.5 rounded-lg bg-surface-elevated px-3 py-1.5 text-xs text-slate-200">
      <span className="h-2 w-2 rounded-full bg-emerald-400 shrink-0" />
      <Cpu className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
      <span className="font-semibold">AI configured</span>
      <span className="hidden lg:inline font-mono text-xs text-slate-400">({status.model})</span>
      {!status.enabled && <span className="text-xs text-amber-300">(disabled)</span>}
      {callsRemaining !== undefined && (
        <span className="rounded-md bg-surface-inset px-2 py-0.5 font-mono text-xs tabular-nums text-cyan-300">
          {callsRemaining} calls left
        </span>
      )}
    </div>
  );
}
