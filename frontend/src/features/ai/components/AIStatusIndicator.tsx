import { Sparkles, AlertCircle, Cpu } from "lucide-react";
import { useAIStatus } from "../hooks";

export function AIStatusIndicator() {
  const { data: status, isLoading, error } = useAIStatus();

  if (isLoading) {
    return (
      <div className="flex items-center gap-1.5 text-xs text-slate-400">
        <Sparkles className="h-3.5 w-3.5 text-sky-400" />
        <span>Checking AI engine...</span>
      </div>
    );
  }

  if (error || !status || !status.configured) {
    return (
      <div
        className="flex items-center gap-1.5 rounded border border-amber-500/25 bg-amber-500/[0.06] px-2 py-1 text-[10px] uppercase tracking-wide text-amber-300"
        title="AI features are disabled because no LLM provider or API key is configured on the backend."
      >
        <AlertCircle className="h-3.5 w-3.5 text-amber-400 shrink-0" />
        <span className="font-medium">AI not configured</span>
      </div>
    );
  }

  const budget = status.remaining_budget;
  const callsRemaining = budget ? Object.values(budget)[0] : undefined;

  return (
    <div className="flex items-center gap-2 rounded border border-white/10 bg-white/[0.025] px-2 py-1 text-[10px] uppercase tracking-wide text-slate-300">
      <Cpu className="h-3.5 w-3.5 shrink-0 text-sky-400" />
      <span className="font-semibold">AI configured</span>
      <span className="font-mono text-[10px] normal-case tracking-normal text-slate-500">({status.model})</span>
      {!status.enabled && <span className="text-[10px] text-amber-300">(disabled)</span>}
      {callsRemaining !== undefined && (
        <span className="rounded border border-white/10 bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] normal-case tracking-normal text-slate-300">
          {callsRemaining} calls left
        </span>
      )}
    </div>
  );
}
