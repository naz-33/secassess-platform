import { History, ShieldCheck, CheckCircle2, XCircle, HelpCircle } from "lucide-react";
import type { VerificationRead } from "../../../api/types";

interface VerificationTimelineProps {
  verifications: VerificationRead[];
}

export function VerificationTimeline({ verifications }: VerificationTimelineProps) {
  // Ordered newest first
  const sorted = [...verifications].sort(
    (a, b) => new Date(b.verified_at).getTime() - new Date(a.verified_at).getTime()
  );

  return (
    <div className="rounded-2xl bg-surface p-6 space-y-4">
      <div className="flex items-center justify-between pb-1">
        <div className="flex items-center gap-2">
          <History className="h-4 w-4 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
          <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">Verification History</h2>
        </div>
        <span className="text-[11px] text-slate-600 dark:text-slate-400 font-medium">
          Append-only: decisions are never edited or deleted.
        </span>
      </div>

      {sorted.length === 0 ? (
        <p className="text-xs text-slate-600 dark:text-slate-400 py-3 italic">
          No verification decisions recorded yet. This finding is currently unverified.
        </p>
      ) : (
        <div className="space-y-4 pt-1">
          {sorted.map((item, idx) => {
            const isConfirmed = item.decision === "confirmed";
            const isFalsePos = item.decision === "false_positive";

            return (
              <div
                key={item.id || idx}
                className="relative pl-6 pb-2 border-l border-slate-200 dark:border-white/[0.08] last:border-l-transparent"
              >
                {/* Dot */}
                <div
                  className={`absolute -left-2 top-0.5 h-4 w-4 rounded-full flex items-center justify-center ${
                    isConfirmed
                      ? "bg-emerald-500/25 text-emerald-700 dark:text-emerald-300"
                      : isFalsePos
                      ? "bg-surface-elevated text-slate-600 dark:text-slate-400"
                      : "bg-indigo-500/25 text-indigo-700 dark:text-indigo-300"
                  }`}
                >
                  {isConfirmed ? (
                    <CheckCircle2 className="h-2.5 w-2.5" />
                  ) : isFalsePos ? (
                    <XCircle className="h-2.5 w-2.5" />
                  ) : (
                    <HelpCircle className="h-2.5 w-2.5" />
                  )}
                </div>

                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`text-xs font-semibold uppercase tracking-wider px-2 py-0.5 rounded-md ${
                        isConfirmed
                          ? "bg-emerald-500/20 text-emerald-800 dark:text-emerald-300"
                          : isFalsePos
                          ? "bg-surface-elevated text-slate-700 dark:text-slate-300"
                          : "bg-indigo-500/20 text-indigo-800 dark:text-indigo-300"
                      }`}
                    >
                      {item.decision.replace("_", " ")}
                    </span>
                    <span className="text-xs text-slate-600 dark:text-slate-400">
                      by Assessor <span className="font-mono text-slate-800 dark:text-slate-300">{item.assessor_id.slice(0, 8)}</span>
                    </span>
                    <span className="text-xs text-slate-600 dark:text-slate-400">
                      • {new Date(item.verified_at).toLocaleString()}
                    </span>
                  </div>

                  {item.evidence_reviewed && (
                    <div className="flex items-center gap-1 text-[11px] text-cyan-700 dark:text-cyan-400 pt-0.5">
                      <ShieldCheck className="h-3 w-3" />
                      <span>Evidence reviewed</span>
                    </div>
                  )}

                  {item.notes ? (
                    <div className="mt-1.5 p-3 rounded-xl bg-surface-inset text-xs text-slate-700 dark:text-slate-300 whitespace-pre-wrap font-sans">
                      {item.notes}
                    </div>
                  ) : (
                    <p className="text-[11px] text-slate-500 italic mt-0.5">No explanatory notes provided.</p>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
