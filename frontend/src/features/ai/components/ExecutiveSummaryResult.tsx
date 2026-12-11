import { useState, useEffect } from "react";
import { Check, X } from "lucide-react";
import { Button } from "../../../components/Button";
import { AIResultFrame } from "./AIResultFrame";
import { AIErrorAlert } from "./AIErrorAlert";
import { useReviewAnalysis } from "../hooks";
import { useToast } from "../../../components/Toast";
import { RequireRole } from "../../../auth/RequireRole";
import type { AIAnalysisRead, AIReviewStatus } from "../../../api/types";

interface ExecutiveSummaryResultProps {
  analysis: AIAnalysisRead;
}

export function ExecutiveSummaryResult({ analysis }: ExecutiveSummaryResultProps) {
  const { success } = useToast();
  const reviewMutation = useReviewAnalysis(analysis.id);

  const res = analysis.response_json || {};
  const originalSummary =
    (res.executive_summary as string) ||
    (res.summary_text as string) ||
    "No summary text generated.";
  const scopeMethod = (res.scope_and_method as string) || "";
  const keyRisks = (res.key_risks as string) || "";
  const nextSteps = (res.recommended_next_steps as string) || "";

  const [activeTab, setActiveTab] = useState<"original" | "edited">("original");
  const [editedText, setEditedText] = useState(analysis.edited_text || originalSummary);

  const [reviewNotes, setReviewNotes] = useState(analysis.review_notes || "");
  const [reviewError, setReviewError] = useState<unknown>(null);

  useEffect(() => {
    setEditedText(analysis.edited_text || originalSummary);
    setReviewNotes(analysis.review_notes || "");
  }, [analysis.id, analysis.status, analysis.edited_text, analysis.review_notes, originalSummary]);

  const reviewStatus: AIReviewStatus = analysis.review_status || "not_reviewed";

  const handleReview = async (decision: "approved" | "rejected") => {
    try {
      setReviewError(null);
      await reviewMutation.mutateAsync({
        review_status: decision,
        edited_text: decision === "approved" ? editedText : null,
        notes: reviewNotes.trim() || null,
      });
      success(
        decision === "approved"
          ? "Executive summary approved for report inclusion."
          : "Executive summary draft marked as rejected."
      );
    } catch (err: unknown) {
      setReviewError(err);
    }
  };

  return (
    <AIResultFrame analysis={analysis} title="AI Executive Summary Draft">
      {/* Review Status & Gate Notice */}
      <div className="flex flex-wrap items-center justify-between gap-3 p-3.5 rounded-xl bg-surface-inset">
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">Review Status:</span>
          <span
            className={`px-2 py-0.5 rounded-md text-xs font-semibold uppercase tracking-wider ${
              reviewStatus === "approved"
                ? "bg-emerald-500/20 text-emerald-800 dark:text-emerald-300"
                : reviewStatus === "rejected"
                ? "bg-rose-500/20 text-rose-800 dark:text-rose-300"
                : "bg-amber-500/20 text-amber-800 dark:text-amber-300"
            }`}
          >
            {reviewStatus.replace("_", " ")}
          </span>
          <span className="text-[11px] text-slate-600 dark:text-slate-400">
            • Note: Only approved executive summaries will appear in final report generation.
          </span>
        </div>
      </div>

      {Boolean(reviewError) && (
        <AIErrorAlert error={reviewError} onDismiss={() => setReviewError(null)} />
      )}

      {/* Side-by-Side / Tabbed Original vs Edited View */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-1.5 bg-surface-inset p-1.5 rounded-xl w-fit text-xs font-semibold">
          <button
            type="button"
            onClick={() => setActiveTab("original")}
            className={`py-1.5 px-3.5 rounded-lg transition-colors ${
              activeTab === "original"
                ? "bg-cyan-600 text-white dark:bg-cyan-500 dark:text-slate-950"
                : "text-slate-700 hover:bg-surface-elevated hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
            }`}
          >
            Original AI Draft (Preserved)
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("edited")}
            className={`py-1.5 px-3.5 rounded-lg transition-colors ${
              activeTab === "edited"
                ? "bg-cyan-600 text-white dark:bg-cyan-500 dark:text-slate-950"
                : "text-slate-700 hover:bg-surface-elevated hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
            }`}
          >
            Assessor Edited Version
          </button>
        </div>

        {activeTab === "original" ? (
          <div className="p-4 rounded-xl bg-surface-inset space-y-3 text-xs">
            <div>
              <span className="text-[10px] uppercase font-semibold text-slate-500 dark:text-slate-400 block mb-1">
                Executive Narrative
              </span>
              <p className="text-slate-800 dark:text-slate-200 whitespace-pre-wrap leading-relaxed font-sans">
                {originalSummary}
              </p>
            </div>
            {scopeMethod && (
              <div className="pt-2">
                <span className="text-[10px] uppercase font-semibold text-slate-500 dark:text-slate-400 block mb-1">
                  Scope & Methodology
                </span>
                <p className="text-slate-700 dark:text-slate-300 whitespace-pre-wrap font-sans">{scopeMethod}</p>
              </div>
            )}
            {keyRisks && (
              <div className="pt-2">
                <span className="text-[10px] uppercase font-semibold text-slate-500 dark:text-slate-400 block mb-1">
                  Key Identified Risks
                </span>
                <p className="text-slate-700 dark:text-slate-300 whitespace-pre-wrap font-sans">{keyRisks}</p>
              </div>
            )}
            {nextSteps && (
              <div className="pt-2">
                <span className="text-[10px] uppercase font-semibold text-slate-500 dark:text-slate-400 block mb-1">
                  Recommended Next Steps
                </span>
                <p className="text-slate-700 dark:text-slate-300 whitespace-pre-wrap font-sans">{nextSteps}</p>
              </div>
            )}
          </div>
        ) : (
          <div className="space-y-2">
            <textarea
              rows={8}
              value={editedText}
              onChange={(e) => setEditedText(e.target.value)}
              placeholder="Refine and edit executive summary narrative..."
              className="w-full rounded-lg bg-surface-inset px-3.5 py-2.5 text-xs text-slate-900 dark:text-slate-100 placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-400/70 font-sans leading-relaxed"
            />
            <p className="text-[11px] text-slate-500">
              The original AI generated draft remains immutable in the audit log.
            </p>
          </div>
        )}
      </div>

      {/* Assessor Review Form Controls */}
      {reviewStatus === "not_reviewed" ? (
        <RequireRole roles={["admin", "assessor"]}>
          <div className="p-4 rounded-xl bg-surface-inset space-y-3">
            <label htmlFor="summary-review-notes" className="block text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
              Assessor Review Rationale / Notes (Optional)
            </label>
            <textarea
              id="summary-review-notes"
              rows={2}
              value={reviewNotes}
              onChange={(e) => setReviewNotes(e.target.value)}
              placeholder="Document auditor sign-off or grounds for rejection..."
              className="w-full rounded-lg bg-surface-elevated px-3.5 py-2.5 text-xs text-slate-900 dark:text-slate-100 placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-400/70"
            />

            <div className="flex flex-wrap items-center justify-end gap-2.5 pt-1">
              <Button
                type="button"
                variant="danger"
                size="sm"
                onClick={() => handleReview("rejected")}
                disabled={reviewMutation.isPending}
                isLoading={reviewMutation.isPending}
              >
                <X className="h-3.5 w-3.5 mr-1" />
                <span>Reject Draft</span>
              </Button>
              <Button
                type="button"
                variant="primary"
                size="sm"
                onClick={() => handleReview("approved")}
                disabled={reviewMutation.isPending}
                isLoading={reviewMutation.isPending}
              >
                <Check className="h-3.5 w-3.5 mr-1" />
                <span>{activeTab === "edited" ? "Save Edits & Approve" : "Approve Summary"}</span>
              </Button>
            </div>
          </div>
        </RequireRole>
      ) : (
        analysis.review_notes && (
          <div className="p-4 rounded-xl bg-surface-inset space-y-1.5">
            <span className="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Assessor Review Rationale / Notes
            </span>
            <p className="text-xs text-slate-800 dark:text-slate-200 whitespace-pre-wrap">{analysis.review_notes}</p>
          </div>
        )
      )}
    </AIResultFrame>
  );
}
