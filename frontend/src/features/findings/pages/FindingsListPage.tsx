import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Terminal, Sparkles, AlertCircle, RefreshCw } from "lucide-react";
import { useFindings, useFindingsSummary } from "../hooks";
import { FindingsSummaryStrip } from "../components/FindingsSummaryStrip";
import { FindingsFilters, FindingsFilterValues } from "../components/FindingsFilters";
import { FindingsTable } from "../components/FindingsTable";
import { Button } from "../../../components/Button";
import { LoadingState, ErrorState } from "../../../components/StatusStates";
import { PrioritizeResult } from "../../ai/components/PrioritizeResult";
import { ExecutiveSummaryResult } from "../../ai/components/ExecutiveSummaryResult";
import { useSummarizeAndPrioritize, useAIStatus } from "../../ai/hooks";
import { RequireRole } from "../../../auth/RequireRole";
import { useToast } from "../../../components/Toast";
import type { FindingSeverity, FindingStatus, FindingSource, AIAnalysisRead } from "../../../api/types";
import { ApiError } from "../../../api/client";

interface FindingsListPageProps {
  assessmentId: string;
}

export function FindingsListPage({ assessmentId }: FindingsListPageProps) {
  const [searchParams, setSearchParams] = useSearchParams();
  const { success } = useToast();

  const { data: aiStatus } = useAIStatus();
  const isAiConfigured = Boolean(aiStatus?.configured && aiStatus?.enabled);

  const combinedAiMutation = useSummarizeAndPrioritize(assessmentId);

  const [activePrioritizeAnalysis, setActivePrioritizeAnalysis] = useState<AIAnalysisRead | null>(null);
  const [activeSummaryAnalysis, setActiveSummaryAnalysis] = useState<AIAnalysisRead | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  // Sync filters from URL query parameters
  const filterValues: FindingsFilterValues = {
    status: (searchParams.get("status") as FindingStatus) || "",
    effective_severity: (searchParams.get("effective_severity") as FindingSeverity) || "",
    category: searchParams.get("category") || "",
    source: (searchParams.get("source") as FindingSource) || "",
    scan_id: searchParams.get("scan_id") || "",
    verified_by: searchParams.get("verified_by") || "",
  };

  const updateFilters = (newVals: FindingsFilterValues) => {
    const params = new URLSearchParams(searchParams);
    if (newVals.status) params.set("status", newVals.status);
    else params.delete("status");

    if (newVals.effective_severity) params.set("effective_severity", newVals.effective_severity);
    else params.delete("effective_severity");

    if (newVals.category) params.set("category", newVals.category);
    else params.delete("category");

    if (newVals.source) params.set("source", newVals.source);
    else params.delete("source");

    if (newVals.scan_id) params.set("scan_id", newVals.scan_id);
    else params.delete("scan_id");

    if (newVals.verified_by) params.set("verified_by", newVals.verified_by);
    else params.delete("verified_by");

    setSearchParams(params);
  };

  const { data: findings, isLoading, error, refetch } = useFindings(assessmentId, {
    status: filterValues.status || undefined,
    effective_severity: filterValues.effective_severity || undefined,
    category: filterValues.category || undefined,
    source: filterValues.source || undefined,
    scan_id: filterValues.scan_id || undefined,
    verified_by: filterValues.verified_by || undefined,
  });

  const { data: summary, isLoading: summaryLoading } = useFindingsSummary(assessmentId);

  const categories = Array.from(new Set((findings || []).map((f) => f.category))).filter(Boolean);

  const handleSummaryAndPrioritize = async (force = false) => {
    try {
      setAiError(null);
      const res = await combinedAiMutation.mutateAsync({ force });
      setActiveSummaryAnalysis(res.summary);
      setActivePrioritizeAnalysis(res.prioritization);
      success(
        force
          ? "Executive summary & risk priorities regenerated (1 AI call)."
          : "Executive summary & risk priorities ready (1 AI call)."
      );
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setAiError(err.message);
      } else {
        setAiError("Failed to generate executive summary and risk prioritization.");
      }
    }
  };

  return (
    <div className="space-y-6">
      {/* Header and Assessment-Level AI Actions */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Terminal className="h-5 w-5 text-cyan-400" aria-hidden="true" />
            <span>Assessment Findings</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Security issues identified by automated scanners and assessor observations.
          </p>
        </div>

        {/* Combined AI Action Button (1 LLM call for both Summary & Risk Priorities) */}
        <RequireRole roles={["admin", "assessor"]}>
          <div className="flex items-center gap-2">
            <Button
              size="sm"
              variant="secondary"
              onClick={() => handleSummaryAndPrioritize(false)}
              disabled={!isAiConfigured || combinedAiMutation.isPending}
              isLoading={combinedAiMutation.isPending}
              title={
                !isAiConfigured
                  ? "AI not configured on server"
                  : "Generate executive summary and risk prioritization in a single AI call"
              }
            >
              <Sparkles className="h-4 w-4 text-cyan-400" />
              <span>Summary &amp; Prioritize Risks</span>
            </Button>
          </div>
        </RequireRole>
      </div>

      {/* AI error alert if any */}
      {aiError && (
        <div role="alert" className="p-3.5 rounded-xl border-l-4 border-rose-400 bg-rose-500/10 text-xs text-rose-200 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{aiError}</span>
          </div>
          <Button size="sm" variant="ghost" onClick={() => setAiError(null)} className="h-6 text-xs text-rose-300">
            Dismiss
          </Button>
        </div>
      )}

      {/* Active Combined AI Results */}
      {(activePrioritizeAnalysis || activeSummaryAnalysis) && (
        <div className="space-y-4">
          <div className="flex justify-end">
            <Button
              size="sm"
              variant="ghost"
              onClick={() => handleSummaryAndPrioritize(true)}
              disabled={combinedAiMutation.isPending}
              className="text-xs text-cyan-300 hover:text-white"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Regenerate Summary &amp; Risks (force=true)</span>
            </Button>
          </div>
          {activeSummaryAnalysis && (
            <ExecutiveSummaryResult analysis={activeSummaryAnalysis} />
          )}
          {activePrioritizeAnalysis && (
            <PrioritizeResult analysis={activePrioritizeAnalysis} assessmentId={assessmentId} />
          )}
        </div>
      )}

      {/* Summary strip with verification progress */}
      <FindingsSummaryStrip summary={summary} isLoading={summaryLoading} />

      {/* Filter toolbar */}
      <FindingsFilters
        values={filterValues}
        onChange={updateFilters}
        categories={categories}
      />

      {/* Table & states */}
      {isLoading ? (
        <LoadingState message="Loading assessment findings..." />
      ) : error ? (
        <ErrorState title="Failed to load findings" error={error} onRetry={() => refetch()} />
      ) : (
        <FindingsTable findings={findings || []} assessmentId={assessmentId} />
      )}
    </div>
  );
}
