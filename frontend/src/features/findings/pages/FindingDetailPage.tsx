import { useState } from "react";
import { useParams, useNavigate, Link } from "react-router-dom";
import {
  ArrowLeft,
  Bot,
  Sparkles,
  RefreshCw,
  Clock,
} from "lucide-react";
import { useFinding, useFindingVerifications, useFindingSeverityHistory } from "../hooks";
import { SeverityBadge, StatusBadge, SourceBadge } from "../components/FindingBadges";
import { VerificationForm } from "../components/VerificationForm";
import { VerificationTimeline } from "../components/VerificationTimeline";
import { SeverityOverrideForm } from "../components/SeverityOverrideForm";
import { SeverityHistoryTable } from "../components/SeverityHistoryTable";
import { EvidencePanel } from "../components/EvidencePanel";
import { ExplainFindingResult } from "../../ai/components/ExplainFindingResult";
import { AIErrorAlert } from "../../ai/components/AIErrorAlert";
import { useExplainFinding, useAIAnalysis, useAIAnalyses, useAIStatus } from "../../ai/hooks";
import { Button } from "../../../components/Button";
import { LoadingState, ErrorState } from "../../../components/StatusStates";
import { RequireRole } from "../../../auth/RequireRole";
import { useToast } from "../../../components/Toast";
import type { AIAnalysisRead } from "../../../api/types";
import { formatCategoryLabel } from "../../../utils/formatCategory";

export function FindingDetailPage() {
  const { assessmentId, findingId: routeFindingId, id } = useParams<{
    assessmentId?: string;
    findingId?: string;
    id?: string;
  }>();

  const findingId = routeFindingId || id;
  const navigate = useNavigate();
  const { success } = useToast();

  const { data: finding, isLoading, error, refetch } = useFinding(findingId);
  const { data: verifications } = useFindingVerifications(findingId);
  const { data: severityHistory } = useFindingSeverityHistory(findingId);

  const { data: aiStatus } = useAIStatus();
  const isAiConfigured = Boolean(aiStatus?.configured && aiStatus?.enabled);

  const effectiveAssessmentId = assessmentId || finding?.assessment_id;
  const { data: assessmentAnalyses } = useAIAnalyses(effectiveAssessmentId, { function: "explain" });
  const latestExistingExplain = (assessmentAnalyses || [])
    .filter((a) => a.finding_id === findingId)
    .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())[0];

  const explainMutation = useExplainFinding(findingId || "");
  const [explainAnalysis, setExplainAnalysis] = useState<AIAnalysisRead | null>(null);
  const [aiError, setAiError] = useState<unknown>(null);

  const activeAnalysisId = explainAnalysis?.id || latestExistingExplain?.id;
  const { data: updatedExplainAnalysis } = useAIAnalysis(activeAnalysisId);
  const displayedExplainAnalysis = updatedExplainAnalysis || explainAnalysis || latestExistingExplain;

  if (isLoading) return <LoadingState message="Loading finding details..." />;
  if (error || !finding) {
    return <ErrorState title="Failed to load finding" error={error} onRetry={() => refetch()} />;
  }

  const isAiProposed = finding.source === "ai";

  const handleExplain = async (force = false) => {
    try {
      setAiError(null);
      const res = await explainMutation.mutateAsync({ force });
      setExplainAnalysis(res);
      success(force ? "Explanation rerun triggered." : "AI explanation generated.");
    } catch (err: unknown) {
      setAiError(err);
    }
  };

  return (
    <div className="space-y-6">
      {/* Back button & Breadcrumbs */}
      <div>
        <button
          onClick={() => navigate(`/assessments/${effectiveAssessmentId}`)}
          className="inline-flex items-center text-xs font-semibold uppercase tracking-wider text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200 mb-2"
        >
          <ArrowLeft className="h-4 w-4 mr-1.5" />
          Back to Assessment
        </button>

        <nav className="flex items-center space-x-2 text-xs text-slate-500 dark:text-slate-400" aria-label="Breadcrumb">
          <Link to={`/assessments/${effectiveAssessmentId}`} className="hover:text-slate-900 dark:hover:text-slate-200 hover:underline">
            Assessment
          </Link>
          <span>/</span>
          <span>Findings</span>
          <span>/</span>
          <span className="font-mono text-cyan-700 dark:text-cyan-400">{finding.id.slice(0, 8)}...</span>
        </nav>
      </div>

      {/* Header Banner if AI-Sourced */}
      {isAiProposed && (
        <div
          role="alert"
          className="p-4 rounded-2xl bg-indigo-500/10 text-xs text-indigo-900 dark:text-indigo-100 flex items-start gap-3"
        >
          <Bot className="h-5 w-5 text-purple-600 dark:text-purple-400 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="space-y-1">
            <p className="font-bold uppercase tracking-wider text-purple-800 dark:text-purple-300">
              This finding was proposed by AI.
            </p>
            <p className="text-purple-800/90 dark:text-purple-200/90 font-medium">
              It is not a confirmed vulnerability until an assessor verifies it against technical evidence.
              {finding.ai_analysis_id && (
                <span className="block mt-1 font-mono text-[11px] text-purple-700 dark:text-purple-400">
                  Originating Analysis ID: {finding.ai_analysis_id}
                </span>
              )}
            </p>
          </div>
        </div>
      )}

      {/* Finding Header */}
      <div className="pb-2 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
          <div className="space-y-2">
            <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
              {finding.title}
            </h1>
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge status={finding.status} />
              <SeverityBadge severity={finding.effective_severity} />
              <SourceBadge source={finding.source} />
              <span className="text-xs text-slate-500">
                Category: <span className="text-slate-700 dark:text-slate-300">{formatCategoryLabel(finding.category)}</span>
              </span>
            </div>
          </div>

          {/* AI Explain Action */}
          <RequireRole roles={["admin", "assessor"]}>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => handleExplain(false)}
              disabled={!isAiConfigured || explainMutation.isPending || displayedExplainAnalysis?.status === "pending"}
              isLoading={explainMutation.isPending || displayedExplainAnalysis?.status === "pending"}
              title={!isAiConfigured ? "AI not configured on server" : "Generate deep technical explanation and remediation steps"}
              className="text-xs h-8"
            >
              <Sparkles className="h-3.5 w-3.5 text-purple-600 dark:text-purple-400 mr-1" />
              <span>Explain Finding</span>
            </Button>
          </RequireRole>
        </div>
      </div>

      {/* AI error alert if any */}
      {Boolean(aiError) && (
        <AIErrorAlert
          error={aiError}
          onRetry={() => handleExplain(false)}
          isRetrying={explainMutation.isPending}
          onDismiss={() => setAiError(null)}
        />
      )}

      {/* AI Explanation Panel */}
      {displayedExplainAnalysis?.status === "pending" && (
        <div role="status" className="p-4 rounded-2xl bg-indigo-500/10 text-xs text-indigo-800 dark:text-indigo-200 flex items-center gap-2.5">
          <Clock className="h-4 w-4 animate-spin text-indigo-600 dark:text-indigo-400 shrink-0" />
          <span>AI deep explanation and remediation guidance is generating in the background...</span>
        </div>
      )}

      {displayedExplainAnalysis?.status === "failed" && (
        <AIErrorAlert
          error={displayedExplainAnalysis.error}
          onRetry={() => handleExplain(true)}
          isRetrying={explainMutation.isPending}
        />
      )}

      {displayedExplainAnalysis?.status === "completed" && (
        <div className="space-y-2">
          <div className="flex justify-end">
            <Button
              size="sm"
              variant="ghost"
              onClick={() => handleExplain(true)}
              disabled={explainMutation.isPending}
              className="text-xs h-7 gap-1 text-purple-700 hover:text-purple-900 dark:text-purple-300 dark:hover:text-white"
            >
              <RefreshCw className={`h-3 w-3 mr-1 ${explainMutation.isPending ? "animate-spin" : ""}`} />
              <span>Rerun Explanation (force=true)</span>
            </Button>
          </div>
          <ExplainFindingResult analysis={displayedExplainAnalysis} />
        </div>
      )}

      {/* Details Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Left Column: Details, Remediation, Evidence */}
        <div className="xl:col-span-7 space-y-6">
          {/* Finding Details Card */}
          <div className="rounded-2xl bg-surface p-6 space-y-4">
            <h2 className="text-sm font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400">
              Technical Description
            </h2>
            <p className="text-xs text-slate-800 dark:text-slate-200 whitespace-pre-wrap leading-relaxed font-sans">
              {finding.description}
            </p>

            {/* Standard vulnerability tags */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2 text-xs">
              <div className="p-3 rounded-lg bg-surface-inset">
                <span className="text-[10px] text-slate-500 uppercase block font-mono">WSTG ID</span>
                <span className="font-mono text-slate-900 dark:text-slate-200 font-medium">{finding.wstg_id || "—"}</span>
              </div>
              <div className="p-3 rounded-lg bg-surface-inset">
                <span className="text-[10px] text-slate-500 uppercase block font-mono">OWASP Top 10</span>
                <span className="font-mono text-slate-900 dark:text-slate-200 font-medium">{finding.owasp_top10 || "—"}</span>
              </div>
              <div className="p-3 rounded-lg bg-surface-inset">
                <span className="text-[10px] text-slate-500 uppercase block font-mono">CWE</span>
                <span className="font-mono text-slate-900 dark:text-slate-200 font-medium">{finding.cwe || "—"}</span>
              </div>
              <div className="p-3 rounded-lg bg-surface-inset">
                <span className="text-[10px] text-slate-500 uppercase block font-mono">Fingerprint</span>
                <span className="font-mono text-slate-900 dark:text-slate-200 font-medium truncate block" title={finding.fingerprint || ""}>
                  {finding.fingerprint ? `${finding.fingerprint.slice(0, 10)}...` : "—"}
                </span>
              </div>
            </div>

            {/* Affected URL */}
            <div className="pt-2 text-xs">
              <span className="text-slate-500 dark:text-slate-400 uppercase text-[10px] font-mono block">Affected Asset / Endpoint:</span>
              <p className="font-mono text-cyan-700 dark:text-cyan-400 break-all bg-surface-inset p-3 rounded-lg mt-1">
                {finding.affected_url || "Target-wide or unassigned"}
              </p>
            </div>

            {/* Suggested Remediation */}
            {finding.remediation && (
              <div className="p-4 rounded-xl bg-surface-inset text-xs space-y-1">
                <span className="text-[10px] uppercase font-bold text-slate-600 dark:text-slate-400 block tracking-wider">
                  Suggested Remediation:
                </span>
                <p className="text-slate-700 dark:text-slate-300 whitespace-pre-wrap font-sans leading-relaxed">
                  {finding.remediation}
                </p>
              </div>
            )}
          </div>

          {/* Evidence Panel (Upload, Note, Safe Preview, Download) */}
          <EvidencePanel findingId={finding.id} evidences={finding.evidences} />

          {/* Verification Timeline */}
          <VerificationTimeline verifications={verifications || []} />
        </div>

        {/* Right Column: Verification Actions & Severity */}
        <div className="xl:col-span-5 space-y-6">
          {/* Verification Decision Form (Assessor/Admin only) */}
          <RequireRole
            roles={["admin", "assessor"]}
            fallback={
              <div className="p-5 rounded-2xl bg-surface text-xs text-slate-600 dark:text-slate-400">
                <p className="font-semibold text-slate-800 dark:text-slate-300">Read-Only Mode</p>
                <p className="text-[11px] mt-1">
                  You are logged in as a Viewer. Only Assessors and Administrators can record verification decisions or change severities.
                </p>
              </div>
            }
          >
            <VerificationForm finding={finding} />
          </RequireRole>

          {/* Severity & CVSS Override Form (Assessor/Admin only) */}
          <RequireRole roles={["admin", "assessor"]}>
            <SeverityOverrideForm finding={finding} />
          </RequireRole>

          {/* Severity Override History */}
          <SeverityHistoryTable history={severityHistory || []} />
        </div>
      </div>
    </div>
  );
}
