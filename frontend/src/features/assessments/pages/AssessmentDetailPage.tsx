import { useState, useEffect } from "react";
import { useParams, useNavigate, useSearchParams, Link } from "react-router-dom";
import {
  ArrowLeft,
  Radar,
  Server,
  Layers,
  FileText,
  Activity,
  Terminal,
  Download,
  CheckCircle2,
  Archive,
  RotateCcw,
  AlertCircle,
} from "lucide-react";
import {
  useAssessment,
  useAssessmentScans,
  useAssessmentAssets,
  useUpdateAssessmentStatus,
} from "../hooks";
import { getAssessmentStatusBadge } from "../statusBadge";
import { useTarget } from "../../targets/hooks";
import { Badge } from "../../../components/Badge";
import { Button } from "../../../components/Button";
import { LoadingState, ErrorState } from "../../../components/StatusStates";
import { ScanLauncher } from "../../scans/components/ScanLauncher";
import { ScansList } from "../../scans/components/ScansList";
import { AssetsTable } from "../../assets/components/AssetsTable";
import { RequireRole } from "../../../auth/RequireRole";
import { useAuth } from "../../../auth/AuthContext";
import { FindingsListPage } from "../../findings/pages/FindingsListPage";
import { useFindingsSummary } from "../../findings/hooks";
import { useAssessmentDashboard } from "../../dashboard/hooks";
import { reportsApi } from "../../dashboard/api";
import { AssessmentDashboardView } from "../../dashboard/components/AssessmentDashboardView";
import { AssessmentReportsView } from "../../reports/components/AssessmentReportsView";

export function AssessmentDetailPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  type TabType = "overview" | "scans" | "assets" | "findings" | "reports";
  const requestedTab = (searchParams.get("tab") as TabType) || "overview";
  const [activeTab, setActiveTab] = useState<TabType>(requestedTab);

  useEffect(() => {
    if (requestedTab && ["overview", "scans", "assets", "findings", "reports"].includes(requestedTab)) {
      setActiveTab(requestedTab);
    }
  }, [requestedTab]);

  const handleTabChange = (tab: TabType) => {
    setActiveTab(tab);
    const p = new URLSearchParams(searchParams);
    if (tab === "overview") {
      p.delete("tab");
    } else {
      p.set("tab", tab);
    }
    setSearchParams(p);
  };

  const { role } = useAuth();
  const canPerformActions = role === "admin" || role === "assessor";
  const [isDownloadingReport, setIsDownloadingReport] = useState(false);

  const { data: assessment, isLoading, error, refetch } = useAssessment(id);
  const { data: target } = useTarget(assessment?.target_id);
  const { data: scans } = useAssessmentScans(id);
  const { data: assets } = useAssessmentAssets(id);
  const { data: findingsSummary } = useFindingsSummary(id);
  const { data: dashboard } = useAssessmentDashboard(id);
  const updateStatusMutation = useUpdateAssessmentStatus(id || "");


  if (isLoading) return <LoadingState message="Loading assessment..." />;
  if (error || !assessment) {
    return <ErrorState title="Failed to load assessment" error={error} onRetry={() => refetch()} />;
  }

  const activeScanCount = (scans || []).filter(
    (s) => s.status === "pending" || s.status === "running"
  ).length;

  const totalScans = scans?.length || 0;
  const totalAssets = assets?.length || 0;
  const totalFindings = findingsSummary?.total ?? 0;
  const unverifiedCount = findingsSummary?.unverified_count ?? 0;
  const latestReport = dashboard?.reports ?? null;

  const handleDownloadLatestReport = async () => {
    if (!latestReport) return;
    try {
      setIsDownloadingReport(true);
      const { blob, filename } = await reportsApi.downloadReport(latestReport.id);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename || `report_v${latestReport.version}.${latestReport.format}`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } finally {
      setIsDownloadingReport(false);
    }
  };

  const renderPrimaryHeaderAction = () => {
    if (totalScans === 0) {
      if (!canPerformActions) return null;
      return (
        <Button size="sm" onClick={() => handleTabChange("scans")}>
          Launch first scan
        </Button>
      );
    }
    if (unverifiedCount > 0) {
      if (!canPerformActions) return null;
      return (
        <Button size="sm" onClick={() => handleTabChange("findings")}>
          Review {unverifiedCount} {unverifiedCount === 1 ? "finding" : "findings"}
        </Button>
      );
    }
    if (!latestReport) {
      if (!canPerformActions) return null;
      return (
        <Button size="sm" onClick={() => handleTabChange("reports")}>
          Generate report
        </Button>
      );
    }
    if (latestReport.status === "completed") {
      return (
        <Button
          size="sm"
          isLoading={isDownloadingReport}
          onClick={handleDownloadLatestReport}
        >
          <Download className="h-3.5 w-3.5" />
          <span>Download report</span>
        </Button>
      );
    }
    return (
      <Button size="sm" variant="secondary" onClick={() => handleTabChange("reports")}>
        View report
      </Button>
    );
  };

  return (
    <div className="space-y-8 max-w-7xl mx-auto">
      {/* Header */}
      <div className="space-y-5">
        <button
          onClick={() => navigate("/assessments")}
          className="inline-flex items-center text-xs font-semibold uppercase tracking-wider text-slate-600 hover:text-cyan-700 dark:text-slate-400 dark:hover:text-cyan-300 transition-colors"
        >
          <ArrowLeft className="h-4 w-4 mr-1.5" />
          Back to Assessments
        </button>

        <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-3">
              <h1 className="text-3xl font-extrabold tracking-tight text-slate-900 dark:text-white">
                {assessment.name}
              </h1>
              <Badge variant={getAssessmentStatusBadge(assessment.status).variant}>
                {getAssessmentStatusBadge(assessment.status).label}
              </Badge>
              {activeScanCount > 0 && (
                <Badge variant="warning" icon={<Activity className="h-3.5 w-3.5 animate-spin" />}>
                  {activeScanCount} scan{activeScanCount > 1 ? "s" : ""} active
                </Badge>
              )}
              {canPerformActions && assessment.status === "in_progress" && (
                <Button
                  size="sm"
                  variant="secondary"
                  isLoading={updateStatusMutation.isPending}
                  onClick={() => updateStatusMutation.mutate({ status: "completed" })}
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  <span>Mark Completed</span>
                </Button>
              )}
              {canPerformActions && assessment.status === "completed" && (
                <>
                  <Button
                    size="sm"
                    variant="secondary"
                    isLoading={updateStatusMutation.isPending}
                    onClick={() => updateStatusMutation.mutate({ status: "in_progress" })}
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    <span>Reopen</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    isLoading={updateStatusMutation.isPending}
                    onClick={() => updateStatusMutation.mutate({ status: "archived" })}
                  >
                    <Archive className="h-3.5 w-3.5" />
                    <span>Archive</span>
                  </Button>
                </>
              )}
            </div>
            {target && (
              <p className="text-sm text-slate-700 dark:text-slate-300 mt-2 flex flex-wrap items-center gap-2">
                <span className="text-slate-500 dark:text-slate-400">Target:</span>
                <Link
                  to={`/targets/${target.id}`}
                  className="font-semibold text-cyan-700 hover:text-cyan-800 dark:text-cyan-400 dark:hover:text-cyan-300 hover:underline"
                >
                  {target.name}
                </Link>
                <span className="font-mono text-xs bg-surface px-2.5 py-0.5 rounded-md text-slate-700 dark:text-slate-300">
                  {target.base_url}
                </span>
              </p>
            )}
            {updateStatusMutation.isError && (
              <div
                role="alert"
                className="mt-3 rounded-lg bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-800 dark:text-rose-200 flex items-center gap-2"
              >
                <AlertCircle className="h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
                <span>
                  {(updateStatusMutation.error as any)?.message ||
                    "Could not update assessment status."}
                </span>
              </div>
            )}
          </div>

          {/* Interactive Analyst Workflow Stepper & Context-Aware Primary Action */}
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex flex-wrap items-center gap-1.5 bg-surface p-1.5 rounded-xl">
              <button
                type="button"
                onClick={() => handleTabChange("scans")}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-surface-elevated text-slate-800 dark:text-slate-200 hover:bg-surface-hover transition-colors"
              >
                {totalScans > 0 && (
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                )}
                <span>1. Scan</span>
                <span className="font-mono text-cyan-700 dark:text-cyan-400 tabular-nums">{totalScans}</span>
              </button>
              <span className="text-slate-400 dark:text-slate-600 text-xs" aria-hidden="true">→</span>
              <button
                type="button"
                onClick={() => handleTabChange("assets")}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-surface-elevated text-slate-800 dark:text-slate-200 hover:bg-surface-hover transition-colors"
              >
                {totalAssets > 0 && (
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                )}
                <span>2. Assets</span>
                <span className="font-mono text-cyan-700 dark:text-cyan-400 tabular-nums">{totalAssets}</span>
              </button>
              <span className="text-slate-400 dark:text-slate-600 text-xs" aria-hidden="true">→</span>
              <button
                type="button"
                onClick={() => handleTabChange("findings")}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                  unverifiedCount > 0
                    ? "bg-amber-500/20 text-amber-800 dark:text-amber-200 hover:bg-amber-500/30"
                    : "bg-surface-elevated text-slate-800 dark:text-slate-200 hover:bg-surface-hover"
                }`}
              >
                {totalFindings > 0 && unverifiedCount === 0 && (
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                )}
                <span>3. Triage</span>
                <span className="font-mono tabular-nums">
                  {unverifiedCount > 0 ? `${unverifiedCount} pending` : totalFindings}
                </span>
              </button>
              <span className="text-slate-400 dark:text-slate-600 text-xs" aria-hidden="true">→</span>
              <button
                type="button"
                onClick={() => handleTabChange("reports")}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-surface-elevated text-slate-800 dark:text-slate-200 hover:bg-surface-hover transition-colors"
              >
                {latestReport && (
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                )}
                <span>4. Report</span>
              </button>
            </div>

            {renderPrimaryHeaderAction()}
          </div>
        </div>
      </div>

      {/* Segmented Navigation Tabs (Borderless) */}
      <nav
        aria-label="Assessment sections"
        className="flex flex-wrap items-center gap-1.5 bg-surface p-1.5 rounded-xl w-fit"
      >
        <button
          onClick={() => handleTabChange("overview")}
          className={`flex items-center space-x-2 rounded-lg py-2 px-4 text-sm font-medium transition-colors ${
            activeTab === "overview"
              ? "bg-cyan-600 text-white dark:bg-cyan-500 dark:text-slate-950 font-semibold"
              : "text-slate-700 hover:bg-surface-elevated hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
          }`}
        >
          <Layers className="h-4 w-4" />
          <span>Overview</span>
        </button>

        <button
          onClick={() => handleTabChange("scans")}
          className={`flex items-center space-x-2 rounded-lg py-2 px-4 text-sm font-medium transition-colors ${
            activeTab === "scans"
              ? "bg-cyan-600 text-white dark:bg-cyan-500 dark:text-slate-950 font-semibold"
              : "text-slate-700 hover:bg-surface-elevated hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
          }`}
        >
          <Radar className="h-4 w-4" />
          <span>Scans ({totalScans})</span>
          {activeScanCount > 0 && (
            <span className="h-2 w-2 rounded-full bg-amber-400 animate-ping" />
          )}
        </button>

        <button
          onClick={() => handleTabChange("assets")}
          className={`flex items-center space-x-2 rounded-lg py-2 px-4 text-sm font-medium transition-colors ${
            activeTab === "assets"
              ? "bg-cyan-600 text-white dark:bg-cyan-500 dark:text-slate-950 font-semibold"
              : "text-slate-700 hover:bg-surface-elevated hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
          }`}
        >
          <Server className="h-4 w-4" />
          <span>Assets ({totalAssets})</span>
        </button>

        <button
          onClick={() => handleTabChange("findings")}
          className={`flex items-center space-x-2 rounded-lg py-2 px-4 text-sm font-medium transition-colors ${
            activeTab === "findings"
              ? "bg-cyan-600 text-white dark:bg-cyan-500 dark:text-slate-950 font-semibold"
              : "text-slate-700 hover:bg-surface-elevated hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
          }`}
        >
          <Terminal className="h-4 w-4" />
          <span>Findings ({totalFindings})</span>
          {unverifiedCount > 0 && (
            <span
              className={`text-xs font-semibold px-2 py-0.5 rounded-md tabular-nums ${
                activeTab === "findings"
                  ? "bg-white/20 text-white dark:bg-slate-950/20 dark:text-slate-950"
                  : "bg-amber-500/20 text-amber-800 dark:text-amber-300"
              }`}
            >
              {unverifiedCount} unverified
            </span>
          )}
        </button>

        <button
          onClick={() => handleTabChange("reports")}
          className={`flex items-center space-x-2 rounded-lg py-2 px-4 text-sm font-medium transition-colors ${
            activeTab === "reports"
              ? "bg-cyan-600 text-white dark:bg-cyan-500 dark:text-slate-950 font-semibold"
              : "text-slate-700 hover:bg-surface-elevated hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
          }`}
        >
          <FileText className="h-4 w-4" />
          <span>Reports</span>
        </button>
      </nav>

      {/* Tab Content */}
      {activeTab === "overview" && (
        <AssessmentDashboardView
          assessmentId={assessment.id}
          onNavigateTab={handleTabChange}
        />
      )}

      {activeTab === "scans" && (
        <div className="space-y-8">
          <RequireRole roles={["admin", "assessor"]}>
            <section className="space-y-4">
              <div className="flex items-center space-x-2.5">
                <Radar className="h-5 w-5 text-cyan-600 dark:text-cyan-400" />
                <h2 className="text-lg font-bold text-slate-900 dark:text-white">Trigger New Scan</h2>
              </div>
              <ScanLauncher assessmentId={assessment.id} defaultTarget={target?.base_url} />
            </section>
          </RequireRole>
          <ScansList assessmentId={assessment.id} />
        </div>
      )}

      {activeTab === "assets" && (
        <div className="space-y-6">
          <AssetsTable assessmentId={assessment.id} />
        </div>
      )}

      {activeTab === "findings" && (
        <div className="space-y-6">
          <FindingsListPage assessmentId={assessment.id} />
        </div>
      )}

      {activeTab === "reports" && (
        <div className="space-y-6">
          <AssessmentReportsView assessmentId={assessment.id} />
        </div>
      )}
    </div>
  );
}
