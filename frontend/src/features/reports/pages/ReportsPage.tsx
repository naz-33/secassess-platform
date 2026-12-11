import { Link } from "react-router-dom";
import { ArrowRight, Layers } from "lucide-react";
import { useAssessments } from "../../assessments/hooks";
import { LoadingState, ErrorState, EmptyState } from "../../../components/StatusStates";
import { Badge } from "../../../components/Badge";

export function ReportsPage() {
  const { data: assessments, isLoading, error, refetch } = useAssessments();

  if (isLoading) {
    return <LoadingState message="Loading assessments for report compilation..." />;
  }

  if (error || !assessments) {
    return (
      <ErrorState
        title="Failed to load assessments"
        error={error}
        onRetry={() => refetch()}
      />
    );
  }

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div className="space-y-1">
          <p className="text-xs font-semibold uppercase tracking-[0.14em] text-cyan-700 dark:text-cyan-400">
            Reporting Hub
          </p>
          <h1 className="text-2xl font-extrabold tracking-tight text-slate-900 dark:text-white">
            Assessment Reports
          </h1>
          <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-400">
            Compile immutable assessment deliverables (DOCX / PDF), inspect generation history, and download reports.
          </p>
        </div>
      </div>

      {/* Assessment Reports Navigator */}
      <div className="space-y-4">
        <h2 className="text-base font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
          <Layers className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
          <span>Select Assessment to View or Generate Reports</span>
        </h2>

        {assessments.length === 0 ? (
          <EmptyState
            title="No assessments available"
            description="Create an assessment first to compile reports."
          />
        ) : (
          <div className="rounded-2xl bg-surface overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-surface-inset text-slate-600 dark:text-slate-400">
                  <tr>
                    <th className="py-3.5 px-5 font-semibold uppercase tracking-wider">Assessment</th>
                    <th className="py-3.5 px-5 font-semibold uppercase tracking-wider">Status</th>
                    <th className="py-3.5 px-5 font-semibold uppercase tracking-wider">Created</th>
                    <th className="py-3.5 px-5 font-semibold uppercase tracking-wider text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/80 dark:divide-white/[0.04] text-slate-700 dark:text-slate-300">
                  {assessments.map((a) => (
                    <tr key={a.id} className="hover:bg-surface-elevated/60 transition-colors">
                      <td className="py-3.5 px-5 text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {a.name}
                      </td>
                      <td className="py-3.5 px-5">
                        <Badge
                          size="sm"
                          variant={a.status === "completed" ? "success" : "info"}
                        >
                          {a.status}
                        </Badge>
                      </td>
                      <td className="py-3.5 px-5 font-mono text-slate-600 dark:text-slate-400 tabular-nums">
                        {new Date(a.created_at).toLocaleDateString()}
                      </td>
                      <td className="py-3.5 px-5 text-right">
                        <Link
                          to={`/assessments/${a.id}?tab=reports`}
                          className="inline-flex items-center text-cyan-700 hover:text-cyan-800 dark:text-cyan-400 dark:hover:text-cyan-300 font-semibold"
                        >
                          <span>Manage Reports</span>
                          <ArrowRight className="h-3.5 w-3.5 ml-1" />
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
