import { useState } from "react";
import { Link } from "react-router-dom";
import { Plus, Search, ShieldCheck, ExternalLink, Calendar } from "lucide-react";
import { useAssessments } from "../hooks";
import { getAssessmentStatusBadge } from "../statusBadge";
import { useTargets } from "../../targets/hooks";
import { Button } from "../../../components/Button";
import { Badge } from "../../../components/Badge";
import { LoadingState, EmptyState, ErrorState } from "../../../components/StatusStates";
import { RequireRole } from "../../../auth/RequireRole";

export function AssessmentsPage() {
  const { data: assessments, isLoading, error, refetch } = useAssessments();
  const { data: targets } = useTargets();

  const [search, setSearch] = useState("");
  const [targetFilter, setTargetFilter] = useState<string>("all");

  const targetMap = new Map((targets || []).map((t) => [t.id, t]));

  const filteredAssessments = (assessments || []).filter((a) => {
    const matchesTarget = targetFilter === "all" || a.target_id === targetFilter;
    const targetName = targetMap.get(a.target_id)?.name || "";
    const q = search.toLowerCase();
    const matchesSearch = a.name.toLowerCase().includes(q) || targetName.toLowerCase().includes(q);
    return matchesTarget && matchesSearch;
  });

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-slate-900 dark:text-white">Security Assessments</h1>
          <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-400 mt-1">
            Reconnaissance cycles, vulnerability evaluations, and test executions across approved targets.
          </p>
        </div>
        <RequireRole roles={["admin", "assessor"]}>
          <Link to="/assessments/new">
            <Button size="sm">
              <Plus className="mr-1.5 h-3.5 w-3.5" />
              New Assessment
            </Button>
          </Link>
        </RequireRole>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-3.5 top-2.5 h-4 w-4 text-slate-500 dark:text-slate-400" />
          <input
            type="text"
            placeholder="Search assessments by name or target..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full rounded-xl bg-surface-inset pl-10 pr-4 py-2 text-sm text-slate-900 dark:text-slate-100 placeholder-slate-400 dark:placeholder-slate-500 transition-colors focus:bg-surface-elevated focus:outline-none focus:ring-2 focus:ring-cyan-500/30"
          />
        </div>
        <select
          value={targetFilter}
          onChange={(e) => setTargetFilter(e.target.value)}
          className="rounded-xl bg-surface-inset px-3.5 py-2 text-sm text-slate-900 dark:text-slate-100 transition-colors focus:bg-surface-elevated focus:outline-none focus:ring-2 focus:ring-cyan-500/30"
        >
          <option value="all">All Targets</option>
          {targets?.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
            </option>
          ))}
        </select>
      </div>

      {isLoading && <LoadingState message="Loading assessments..." />}
      {error && <ErrorState title="Failed to load assessments" error={error} onRetry={() => refetch()} />}

      {!isLoading && !error && filteredAssessments.length === 0 && (
        <EmptyState
          title={search || targetFilter !== "all" ? "No matching assessments" : "No assessments created"}
          description={
            search || targetFilter !== "all"
              ? "Try adjusting your search query or target filter."
              : "Launch a new security assessment cycle on an approved target."
          }
        />
      )}

      {!isLoading && !error && filteredAssessments.length > 0 && (
        <div className="rounded-2xl bg-surface overflow-hidden">
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-xs">
              <thead className="bg-surface-inset text-slate-600 dark:text-slate-400">
                <tr>
                  <th className="px-5 py-3.5 font-semibold uppercase tracking-wider">Assessment Name</th>
                  <th className="px-5 py-3.5 font-semibold uppercase tracking-wider">Associated Target</th>
                  <th className="px-5 py-3.5 font-semibold uppercase tracking-wider">Status</th>
                  <th className="px-5 py-3.5 font-semibold uppercase tracking-wider">Created At</th>
                  <th className="px-5 py-3.5 font-semibold uppercase tracking-wider text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/80 dark:divide-white/[0.04] text-slate-700 dark:text-slate-300">
                {filteredAssessments.map((a) => {
                  const targetObj = targetMap.get(a.target_id);
                  const statusBadge = getAssessmentStatusBadge(a.status);

                  return (
                    <tr key={a.id} className="hover:bg-surface-elevated/60 transition-colors">
                      <td className="px-5 py-3.5 font-medium text-slate-900 dark:text-slate-100">
                        <Link
                          to={`/assessments/${a.id}`}
                          className="text-sm font-semibold text-cyan-700 hover:text-cyan-800 dark:text-cyan-400 dark:hover:text-cyan-300 hover:underline"
                        >
                          {a.name}
                        </Link>
                      </td>
                      <td className="px-5 py-3.5">
                        {targetObj ? (
                          <div>
                            <Link
                              to={`/targets/${targetObj.id}`}
                              className="text-xs font-medium text-slate-800 hover:text-cyan-700 dark:text-slate-200 dark:hover:text-cyan-300 flex items-center gap-1.5"
                            >
                              <ShieldCheck className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400 shrink-0" />
                              <span>{targetObj.name}</span>
                            </Link>
                            <p className="text-xs font-mono text-slate-500 dark:text-slate-400 truncate max-w-xs mt-0.5">
                              {targetObj.base_url}
                            </p>
                          </div>
                        ) : (
                          <span className="text-xs text-slate-500 font-mono">{a.target_id}</span>
                        )}
                      </td>
                      <td className="px-5 py-3.5">
                        <Badge variant={statusBadge.variant} size="sm">
                          {statusBadge.label}
                        </Badge>
                      </td>
                      <td className="px-5 py-3.5 text-xs text-slate-600 dark:text-slate-400 font-mono tabular-nums">
                        <span className="flex items-center gap-1.5">
                          <Calendar className="h-3.5 w-3.5 text-slate-400 dark:text-slate-500" />
                          <span>{new Date(a.created_at).toLocaleDateString()}</span>
                        </span>
                      </td>
                      <td className="px-5 py-3 text-right">
                        <Link to={`/assessments/${a.id}`}>
                          <Button size="sm" variant="ghost" title="Open assessment workspace">
                            <ExternalLink className="h-3.5 w-3.5 mr-1.5" />
                            Open
                          </Button>
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
