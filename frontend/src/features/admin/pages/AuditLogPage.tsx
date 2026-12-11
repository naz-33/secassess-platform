import { useState } from "react";
import { Filter, ChevronDown, ChevronRight } from "lucide-react";
import { useAuditLogs, useUsers } from "../../dashboard/hooks";
import { LoadingState, ErrorState, EmptyState } from "../../../components/StatusStates";
import { Button } from "../../../components/Button";
import type { AuditLogRead, UserRead } from "../../../api/types";

export function AuditLogPage() {
  const [actionInput, setActionInput] = useState("");
  const [userInput, setUserInput] = useState("");
  const [startDateInput, setStartDateInput] = useState("");
  const [endDateInput, setEndDateInput] = useState("");

  const [appliedFilters, setAppliedFilters] = useState<{
    action?: string;
    user_id?: string;
    start_date?: string;
    end_date?: string;
  }>({});

  const [page, setPage] = useState(1);
  const pageSize = 20;

  // Track expanded row ids
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  const { data: users } = useUsers();

  const { data: logs, isLoading, error, refetch } = useAuditLogs({
    action: appliedFilters.action,
    user_id: appliedFilters.user_id,
    start_date: appliedFilters.start_date,
    end_date: appliedFilters.end_date,
    limit: pageSize,
    offset: (page - 1) * pageSize,
  });

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({
      ...prev,
      [id]: !prev[id],
    }));
  };

  const handleApplyFilters = () => {
    setAppliedFilters({
      action: actionInput.trim() || undefined,
      user_id: userInput || undefined,
      start_date: startDateInput ? new Date(startDateInput).toISOString() : undefined,
      end_date: endDateInput ? new Date(endDateInput).toISOString() : undefined,
    });
    setPage(1);
  };

  const handleResetFilters = () => {
    setActionInput("");
    setUserInput("");
    setStartDateInput("");
    setEndDateInput("");
    setAppliedFilters({});
    setPage(1);
  };

  if (isLoading) return <LoadingState message="Loading immutable security audit trail..." />;
  if (error) {
    return <ErrorState title="Failed to load audit logs" error={error} onRetry={() => refetch()} />;
  }

  // Pre-calculate user map
  const userMap = new Map<string, UserRead>((users || []).map((u: UserRead) => [u.id, u]));

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-extrabold tracking-tight text-slate-900 dark:text-white">
            Security Audit Trail
          </h1>
          <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-400">
            Tamper-evident system activity log recording authentication, scan dispatches, and verification decisions.
          </p>
        </div>
      </div>

      {/* Filters Toolbar */}
      <div className="rounded-2xl bg-surface p-5 space-y-4">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
          <Filter className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
          <span>Filter Audit Trail</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <div>
            <label htmlFor="audit-action-filter" className="block text-slate-700 dark:text-slate-300 font-medium mb-1.5">
              Action Type
            </label>
            <input
              id="audit-action-filter"
              type="text"
              placeholder="e.g. login, verify, scan"
              value={actionInput}
              onChange={(e) => setActionInput(e.target.value)}
              className="w-full bg-surface-inset rounded-xl px-3 py-2 text-slate-900 dark:text-slate-200 placeholder-slate-400 dark:placeholder-slate-500 transition-colors focus:bg-surface-elevated focus:outline-none focus:ring-2 focus:ring-cyan-500/30"
            />
          </div>

          <div>
            <label htmlFor="audit-user-filter" className="block text-slate-700 dark:text-slate-300 font-medium mb-1.5">
              Actor User
            </label>
            <select
              id="audit-user-filter"
              value={userInput}
              onChange={(e) => setUserInput(e.target.value)}
              className="w-full bg-surface-inset rounded-xl px-3 py-2 text-slate-900 dark:text-slate-200 transition-colors focus:bg-surface-elevated focus:outline-none focus:ring-2 focus:ring-cyan-500/30"
            >
              <option value="">All Users</option>
              {(users || []).map((u: UserRead) => (
                <option key={u.id} value={u.id}>
                  {u.name} ({u.email})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="audit-start-date" className="block text-slate-700 dark:text-slate-300 font-medium mb-1.5">
              From Date
            </label>
            <input
              id="audit-start-date"
              type="date"
              value={startDateInput}
              onChange={(e) => setStartDateInput(e.target.value)}
              className="w-full bg-surface-inset rounded-xl px-3 py-2 text-slate-900 dark:text-slate-200 transition-colors focus:bg-surface-elevated focus:outline-none focus:ring-2 focus:ring-cyan-500/30"
            />
          </div>

          <div>
            <label htmlFor="audit-end-date" className="block text-slate-700 dark:text-slate-300 font-medium mb-1.5">
              To Date
            </label>
            <input
              id="audit-end-date"
              type="date"
              value={endDateInput}
              onChange={(e) => setEndDateInput(e.target.value)}
              className="w-full bg-surface-inset rounded-xl px-3 py-2 text-slate-900 dark:text-slate-200 transition-colors focus:bg-surface-elevated focus:outline-none focus:ring-2 focus:ring-cyan-500/30"
            />
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            onClick={handleApplyFilters}
          >
            Apply Filter
          </Button>
          {(appliedFilters.action || appliedFilters.user_id || appliedFilters.start_date || appliedFilters.end_date || actionInput || userInput || startDateInput || endDateInput) && (
            <Button size="sm" variant="ghost" onClick={handleResetFilters}>
              Clear Filters
            </Button>
          )}
        </div>
      </div>

      {/* Logs Table (Read-Only) */}
      <div className="rounded-2xl bg-surface overflow-hidden">
        {logs && logs.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-surface-inset text-slate-600 dark:text-slate-400">
                <tr>
                  <th className="w-8 py-3.5 px-3"></th>
                  <th className="py-3.5 px-4 font-semibold uppercase tracking-wider">Timestamp</th>
                  <th className="py-3.5 px-4 font-semibold uppercase tracking-wider">Action</th>
                  <th className="py-3.5 px-4 font-semibold uppercase tracking-wider">User</th>
                  <th className="py-3.5 px-4 font-semibold uppercase tracking-wider">Audit Details Preview</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/80 dark:divide-white/[0.04] text-slate-700 dark:text-slate-300">
                {logs.map((log: AuditLogRead) => {
                  const isExpanded = expandedIds[log.id];
                  const actor = log.user_id ? userMap.get(log.user_id) : null;

                  return (
                    <tr
                      key={log.id}
                      onClick={() => toggleExpand(log.id)}
                      className="hover:bg-surface-elevated/60 transition-colors cursor-pointer"
                    >
                      <td className="py-3.5 px-3 text-slate-400 dark:text-slate-500">
                        {isExpanded ? (
                          <ChevronDown className="h-4 w-4" />
                        ) : (
                          <ChevronRight className="h-4 w-4" />
                        )}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap tabular-nums">
                        {new Date(log.created_at).toLocaleString()}
                      </td>
                      <td className="py-3.5 px-4 font-mono font-semibold text-cyan-700 dark:text-cyan-400">
                        {log.action}
                      </td>
                      <td className="py-3.5 px-4">
                        {actor ? (
                          <span className="font-medium text-slate-900 dark:text-slate-200">
                            {actor.name} <span className="font-mono text-slate-500 dark:text-slate-400 text-xs">({actor.email})</span>
                          </span>
                        ) : log.user_id ? (
                          <span className="font-mono text-slate-500 dark:text-slate-400 text-xs">
                            {log.user_id}
                          </span>
                        ) : (
                          <span className="text-slate-400 dark:text-slate-500 italic">System</span>
                        )}
                      </td>
                      <td className={`py-3.5 px-4 font-mono text-xs text-slate-600 dark:text-slate-400 ${isExpanded ? "whitespace-pre-wrap break-all" : "truncate max-w-md"}`}>
                        {/* Untrusted content rendered purely as text */}
                        <span>{log.detail || "—"}</span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState
            title="No audit logs matched"
            description="No security audit events match the specified filter criteria."
          />
        )}
      </div>
    </div>
  );
}
