import { useState } from "react";
import { Link } from "react-router-dom";
import { Plus, Search, ExternalLink, Trash2, Shield } from "lucide-react";
import { useTargets, useDeleteTarget } from "../hooks";
import { Button } from "../../../components/Button";
import { Badge } from "../../../components/Badge";
import { LoadingState, EmptyState, ErrorState } from "../../../components/StatusStates";
import { ConfirmDialog } from "../../../components/Modal";
import { RequireRole } from "../../../auth/RequireRole";
import type { TargetRead } from "../../../api/types";

export function TargetsPage() {
  const { data: targets, isLoading, error, refetch } = useTargets();
  const deleteMutation = useDeleteTarget();

  const [search, setSearch] = useState("");
  const [targetToDelete, setTargetToDelete] = useState<TargetRead | null>(null);

  const filteredTargets = (targets || []).filter((t) => {
    const q = search.toLowerCase();
    return (
      t.name.toLowerCase().includes(q) ||
      t.base_url.toLowerCase().includes(q) ||
      (t.description && t.description.toLowerCase().includes(q))
    );
  });

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-slate-900 dark:text-white">Assessment Targets</h1>
          <p className="mt-1 text-xs sm:text-sm text-slate-600 dark:text-slate-400">
            Approved infrastructure and domain boundaries for automated reconnaissance and security testing.
          </p>
        </div>
        <RequireRole roles={["admin", "assessor"]}>
          <Link to="/targets/new">
            <Button size="sm">
              <Plus className="mr-1.5 h-3.5 w-3.5" />
              New Target
            </Button>
          </Link>
        </RequireRole>
      </div>

      {/* Scope Policy Guidance */}
      <div className="rounded-2xl bg-cyan-500/10 p-4 text-xs sm:text-sm text-cyan-900 dark:text-cyan-100/90 flex items-start gap-3">
        <Shield className="h-5 w-5 text-cyan-700 dark:text-cyan-400 shrink-0 mt-0.5" />
        <div>
          <span className="font-semibold text-cyan-800 dark:text-cyan-300">Scope Policy: </span>
          Only configure instructor-approved testing targets or authorized sandbox environments. Scans outside
          explicitly permitted boundaries are blocked by the backend scope engine.
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="flex items-center gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="pointer-events-none absolute left-3.5 top-2.5 h-4 w-4 text-slate-500 dark:text-slate-400" />
          <input
            type="text"
            placeholder="Search targets by name, URL, or description..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full rounded-xl bg-surface-inset py-2 pl-10 pr-4 text-sm text-slate-900 dark:text-slate-100 placeholder-slate-400 dark:placeholder-slate-500 transition-colors focus:bg-surface-elevated focus:outline-none focus:ring-2 focus:ring-cyan-500/30"
          />
        </div>
      </div>

      {isLoading && <LoadingState message="Loading registered targets..." />}
      {error && <ErrorState title="Failed to load targets" error={error} onRetry={() => refetch()} />}

      {!isLoading && !error && filteredTargets.length === 0 && (
        <EmptyState
          title={search ? "No matching targets" : "No targets configured"}
          description={
            search
              ? "No targets match your current search criteria."
              : "Create your first authorized security assessment target to define scope rules."
          }
        />
      )}

      {!isLoading && !error && filteredTargets.length > 0 && (
        <div className="rounded-2xl bg-surface overflow-hidden">
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-xs">
              <thead className="bg-surface-inset text-slate-600 dark:text-slate-400">
                <tr>
                  <th className="px-5 py-3.5 font-semibold uppercase tracking-wider">Target Name</th>
                  <th className="px-5 py-3.5 font-semibold uppercase tracking-wider">Base URL</th>
                  <th className="px-5 py-3.5 font-semibold uppercase tracking-wider">Scope Rules</th>
                  <th className="px-5 py-3.5 font-semibold uppercase tracking-wider">Authorization Note</th>
                  <th className="px-5 py-3.5 font-semibold uppercase tracking-wider text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/80 dark:divide-white/[0.04] text-slate-700 dark:text-slate-300">
                {filteredTargets.map((target) => (
                  <tr key={target.id} className="transition-colors hover:bg-surface-elevated/60">
                    <td className="px-5 py-3.5 font-medium text-slate-900 dark:text-slate-100">
                      <Link
                        to={`/targets/${target.id}`}
                        className="text-sm font-semibold text-cyan-700 hover:text-cyan-800 dark:text-cyan-400 dark:hover:text-cyan-300 hover:underline"
                      >
                        {target.name}
                      </Link>
                      {target.description && (
                        <p className="mt-0.5 line-clamp-1 text-xs font-normal text-slate-500 dark:text-slate-400">
                          {target.description}
                        </p>
                      )}
                    </td>
                    <td className="px-5 py-3.5 font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300">
                      <span className="break-all">{target.base_url}</span>
                    </td>
                    <td className="px-5 py-3.5 font-mono text-xs tabular-nums">
                      <Badge variant="neutral" size="sm">
                        {target.scope_items?.length || 0} items
                      </Badge>
                    </td>
                    <td className="max-w-xs truncate px-5 py-3.5 text-xs text-slate-600 dark:text-slate-400">
                      {target.authorization_note || "—"}
                    </td>
                    <td className="space-x-1 whitespace-nowrap px-5 py-3 text-right">
                      <Link to={`/targets/${target.id}`}>
                        <Button size="sm" variant="ghost" title="View details and scope">
                          <ExternalLink className="h-3.5 w-3.5" />
                        </Button>
                      </Link>
                      <RequireRole roles={["admin", "assessor"]}>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => setTargetToDelete(target)}
                          className="text-rose-600 hover:text-rose-700 dark:text-rose-400 dark:hover:text-rose-300"
                          title="Delete target"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </RequireRole>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Delete Confirmation Dialog */}
      {targetToDelete && (
        <ConfirmDialog
          isOpen={!!targetToDelete}
          onClose={() => setTargetToDelete(null)}
          onConfirm={() => {
            deleteMutation.mutate(targetToDelete.id, {
              onSettled: () => setTargetToDelete(null),
            });
          }}
          title="Delete Target"
          itemName={`${targetToDelete.name} (${targetToDelete.base_url})`}
          description="Are you sure you want to permanently delete this target? All associated scope rules and assessments will also be deleted."
          isLoading={deleteMutation.isPending}
        />
      )}
    </div>
  );
}
