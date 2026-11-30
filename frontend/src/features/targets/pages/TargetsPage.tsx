import { useState } from "react";
import { Link } from "react-router-dom";
import { Plus, Search, ShieldCheck, ExternalLink, Trash2 } from "lucide-react";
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
    <div className="space-y-5">
      <div className="flex flex-col gap-4 border-b border-white/10 pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="mb-1 text-[10px] font-semibold uppercase tracking-[0.16em] text-sky-400">01 / Reconnaissance</p>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">Assessment Targets</h1>
          <p className="mt-1 text-xs text-slate-400">
            Approved infrastructure and domain boundaries for automated reconnaissance and security testing.
          </p>
        </div>
        <RequireRole roles={["admin", "assessor"]}>
          <Link to="/targets/new">
            <Button size="sm" className="!rounded-md">
              <Plus className="mr-1.5 h-3.5 w-3.5" />
              New Target
            </Button>
          </Link>
        </RequireRole>
      </div>

      <div className="flex items-start gap-2.5 rounded-md border border-amber-700/60 bg-amber-950/15 p-3 text-xs leading-relaxed text-amber-100/80 shadow-none">
        <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
        <div className="min-w-0">
          <span className="font-semibold text-amber-300">Authorized Testing Boundary Notice:</span>{" "}
          Only configure instructor-approved testing targets (e.g. synthetic local environments, designated test ranges).
          Do not target public domain endpoints or unauthorized production servers.
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="flex items-center gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            placeholder="Search targets by name, URL, or description..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full rounded-md border border-white/10 bg-[#11131A] py-2 pl-9 pr-4 text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500/60 focus:outline-none focus:ring-1 focus:ring-sky-500/40"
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
        <div className="overflow-x-auto">
          <table className="min-w-full border-collapse text-left text-xs">
            <thead className="border-b border-white/10 text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-500">
              <tr>
                <th className="px-3 py-2.5">Target Name</th>
                <th className="px-3 py-2.5">Base URL</th>
                <th className="px-3 py-2.5">Scope Rules</th>
                <th className="px-3 py-2.5">Authorization Note</th>
                <th className="px-3 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="text-slate-300">
              {filteredTargets.map((target) => (
                <tr key={target.id} className="border-b border-white/[0.07] transition-colors hover:bg-white/[0.02]">
                  <td className="px-3 py-3 font-medium text-slate-100">
                    <Link
                      to={`/targets/${target.id}`}
                      className="text-cyan-400 hover:text-cyan-300 hover:underline"
                    >
                      {target.name}
                    </Link>
                    {target.description && (
                      <p className="mt-0.5 line-clamp-1 text-[11px] font-normal text-slate-500">
                        {target.description}
                      </p>
                    )}
                  </td>
                  <td className="px-3 py-3 font-mono text-[11px] tabular-nums text-slate-300">
                    <span className="break-all">{target.base_url}</span>
                  </td>
                  <td className="px-3 py-3 font-mono text-[11px] tabular-nums">
                    <Badge variant="neutral" size="sm" className="!rounded !border-white/10 !bg-white/[0.035] !px-1.5 !py-0.5 !text-[10px] !font-mono !font-normal !text-slate-400">
                      {target.scope_items?.length || 0} items
                    </Badge>
                  </td>
                  <td className="max-w-xs truncate px-3 py-3 text-[11px] text-slate-400">
                    {target.authorization_note || "—"}
                  </td>
                  <td className="space-x-1 whitespace-nowrap px-3 py-2 text-right">
                    <Link to={`/targets/${target.id}`}>
                      <Button size="sm" variant="ghost" className="!h-7 !w-7 !rounded !p-0" title="View details and scope">
                        <ExternalLink className="h-3.5 w-3.5" />
                      </Button>
                    </Link>
                    <RequireRole roles={["admin", "assessor"]}>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => setTargetToDelete(target)}
                        className="!h-7 !w-7 !rounded !p-0 text-rose-400 hover:text-rose-300"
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
