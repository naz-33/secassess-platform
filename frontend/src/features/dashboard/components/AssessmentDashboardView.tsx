import { useMemo } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Sparkles,
  Activity,
  Server,
  Radar,
  ArrowRight,
} from "lucide-react";
import { useAssessmentDashboard } from "../hooks";
import { adminApi } from "../api";
import { SeverityDistributionChart, CategoryDistributionChart } from "./DashboardCharts";
import { LoadingState, ErrorState } from "../../../components/StatusStates";
import { Badge } from "../../../components/Badge";
import { RequireRole } from "../../../auth/RequireRole";
import { useAuth } from "../../../auth/AuthContext";
import type { UserRead } from "../../../api/types";

interface AssessmentDashboardViewProps {
  assessmentId: string;
  onNavigateTab?: (tab: "overview" | "scans" | "assets" | "findings" | "reports") => void;
}

const SCAN_TOOLS = ["nmap", "dns", "whatweb", "sslscan", "zap", "curl"] as const;

export function AssessmentDashboardView({ assessmentId, onNavigateTab }: AssessmentDashboardViewProps) {
  const { user: currentUser, role } = useAuth();
  const { data, isLoading, error, refetch } = useAssessmentDashboard(assessmentId);
  const { data: users } = useQuery<UserRead[]>({
    queryKey: ["admin", "users", 100, 0],
    queryFn: () => adminApi.listUsers(100, 0),
    enabled: role === "admin",
  });

  const userMap = useMemo(() => {
    const map = new Map<string, string>();
    if (currentUser) {
      map.set(currentUser.id, currentUser.name || currentUser.email);
    }
    if (users) {
      for (const u of users) {
        map.set(u.id, u.name || u.email);
      }
    }
    return map;
  }, [currentUser, users]);

  if (isLoading) {
    return <LoadingState message="Loading assessment security dashboard..." />;
  }

  if (error || !data) {
    return (
      <ErrorState
        title="Failed to load dashboard metrics"
        error={error}
        onRetry={() => refetch()}
      />
    );
  }

  const {
    findings,
    assets,
    scans,
    ai,
    recent_activity,
    reports,
  } = data;

  const totalFindings = findings.total || 0;
  const unverifiedCount = findings.unverified_count || 0;
  const confirmedCount = findings.verified_count || 0;
  const progressPercent = Math.round(findings.verification_progress * 100);

  const hosts = assets.by_type?.host || 0;
  const ports = assets.by_type?.port || 0;
  const services = assets.by_type?.service || 0;
  const endpoints = assets.by_type?.endpoint || 0;

  const completedScans = scans.by_status?.completed || 0;
  const failedScans = scans.by_status?.failed || 0;

  const formatSentenceCase = (value: string) => {
    const normalized = value.replace(/_/g, " ").trim();
    return normalized ? normalized.charAt(0).toUpperCase() + normalized.slice(1).toLowerCase() : "";
  };

  return (
    <div className="space-y-4">
      {/* a) Unverified-findings banner */}
      {unverifiedCount > 0 && (
        <div
          role="alert"
          className="rounded-xl border-l-4 border-amber-500 dark:border-amber-400 bg-amber-500/10 px-4 py-3 text-amber-900 dark:text-amber-100 flex items-center gap-3"
        >
          <AlertTriangle className="h-5 w-5 text-amber-600 dark:text-amber-400 shrink-0" />
          <div className="text-sm">
            <span className="font-semibold text-amber-800 dark:text-amber-300">
              {unverifiedCount} {unverifiedCount === 1 ? "finding has" : "findings have"} not been verified.
            </span>{" "}
            They are not confirmed vulnerabilities. Verification by an authorized assessor is required before inclusion in official reports.
          </div>
        </div>
      )}

      {/* b) Stat row */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="rounded-xl bg-surface p-4">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
            Total Findings
          </span>
          <p className="text-2xl font-extrabold text-slate-900 dark:text-white mt-1.5 tabular-nums">{totalFindings}</p>
          <span className="text-xs text-slate-600 dark:text-slate-400 mt-0.5 block">Candidate + Confirmed</span>
        </div>

        <div className="rounded-xl bg-surface p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
              Confirmed
            </span>
            <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
          </div>
          <p className="text-2xl font-extrabold text-emerald-600 dark:text-emerald-400 mt-1.5 tabular-nums">{confirmedCount}</p>
          <span className="text-xs text-slate-600 dark:text-slate-400 mt-0.5 block">Official vulnerabilities</span>
        </div>

        <div className="rounded-xl bg-surface p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
              Unverified
            </span>
            <Clock className="h-4 w-4 text-amber-600 dark:text-amber-400" />
          </div>
          <p className="text-2xl font-extrabold text-amber-600 dark:text-amber-400 mt-1.5 tabular-nums">{unverifiedCount}</p>
          <span className="text-xs text-slate-600 dark:text-slate-400 mt-0.5 block">Pending review</span>
        </div>

        <div className="rounded-xl bg-surface p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
              Verification
            </span>
            <span className="text-sm font-bold text-cyan-700 dark:text-cyan-400 tabular-nums">{progressPercent}%</span>
          </div>
          <p className="text-sm font-semibold text-slate-800 dark:text-slate-200 mt-2 tabular-nums">
            {confirmedCount} of {totalFindings} verified
          </p>
          <div className="w-full bg-surface-inset rounded-full h-2 mt-2 overflow-hidden">
            <div
              className="bg-cyan-600 dark:bg-cyan-400 h-2 rounded-full transition-all duration-300"
              style={{ width: `${progressPercent}%` }}
            />
          </div>
        </div>
      </div>

      {/* c) Two-column charts row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <SeverityDistributionChart
          confirmedBySeverity={findings.confirmed_by_effective_severity || {}}
        />
        <CategoryDistributionChart
          confirmedByCategory={findings.confirmed_by_category || {}}
        />
      </div>

      {/* d) Three compact summary cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-start">
        {/* Coverage */}
        <div className="rounded-xl bg-surface p-4 space-y-3">
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center space-x-2">
                <Server className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">Coverage</h3>
              </div>
              <span className="text-xs font-mono bg-surface-elevated px-2 py-0.5 rounded text-slate-700 dark:text-slate-300 tabular-nums">
                {assets.total} assets
              </span>
            </div>
            <p className="text-xs text-slate-700 dark:text-slate-300 tabular-nums">
              {hosts} {hosts === 1 ? "host" : "hosts"} · {ports} {ports === 1 ? "port" : "ports"} ·{" "}
              {services} {services === 1 ? "service" : "services"} · {endpoints}{" "}
              {endpoints === 1 ? "endpoint" : "endpoints"}
            </p>
          </div>
          {onNavigateTab && (
            <button
              type="button"
              onClick={() => onNavigateTab("assets")}
              className="text-xs font-medium text-cyan-700 hover:text-cyan-800 dark:text-cyan-400 dark:hover:text-cyan-300 inline-flex items-center space-x-1 w-fit"
            >
              <span>Explore all assets</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        {/* Scans */}
        <div className="rounded-xl bg-surface p-4 space-y-3">
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center space-x-2">
                <Radar className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">Scans</h3>
              </div>
              <span className="text-xs text-slate-700 dark:text-slate-300 tabular-nums">
                {completedScans} completed, {failedScans} failed
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {SCAN_TOOLS.map((tool) => {
                const count = scans.by_tool?.[tool] || 0;
                return (
                  <span
                    key={tool}
                    className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-mono tabular-nums ${
                      count === 0
                        ? "bg-amber-500/10 text-amber-800 dark:text-amber-300/80"
                        : "bg-surface-elevated text-slate-800 dark:text-slate-200"
                    }`}
                  >
                    <span>{tool}</span>
                    <span className={count === 0 ? "text-amber-700 dark:text-amber-400/80" : "text-cyan-700 dark:text-cyan-400"}>
                      {count}
                    </span>
                  </span>
                );
              })}
            </div>
          </div>
          {onNavigateTab && (
            <button
              type="button"
              onClick={() => onNavigateTab("scans")}
              className="text-xs font-medium text-cyan-700 hover:text-cyan-800 dark:text-cyan-400 dark:hover:text-cyan-300 inline-flex items-center space-x-1 w-fit"
            >
              <span>View scan logs</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        {/* Next steps (AI Posture + Report merged) */}
        <div className="rounded-xl bg-surface p-4 space-y-3">
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center space-x-2">
                <Sparkles className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">Next steps</h3>
              </div>
              {reports && (
                <Badge variant={reports.status === "completed" ? "success" : "info"}>
                  v{reports.version} ({reports.format.toUpperCase()})
                </Badge>
              )}
            </div>
            <div className="space-y-1 text-xs text-slate-700 dark:text-slate-300">
              <div className="flex justify-between">
                <span className="text-slate-600 dark:text-slate-400">Analyses run</span>
                <span className="font-semibold text-slate-900 dark:text-slate-200 tabular-nums">
                  {ai.total} ({ai.approved_count} approved)
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-600 dark:text-slate-400">Executive summary ready</span>
                <span className="font-semibold text-slate-900 dark:text-slate-200">
                  {ai.has_approved_executive_summary ? "Yes" : "No"}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-600 dark:text-slate-400">Report status</span>
                <span className="font-semibold text-slate-900 dark:text-slate-200">
                  {reports ? formatSentenceCase(reports.status) : "No report yet"}
                </span>
              </div>
            </div>
          </div>
          {onNavigateTab && !reports && (
            <RequireRole roles={["admin", "assessor"]}>
              <button
                type="button"
                onClick={() => onNavigateTab("reports")}
                className="text-xs font-medium text-cyan-700 hover:text-cyan-800 dark:text-cyan-400 dark:hover:text-cyan-300 inline-flex items-center space-x-1 w-fit"
              >
                <span>Generate report</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </RequireRole>
          )}
        </div>
      </div>

      {/* e) Recent Assessment Activity (latest 3 items) */}
      <div className="rounded-xl bg-surface p-4 space-y-2">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Activity className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
            <h3 className="text-sm font-bold text-slate-900 dark:text-white">Recent Assessment Activity</h3>
          </div>
          <RequireRole roles={["admin"]}>
            <Link
              to="/audit"
              className="text-xs font-medium text-cyan-700 hover:text-cyan-800 dark:text-cyan-400 dark:hover:text-cyan-300 inline-flex items-center space-x-1"
            >
              <span>View all</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </RequireRole>
        </div>

        {recent_activity && recent_activity.length > 0 ? (
          <div className="divide-y divide-slate-200/80 dark:divide-white/[0.04] text-xs">
            {recent_activity.slice(0, 3).map((act) => {
              const actorLabel = act.user_id
                ? userMap.get(act.user_id) || `user ${act.user_id.slice(0, 8)}`
                : null;
              return (
                <div key={act.id} className="py-2 flex items-center justify-between gap-2">
                  <div className="truncate">
                    <span className="font-mono text-cyan-700 dark:text-cyan-400 font-medium">{act.action}</span>
                    {actorLabel && (
                      <span className="text-slate-600 dark:text-slate-400 ml-2">by {actorLabel}</span>
                    )}
                  </div>
                  <span className="text-slate-500 font-mono text-[11px] shrink-0">
                    {new Date(act.created_at).toLocaleString()}
                  </span>
                </div>
              );
            })}
          </div>
        ) : (
          <p className="py-2 text-xs text-slate-500">
            No recent activity recorded.
          </p>
        )}
      </div>
    </div>
  );
}
