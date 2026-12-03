import React, { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  Play,
  AlertTriangle,
  ShieldCheck,
  Radar,
  Globe,
  Loader2,
  CheckCircle2,
  XCircle,
} from "lucide-react";
import { fetchScanDetail } from "../../assessments/api";
import { useTriggerReconScan, useTriggerWebAssessment, useAssessmentScans } from "../../assessments/hooks";
import { Button } from "../../../components/Button";
import { Input } from "../../../components/Input";
import { Select } from "../../../components/Select";
import { Badge } from "../../../components/Badge";
import { useToast } from "../../../components/Toast";
import type { ScanRead, ScanStatus, ScanTool } from "../../../api/types";

export interface ScanLauncherProps {
  assessmentId: string;
  defaultTarget?: string;
  pollIntervalMs?: number;
}

interface ReconSequenceState {
  isRunning: boolean;
  steps: ScanTool[];
  currentStepIndex: number;
  currentTool: ScanTool | null;
  phase: "dispatching" | "polling" | null;
  currentScanStatus: ScanStatus | null;
  stepResults: Partial<Record<ScanTool, ScanStatus>>;
  error: string | null;
}

const INITIAL_RECON_SEQUENCE: ReconSequenceState = {
  isRunning: false,
  steps: [],
  currentStepIndex: 0,
  currentTool: null,
  phase: null,
  currentScanStatus: null,
  stepResults: {},
  error: null,
};

const RECON_TOOL_LABELS: Record<string, string> = {
  nmap: "Nmap Port & Service Scan",
  dns: "DNS Record Resolution",
};

const WEB_CATEGORIES = [
  { id: "security_headers", label: "Security configuration and HTTPS headers" },
  { id: "exposed_files", label: "Exposed files and sensitive directories" },
  { id: "information_disclosure", label: "Information disclosure & server banners" },
  { id: "session_management", label: "Session management (cookies, flags)" },
];

const DNS_RECORD_OPTION_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"];

const TERMINAL_SCAN_STATUSES = new Set<ScanStatus>(["completed", "failed", "rejected"]);

function waitWithAbort(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(new DOMException("Aborted", "AbortError"));
      return;
    }
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException("Aborted", "AbortError"));
    };
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

export function ScanLauncher({
  assessmentId,
  defaultTarget = "",
  pollIntervalMs = 2000,
}: ScanLauncherProps) {
  const queryClient = useQueryClient();
  const toast = useToast();

  // Reconnaissance card state
  const [runNmap, setRunNmap] = useState(true);
  const [runDns, setRunDns] = useState(true);
  const [customTarget, setCustomTarget] = useState(defaultTarget);
  const hasEditedTargetRef = useRef(false);
  const [topPorts, setTopPorts] = useState(100);
  const [timing, setTiming] = useState("-T3");
  const [serviceVersion, setServiceVersion] = useState(true);
  const [dnsRecordTypes, setDnsRecordTypes] = useState<string[]>(["A", "AAAA", "MX", "NS"]);
  const [reconSequence, setReconSequence] = useState<ReconSequenceState>(INITIAL_RECON_SEQUENCE);

  // Web application assessment card state
  const [selectedCategories, setSelectedCategories] = useState<string[]>(
    WEB_CATEGORIES.map((category) => category.id)
  );
  const [includeZap, setIncludeZap] = useState(true);
  const [spiderMaxDepth, setSpiderMaxDepth] = useState(2);
  const [spiderMaxDuration, setSpiderMaxDuration] = useState(2);
  const [webError, setWebError] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const abortControllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      abortControllerRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (!hasEditedTargetRef.current && defaultTarget) {
      setCustomTarget(defaultTarget);
    }
  }, [defaultTarget]);

  const { data: scans } = useAssessmentScans(assessmentId);
  const isAnyScanRunning = (scans || []).some(
    (scan) => scan.status === "pending" || scan.status === "running"
  );

  const reconMutation = useTriggerReconScan(assessmentId);
  const webMutation = useTriggerWebAssessment(assessmentId);

  const isReconRunning = reconSequence.isRunning || reconMutation.isPending;
  const isWebRunning = webMutation.isPending;
  const isPipelineLocked = isAnyScanRunning || isReconRunning || isWebRunning;

  const pollScanUntilTerminal = async (
    initialScan: ScanRead,
    signal: AbortSignal
  ): Promise<ScanRead> => {
    let current = initialScan;
    while (!TERMINAL_SCAN_STATUSES.has(current.status)) {
      await waitWithAbort(pollIntervalMs, signal);
      current = await fetchScanDetail(assessmentId, current.id, signal);
      if (!mountedRef.current || signal.aborted) {
        throw new DOMException("Aborted", "AbortError");
      }
      setReconSequence((prev) => ({
        ...prev,
        currentScanStatus: current.status,
      }));
    }
    return current;
  };

  const handleReconSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    const steps: ScanTool[] = [];
    if (runNmap) steps.push("nmap");
    if (runDns) steps.push("dns");

    if (steps.length === 0 || isPipelineLocked) return;

    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;

    setReconSequence({
      isRunning: true,
      steps,
      currentStepIndex: 0,
      currentTool: steps[0],
      phase: "dispatching",
      currentScanStatus: null,
      stepResults: {},
      error: null,
    });

    try {
      const completedResults: Partial<Record<ScanTool, ScanStatus>> = {};

      for (let i = 0; i < steps.length; i += 1) {
        const tool = steps[i];
        if (!mountedRef.current || controller.signal.aborted) return;

        setReconSequence((prev) => ({
          ...prev,
          currentStepIndex: i,
          currentTool: tool,
          phase: "dispatching",
          currentScanStatus: null,
        }));

        const options: Record<string, unknown> =
          tool === "nmap"
            ? {
                top_ports: Number(topPorts),
                timing,
                service_version: serviceVersion,
              }
            : {
                record_types: dnsRecordTypes,
              };

        let createdScan: ScanRead;
        try {
          createdScan = await reconMutation.mutateAsync({
            tool,
            target: customTarget.trim() || undefined,
            options,
          });
        } catch (dispatchErr: unknown) {
          const message =
            dispatchErr instanceof Error
              ? dispatchErr.message
              : `Failed to dispatch ${tool.toUpperCase()} scan.`;
          if (mountedRef.current) {
            setReconSequence((prev) => ({
              ...prev,
              error: message,
            }));
          }
          return;
        }

        if (!mountedRef.current || controller.signal.aborted) return;

        setReconSequence((prev) => ({
          ...prev,
          phase: "polling",
          currentScanStatus: createdScan.status,
        }));

        let finalScan: ScanRead;
        try {
          finalScan = await pollScanUntilTerminal(createdScan, controller.signal);
        } catch (pollErr: unknown) {
          if (pollErr instanceof DOMException && pollErr.name === "AbortError") {
            return;
          }
          const message =
            pollErr instanceof Error
              ? pollErr.message
              : `Failed while polling ${tool.toUpperCase()} scan status.`;
          toast.error("Scan status polling failed", message);
          if (mountedRef.current) {
            setReconSequence((prev) => ({
              ...prev,
              error: message,
            }));
          }
          return;
        }

        completedResults[tool] = finalScan.status;
        if (mountedRef.current) {
          setReconSequence((prev) => ({
            ...prev,
            stepResults: { ...completedResults },
            currentScanStatus: finalScan.status,
          }));
        }

        await queryClient.invalidateQueries({ queryKey: ["scans", assessmentId] });

        if (finalScan.status === "rejected") {
          const reason = finalScan.error || "Target is outside authorized scope.";
          toast.error(`${tool.toUpperCase()} scan rejected`, reason);
          if (mountedRef.current) {
            setReconSequence((prev) => ({
              ...prev,
              error: reason,
            }));
          }
          return;
        }

        if (finalScan.status === "failed") {
          const hasNextStep = i < steps.length - 1;
          const failureReason = finalScan.error || `${tool.toUpperCase()} scan failed.`;
          if (hasNextStep) {
            toast.warning(
              `${tool.toUpperCase()} scan failed`,
              `${failureReason} Proceeding to ${RECON_TOOL_LABELS[steps[i + 1]]}.`
            );
          } else {
            toast.error(`${tool.toUpperCase()} scan failed`, failureReason);
          }
        } else if (i === steps.length - 1) {
          toast.success(
            "Reconnaissance completed",
            steps.length > 1
              ? "Nmap and DNS reconnaissance scans finished."
              : `${RECON_TOOL_LABELS[tool]} finished.`
          );
        }
      }
    } finally {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["scans", assessmentId] }),
        queryClient.invalidateQueries({ queryKey: ["assets", assessmentId] }),
        queryClient.invalidateQueries({ queryKey: ["dashboard", "assessment", assessmentId] }),
      ]);

      if (mountedRef.current) {
        setReconSequence((prev) => ({
          ...prev,
          isRunning: false,
          currentTool: null,
          phase: null,
          currentScanStatus: null,
        }));
      }
    }
  };

  const handleWebSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (selectedCategories.length < 3 || isPipelineLocked) return;

    setWebError(null);
    try {
      await webMutation.mutateAsync({
        categories: selectedCategories,
        include_zap: includeZap,
        zap_options: includeZap
          ? {
              spider_max_depth: Number(spiderMaxDepth),
              spider_duration_mins: Number(spiderMaxDuration),
              run_active_scan: false,
            }
          : {},
        options: {
          delay_ms: 250,
          max_requests: 50,
        },
      });
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to trigger web application assessment.";
      if (mountedRef.current) {
        setWebError(message);
      }
    }
  };

  const hasReconSelection = runNmap || runDns;
  const hasEnoughCategories = selectedCategories.length >= 3;

  return (
    <div className="space-y-5">
      {isAnyScanRunning && !reconSequence.isRunning && (
        <div
          role="status"
          className="rounded border border-amber-500/20 bg-amber-950/20 p-4 text-xs text-amber-200 flex items-center space-x-3"
        >
          <AlertTriangle className="h-5 w-5 text-amber-400 shrink-0" />
          <div>
            <span className="font-semibold text-amber-300">Scan pipeline locked: </span>
            A reconnaissance or web assessment is currently running for this target.
          </div>
        </div>
      )}

      {/* 1. RECONNAISSANCE CARD */}
      <form
        onSubmit={handleReconSubmit}
        className="rounded border border-white/[0.08] bg-[#11131A] p-5 space-y-4"
      >
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 border-b border-white/[0.08] pb-3">
          <div className="flex items-center space-x-2">
            <Radar className="h-4 w-4 text-sky-400 shrink-0" />
            <h3 className="text-xs font-bold uppercase tracking-[0.12em] text-slate-200">
              1. Reconnaissance
            </h3>
          </div>
          <span className="text-[11px] text-slate-400">
            Selected tools execute sequentially on this assessment
          </span>
        </div>

        {/* Tool Selection Checkboxes + Target Input */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-start">
          <div className="rounded border border-white/[0.08] bg-[#090A0F]/60 p-3.5 space-y-2.5">
            <span className="block text-xs font-semibold uppercase tracking-wider text-slate-300">
              Reconnaissance Scanners
            </span>
            <div className="space-y-2 text-xs text-slate-200">
              <label className="flex items-center cursor-pointer">
                <input
                  type="checkbox"
                  checked={runNmap}
                  onChange={(event) => setRunNmap(event.target.checked)}
                  disabled={isReconRunning}
                  className="mr-2.5 rounded text-sky-600 focus:ring-sky-500"
                />
                <span>Nmap Port &amp; Service Scan</span>
              </label>
              <label className="flex items-center cursor-pointer">
                <input
                  type="checkbox"
                  checked={runDns}
                  onChange={(event) => setRunDns(event.target.checked)}
                  disabled={isReconRunning}
                  className="mr-2.5 rounded text-sky-600 focus:ring-sky-500"
                />
                <span>DNS Record Resolution</span>
              </label>
            </div>
          </div>

          <Input
            label="Target Hostname / IP"
            placeholder={defaultTarget || "e.g. 127.0.0.1 or localhost"}
            value={customTarget}
            disabled={isReconRunning}
            onChange={(event) => {
              hasEditedTargetRef.current = true;
              setCustomTarget(event.target.value);
            }}
            hint="Scope enforcement is verified before dispatch."
          />
        </div>

        {/* Conditional Nmap Options */}
        {runNmap && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 rounded border border-white/[0.08] bg-[#090A0F]/60 p-4">
            <div>
              <label
                htmlFor="nmap-top-ports"
                className="block text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5"
              >
                Top Ports Count (1-1000)
              </label>
              <input
                id="nmap-top-ports"
                type="number"
                min={1}
                max={1000}
                value={topPorts}
                disabled={isReconRunning}
                onChange={(event) => setTopPorts(Number(event.target.value))}
                className="w-full rounded border border-slate-700 bg-[#090A0F] px-3 py-2 text-sm text-slate-100 disabled:opacity-50"
              />
            </div>
            <Select
              label="Timing Template"
              options={[
                { label: "-T0 (Paranoid)", value: "-T0" },
                { label: "-T1 (Sneaky)", value: "-T1" },
                { label: "-T2 (Polite)", value: "-T2" },
                { label: "-T3 (Normal - Recommended)", value: "-T3" },
                { label: "-T4 (Aggressive)", value: "-T4" },
              ]}
              value={timing}
              disabled={isReconRunning}
              onChange={(event) => setTiming(event.target.value)}
            />
            <label className="inline-flex items-center text-xs text-slate-300 cursor-pointer pt-5">
              <input
                type="checkbox"
                checked={serviceVersion}
                disabled={isReconRunning}
                onChange={(event) => setServiceVersion(event.target.checked)}
                className="mr-2 rounded text-sky-600 focus:ring-sky-500"
              />
              Service Version Detection (-sV)
            </label>
          </div>
        )}

        {/* Conditional DNS Options */}
        {runDns && (
          <div className="rounded border border-white/[0.08] bg-[#090A0F]/60 p-4">
            <span className="block text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
              DNS Query Types
            </span>
            <div className="flex flex-wrap gap-4 text-xs text-slate-300">
              {DNS_RECORD_OPTION_TYPES.map((type) => (
                <label key={type} className="inline-flex items-center cursor-pointer">
                  <input
                    type="checkbox"
                    checked={dnsRecordTypes.includes(type)}
                    disabled={isReconRunning}
                    onChange={(event) => {
                      setDnsRecordTypes(
                        event.target.checked
                          ? [...dnsRecordTypes, type]
                          : dnsRecordTypes.filter((current) => current !== type)
                      );
                    }}
                    className="mr-1.5 rounded text-sky-600 focus:ring-sky-500"
                  />
                  {type}
                </label>
              ))}
            </div>
          </div>
        )}

        {/* Sequential Execution Progress Feedback */}
        {reconSequence.isRunning && reconSequence.currentTool && (
          <div
            role="status"
            aria-live="polite"
            className="rounded border border-sky-500/30 bg-sky-950/20 p-3.5 text-xs text-sky-100 space-y-2"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center space-x-2">
                <Loader2 className="h-4 w-4 text-sky-400 animate-spin shrink-0" />
                <span className="font-semibold">
                  Step {reconSequence.currentStepIndex + 1} of {reconSequence.steps.length}:{" "}
                  {RECON_TOOL_LABELS[reconSequence.currentTool]}
                </span>
              </div>
              <Badge variant="info" size="sm">
                {reconSequence.phase === "dispatching"
                  ? "DISPATCHING"
                  : (reconSequence.currentScanStatus || "POLLING").toUpperCase()}
              </Badge>
            </div>
            <div className="flex flex-wrap items-center gap-2 pt-1">
              {reconSequence.steps.map((stepTool, idx) => {
                const doneStatus = reconSequence.stepResults[stepTool];
                const isActiveStep = idx === reconSequence.currentStepIndex;
                return (
                  <span
                    key={stepTool}
                    className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-mono ${
                      doneStatus === "completed"
                        ? "border-emerald-500/30 bg-emerald-950/30 text-emerald-300"
                        : doneStatus === "failed" || doneStatus === "rejected"
                        ? "border-rose-500/30 bg-rose-950/30 text-rose-300"
                        : isActiveStep
                        ? "border-sky-500/40 bg-sky-950/40 text-sky-200"
                        : "border-white/10 bg-white/[0.03] text-slate-400"
                    }`}
                  >
                    {doneStatus === "completed" && <CheckCircle2 className="h-3 w-3" />}
                    {(doneStatus === "failed" || doneStatus === "rejected") && (
                      <XCircle className="h-3 w-3" />
                    )}
                    {!doneStatus && isActiveStep && <Loader2 className="h-3 w-3 animate-spin" />}
                    <span>
                      {stepTool.toUpperCase()}:{" "}
                      {doneStatus
                        ? doneStatus.toUpperCase()
                        : isActiveStep
                        ? (reconSequence.currentScanStatus || "STARTING").toUpperCase()
                        : "QUEUED"}
                    </span>
                  </span>
                );
              })}
            </div>
          </div>
        )}

        {/* Recon Step Completion Summary (when finished) */}
        {!reconSequence.isRunning &&
          !reconSequence.error &&
          Object.keys(reconSequence.stepResults).length > 0 && (
            <div
              role="status"
              className="rounded border border-emerald-500/25 bg-emerald-950/15 p-3 text-xs text-emerald-200 flex flex-wrap items-center justify-between gap-2"
            >
              <div className="flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                <span>Reconnaissance sequence finished:</span>
                {Object.entries(reconSequence.stepResults).map(([tool, status]) => (
                  <Badge
                    key={tool}
                    variant={status === "completed" ? "success" : "danger"}
                    size="sm"
                  >
                    {tool.toUpperCase()}: {status?.toUpperCase()}
                  </Badge>
                ))}
              </div>
              <button
                type="button"
                onClick={() => setReconSequence(INITIAL_RECON_SEQUENCE)}
                className="text-[11px] text-slate-400 hover:text-slate-200"
              >
                Dismiss
              </button>
            </div>
          )}

        {/* Recon Error Alert */}
        {reconSequence.error && (
          <div
            role="alert"
            className="rounded border border-rose-500/30 bg-rose-950/25 p-3 text-xs text-rose-200 flex items-center justify-between gap-3"
          >
            <div className="flex items-center space-x-2">
              <XCircle className="h-4 w-4 text-rose-400 shrink-0" />
              <span>{reconSequence.error}</span>
            </div>
            <button
              type="button"
              onClick={() => setReconSequence((prev) => ({ ...prev, error: null }))}
              className="text-[11px] text-rose-300 hover:text-rose-100 shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pt-1">
          {!hasReconSelection ? (
            <p className="text-xs text-amber-300">
              Select at least one reconnaissance scanner to enable launch.
            </p>
          ) : (
            <span className="text-[11px] text-slate-400">
              {runNmap && runDns
                ? "Sequence: Nmap Port & Service Scan → DNS Record Resolution"
                : runNmap
                ? "Selected: Nmap Port & Service Scan"
                : "Selected: DNS Record Resolution"}
            </span>
          )}
          <Button
            type="submit"
            disabled={!hasReconSelection || isPipelineLocked}
            isLoading={isReconRunning}
          >
            <Play className="h-4 w-4 mr-1.5" />
            Launch Reconnaissance
          </Button>
        </div>
      </form>

      {/* 2. WEB APPLICATION SECURITY ASSESSMENT CARD */}
      <form
        onSubmit={handleWebSubmit}
        className="rounded border border-white/[0.08] bg-[#11131A] p-5 space-y-4"
      >
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 border-b border-white/[0.08] pb-3">
          <div className="flex items-center space-x-2">
            <Globe className="h-4 w-4 text-sky-400 shrink-0" />
            <h3 className="text-xs font-bold uppercase tracking-[0.12em] text-slate-200">
              2. Web Application Security Assessment
            </h3>
          </div>
          <span className="text-[11px] text-slate-400">
            HTTP security checks &amp; passive analysis
          </span>
        </div>

        <div className="rounded border border-sky-500/20 bg-sky-950/10 p-3 text-xs text-sky-200/90 flex items-start space-x-2">
          <ShieldCheck className="h-4 w-4 text-sky-400 shrink-0 mt-0.5" />
          <span>
            Active exploitation and destructive payloads remain disabled. Non-destructive HTTP probes and passive analysis run together against approved targets.
          </span>
        </div>

        <div className="rounded border border-white/[0.08] bg-[#090A0F]/60 p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="block text-xs font-semibold uppercase tracking-wider text-slate-400">
              Evaluation Categories
            </span>
            <span
              className={`text-[11px] font-mono ${
                hasEnoughCategories ? "text-slate-400" : "text-amber-300"
              }`}
            >
              {selectedCategories.length}/{WEB_CATEGORIES.length} selected (min 3 required)
            </span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs text-slate-300">
            {WEB_CATEGORIES.map((category) => (
              <label key={category.id} className="inline-flex items-center cursor-pointer">
                <input
                  type="checkbox"
                  checked={selectedCategories.includes(category.id)}
                  disabled={isWebRunning}
                  onChange={(event) => {
                    setSelectedCategories(
                      event.target.checked
                        ? [...selectedCategories, category.id]
                        : selectedCategories.filter((current) => current !== category.id)
                    );
                  }}
                  className="mr-2 rounded text-sky-600 focus:ring-sky-500"
                />
                {category.label}
              </label>
            ))}
          </div>
        </div>

        <div className="rounded border border-white/[0.08] bg-[#090A0F]/60 p-4 space-y-3">
          <label className="inline-flex items-center text-xs font-semibold text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={includeZap}
              disabled={isWebRunning}
              onChange={(event) => setIncludeZap(event.target.checked)}
              className="mr-2 rounded text-sky-600 focus:ring-sky-500"
            />
            Include OWASP ZAP Automated Scan
          </label>
          {includeZap && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2 border-t border-white/[0.08]">
              <div>
                <label
                  htmlFor="zap-spider-depth"
                  className="block text-xs text-slate-400 mb-1"
                >
                  Spider Max Depth (1-3)
                </label>
                <input
                  id="zap-spider-depth"
                  type="number"
                  min={1}
                  max={3}
                  value={spiderMaxDepth}
                  disabled={isWebRunning}
                  onChange={(event) => setSpiderMaxDepth(Number(event.target.value))}
                  className="w-full rounded border border-slate-700 bg-[#090A0F] px-3 py-2 text-xs text-slate-100 disabled:opacity-50"
                />
              </div>
              <div>
                <label
                  htmlFor="zap-spider-duration"
                  className="block text-xs text-slate-400 mb-1"
                >
                  Spider Duration (Minutes)
                </label>
                <input
                  id="zap-spider-duration"
                  type="number"
                  min={1}
                  max={5}
                  value={spiderMaxDuration}
                  disabled={isWebRunning}
                  onChange={(event) => setSpiderMaxDuration(Number(event.target.value))}
                  className="w-full rounded border border-slate-700 bg-[#090A0F] px-3 py-2 text-xs text-slate-100 disabled:opacity-50"
                />
              </div>
            </div>
          )}
        </div>

        {webError && (
          <div
            role="alert"
            className="rounded border border-rose-500/30 bg-rose-950/25 p-3 text-xs text-rose-200 flex items-center justify-between gap-3"
          >
            <div className="flex items-center space-x-2">
              <XCircle className="h-4 w-4 text-rose-400 shrink-0" />
              <span>{webError}</span>
            </div>
            <button
              type="button"
              onClick={() => setWebError(null)}
              className="text-[11px] text-rose-300 hover:text-rose-100 shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pt-1">
          {!hasEnoughCategories ? (
            <p className="text-xs text-amber-300">
              Select at least 3 evaluation categories to launch the web assessment.
            </p>
          ) : (
            <span className="text-[11px] text-slate-400">
              {includeZap
                ? "Runs HTTP security checks and OWASP ZAP automated scan together"
                : "Runs HTTP security checks only"}
            </span>
          )}
          <Button
            type="submit"
            disabled={!hasEnoughCategories || isPipelineLocked}
            isLoading={isWebRunning}
          >
            <Play className="h-4 w-4 mr-1.5" />
            Launch Web Assessment
          </Button>
        </div>
      </form>
    </div>
  );
}
