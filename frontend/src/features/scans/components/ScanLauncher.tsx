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
  SlidersHorizontal,
  ChevronDown,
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
  whatweb: "WhatWeb Technology Fingerprinter",
  sslscan: "SSLScan TLS/Cipher Inspector",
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
  const [runWhatweb, setRunWhatweb] = useState(true);
  const [runSslscan, setRunSslscan] = useState(true);
  const [customTarget, setCustomTarget] = useState(defaultTarget);
  const hasEditedTargetRef = useRef(false);
  const [topPorts, setTopPorts] = useState(100);
  const [timing, setTiming] = useState("-T3");
  const [serviceVersion, setServiceVersion] = useState(true);
  const [dnsRecordTypes, setDnsRecordTypes] = useState<string[]>(["A", "AAAA", "MX", "NS"]);
  const [whatwebAggression, setWhatwebAggression] = useState<1 | 3>(1);
  const [whatwebFollowRedirect, setWhatwebFollowRedirect] = useState<"never" | "http-only" | "same-site">("same-site");
  const [whatwebMaxThreads, setWhatwebMaxThreads] = useState(1);
  const [sslscanPort, setSslscanPort] = useState("");
  const [sslscanShowSigs, setSslscanShowSigs] = useState(false);
  const [sslscanNoFallback, setSslscanNoFallback] = useState(false);
  const [reconPreset, setReconPreset] = useState<"quick" | "standard" | "deep">("standard");
  const [showAdvancedRecon, setShowAdvancedRecon] = useState(false);
  const [reconSequence, setReconSequence] = useState<ReconSequenceState>(INITIAL_RECON_SEQUENCE);

  const applyReconPreset = (preset: "quick" | "standard" | "deep") => {
    setReconPreset(preset);
    if (preset === "quick") {
      setTopPorts(100);
      setTiming("-T4");
      setServiceVersion(false);
    } else if (preset === "standard") {
      setTopPorts(100);
      setTiming("-T3");
      setServiceVersion(true);
    } else {
      setTopPorts(1000);
      setTiming("-T3");
      setServiceVersion(true);
    }
  };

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

  const buildToolOptions = (tool: ScanTool): Record<string, unknown> => {
    switch (tool) {
      case "nmap":
        return {
          top_ports: Number(topPorts),
          timing,
          service_version: serviceVersion,
        };
      case "dns":
        return {
          record_types: dnsRecordTypes,
        };
      case "whatweb":
        return {
          aggression: whatwebAggression,
          follow_redirect: whatwebFollowRedirect,
          max_threads: Number(whatwebMaxThreads),
        };
      case "sslscan": {
        const opts: Record<string, unknown> = {
          show_sigs: sslscanShowSigs,
          no_fallback: sslscanNoFallback,
        };
        const trimmedPort = sslscanPort.trim();
        if (trimmedPort !== "") {
          opts.port = Number(trimmedPort);
        }
        return opts;
      }
      default:
        return {};
    }
  };

  const selectedReconTools: ScanTool[] = [];
  if (runNmap) selectedReconTools.push("nmap");
  if (runDns) selectedReconTools.push("dns");
  if (runWhatweb) selectedReconTools.push("whatweb");
  if (runSslscan) selectedReconTools.push("sslscan");

  const handleReconSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    const steps = [...selectedReconTools];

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

        const options = buildToolOptions(tool);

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
              ? `${steps.map((t) => t.toUpperCase()).join(", ")} reconnaissance scans finished.`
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

  const hasReconSelection = selectedReconTools.length > 0;
  const hasEnoughCategories = selectedCategories.length >= 3;

  return (
    <div className="space-y-6">
      {isAnyScanRunning && !reconSequence.isRunning && (
        <div
          role="status"
          className="rounded-xl border-l-4 border-amber-500 dark:border-amber-400 bg-amber-500/10 p-4 text-sm text-amber-900 dark:text-amber-100 flex items-center space-x-3"
        >
          <AlertTriangle className="h-5 w-5 text-amber-600 dark:text-amber-400 shrink-0" />
          <div>
            <span className="font-semibold text-amber-800 dark:text-amber-300">Scan pipeline locked: </span>
            A reconnaissance or web assessment is currently running for this target.
          </div>
        </div>
      )}

      {/* 1. RECONNAISSANCE CARD (Borderless Tonal Surface) */}
      <form
        onSubmit={handleReconSubmit}
        className="rounded-2xl bg-surface p-6 space-y-5"
      >
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="flex items-center space-x-3">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-700 dark:text-cyan-400">
              <Radar className="h-4 w-4" />
            </span>
            <div>
              <h3 className="text-base font-bold text-slate-900 dark:text-white">
                1. Reconnaissance
              </h3>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Selected tools execute sequentially on this assessment
              </p>
            </div>
          </div>

          {/* Quick Presets */}
          <div className="flex items-center gap-1.5 bg-surface-inset p-1 rounded-lg self-start sm:self-auto">
            {(
              [
                { id: "quick", label: "Quick" },
                { id: "standard", label: "Standard" },
                { id: "deep", label: "Deep" },
              ] as const
            ).map((p) => (
              <button
                key={p.id}
                type="button"
                disabled={isReconRunning}
                onClick={() => applyReconPreset(p.id)}
                className={`px-3 py-1 rounded-md text-xs font-semibold transition-colors ${
                  reconPreset === p.id
                    ? "bg-cyan-600 text-white dark:bg-cyan-500 dark:text-slate-950"
                    : "text-slate-700 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white hover:bg-surface-elevated"
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        {/* Tool Selection Checkboxes + Target Input */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5 items-start">
          <div className="rounded-xl bg-surface-inset p-4 space-y-3">
            <span className="block text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
              Reconnaissance Scanners
            </span>
            <div className="space-y-2.5 text-sm text-slate-900 dark:text-slate-100">
              <label className="flex items-center cursor-pointer">
                <input
                  type="checkbox"
                  checked={runNmap}
                  onChange={(event) => setRunNmap(event.target.checked)}
                  disabled={isReconRunning}
                  className="mr-3 h-4 w-4 rounded"
                />
                <span>Nmap Port &amp; Service Scan</span>
              </label>
              <label className="flex items-center cursor-pointer">
                <input
                  type="checkbox"
                  checked={runDns}
                  onChange={(event) => setRunDns(event.target.checked)}
                  disabled={isReconRunning}
                  className="mr-3 h-4 w-4 rounded"
                />
                <span>DNS Record Resolution</span>
              </label>
              <label className="flex items-center cursor-pointer">
                <input
                  type="checkbox"
                  checked={runWhatweb}
                  onChange={(event) => setRunWhatweb(event.target.checked)}
                  disabled={isReconRunning}
                  className="mr-3 h-4 w-4 rounded"
                />
                <span>WhatWeb Technology Fingerprinter</span>
              </label>
              <label className="flex items-center cursor-pointer">
                <input
                  type="checkbox"
                  checked={runSslscan}
                  onChange={(event) => setRunSslscan(event.target.checked)}
                  disabled={isReconRunning}
                  className="mr-3 h-4 w-4 rounded"
                />
                <span>SSLScan TLS/Cipher Inspector</span>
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
            hint="Scope enforcement is verified before dispatch. Web/TLS tools accept URLs or hostnames."
          />
        </div>

        {/* Progressive Disclosure Toggle for Advanced Flags */}
        {hasReconSelection && (
          <div>
            <button
              type="button"
              onClick={() => setShowAdvancedRecon((prev) => !prev)}
              className="inline-flex items-center gap-2 text-xs font-semibold text-slate-700 hover:text-cyan-700 dark:text-slate-300 dark:hover:text-cyan-300 transition-colors"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
              <span>Customize scan flags</span>
              {runNmap && (
                <span className="font-mono text-slate-500 dark:text-slate-400">
                  ({topPorts} ports · {timing}{serviceVersion ? " · -sV" : ""})
                </span>
              )}
              <ChevronDown
                className={`h-3.5 w-3.5 transition-transform ${
                  showAdvancedRecon ? "rotate-180" : ""
                }`}
              />
            </button>

            {showAdvancedRecon && (
              <div className="mt-4 space-y-4">
                {runNmap && (
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4 rounded-xl bg-surface-inset p-4">
                    <div>
                      <label
                        htmlFor="nmap-top-ports"
                        className="block text-sm font-medium text-slate-800 dark:text-slate-200 mb-2"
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
                        className="w-full rounded-lg bg-surface-elevated px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400/70 disabled:opacity-50"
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
                    <label className="inline-flex items-center text-sm text-slate-800 dark:text-slate-200 cursor-pointer pt-7">
                      <input
                        type="checkbox"
                        checked={serviceVersion}
                        disabled={isReconRunning}
                        onChange={(event) => setServiceVersion(event.target.checked)}
                        className="mr-2.5 h-4 w-4 rounded"
                      />
                      Service Version Detection (-sV)
                    </label>
                  </div>
                )}

                {runDns && (
                  <div className="rounded-xl bg-surface-inset p-4">
                    <span className="block text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400 mb-3">
                      DNS Query Types
                    </span>
                    <div className="flex flex-wrap gap-5 text-sm text-slate-800 dark:text-slate-200">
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
                            className="mr-2 h-4 w-4 rounded"
                          />
                          <span className="font-mono">{type}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                )}

                {runSslscan && (
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4 rounded-xl bg-surface-inset p-4">
                    <div>
                      <label
                        htmlFor="sslscan-port"
                        className="block text-sm font-medium text-slate-800 dark:text-slate-200 mb-2"
                      >
                        TLS Port (optional, default 443)
                      </label>
                      <input
                        id="sslscan-port"
                        type="number"
                        min={1}
                        max={65535}
                        placeholder="443"
                        value={sslscanPort}
                        disabled={isReconRunning}
                        onChange={(event) => setSslscanPort(event.target.value)}
                        className="w-full rounded-lg bg-surface-elevated px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400/70 disabled:opacity-50"
                      />
                    </div>
                    <label className="inline-flex items-center text-sm text-slate-800 dark:text-slate-200 cursor-pointer pt-7">
                      <input
                        type="checkbox"
                        checked={sslscanShowSigs}
                        disabled={isReconRunning}
                        onChange={(event) => setSslscanShowSigs(event.target.checked)}
                        className="mr-2.5 h-4 w-4 rounded"
                      />
                      Show Signature Algorithms (--show-sigs)
                    </label>
                    <label className="inline-flex items-center text-sm text-slate-800 dark:text-slate-200 cursor-pointer pt-7">
                      <input
                        type="checkbox"
                        checked={sslscanNoFallback}
                        disabled={isReconRunning}
                        onChange={(event) => setSslscanNoFallback(event.target.checked)}
                        className="mr-2.5 h-4 w-4 rounded"
                      />
                      Disable TLS Fallback (--no-fallback)
                    </label>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* Sequential Execution Progress Feedback */}
        {reconSequence.isRunning && reconSequence.currentTool && (
          <div
            role="status"
            aria-live="polite"
            className="rounded-xl border-l-4 border-cyan-500 dark:border-cyan-400 bg-cyan-500/10 p-4 text-xs text-cyan-900 dark:text-cyan-100 space-y-2"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center space-x-2">
                <Loader2 className="h-4 w-4 text-cyan-700 dark:text-cyan-400 animate-spin shrink-0" />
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
                    className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-mono ${
                      doneStatus === "completed"
                        ? "bg-emerald-500/20 text-emerald-800 dark:text-emerald-300"
                        : doneStatus === "failed" || doneStatus === "rejected"
                        ? "bg-rose-500/20 text-rose-800 dark:text-rose-300"
                        : isActiveStep
                        ? "bg-cyan-500/20 text-cyan-800 dark:text-cyan-200"
                        : "bg-surface-elevated text-slate-600 dark:text-slate-400"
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
              className="rounded-xl border-l-4 border-emerald-500 dark:border-emerald-400 bg-emerald-500/10 p-3.5 text-xs text-emerald-900 dark:text-emerald-200 flex flex-wrap items-center justify-between gap-2"
            >
              <div className="flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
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
                className="text-[11px] text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200"
              >
                Dismiss
              </button>
            </div>
          )}

        {/* Recon Error Alert */}
        {reconSequence.error && (
          <div
            role="alert"
            className="rounded-xl border-l-4 border-rose-500 dark:border-rose-400 bg-rose-500/10 p-3.5 text-xs text-rose-800 dark:text-rose-200 flex items-center justify-between gap-3"
          >
            <div className="flex items-center space-x-2">
              <XCircle className="h-4 w-4 text-rose-600 dark:text-rose-400 shrink-0" />
              <span>{reconSequence.error}</span>
            </div>
            <button
              type="button"
              onClick={() => setReconSequence((prev) => ({ ...prev, error: null }))}
              className="text-[11px] text-rose-700 hover:text-rose-900 dark:text-rose-300 dark:hover:text-rose-100 shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pt-1">
          {!hasReconSelection ? (
            <p className="text-xs text-amber-700 dark:text-amber-300">
              Select at least one reconnaissance scanner to enable launch.
            </p>
          ) : (
            <span className="text-[11px] text-slate-600 dark:text-slate-400">
              {selectedReconTools.length > 1
                ? `Sequence: ${selectedReconTools.map((tool) => RECON_TOOL_LABELS[tool]).join(" → ")}`
                : `Selected: ${RECON_TOOL_LABELS[selectedReconTools[0]]}`}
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

      {/* 2. WEB APPLICATION SECURITY ASSESSMENT CARD (Borderless Tonal Surface) */}
      <form
        onSubmit={handleWebSubmit}
        className="rounded-2xl bg-surface p-6 space-y-5"
      >
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div className="flex items-center space-x-3">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-700 dark:text-cyan-400">
              <Globe className="h-4 w-4" />
            </span>
            <div>
              <h3 className="text-base font-bold text-slate-900 dark:text-white">
                2. Web Application Security Assessment
              </h3>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                HTTP security checks &amp; passive analysis
              </p>
            </div>
          </div>
        </div>

        <div className="rounded-xl border-l-4 border-cyan-500 dark:border-cyan-400 bg-cyan-500/10 p-4 text-sm text-cyan-900 dark:text-cyan-100 flex items-start space-x-3">
          <ShieldCheck className="h-5 w-5 text-cyan-700 dark:text-cyan-400 shrink-0 mt-0.5" />
          <span>
            Active exploitation and destructive payloads remain disabled. Non-destructive HTTP probes and passive analysis run together against approved targets.
          </span>
        </div>

        <div className="rounded-xl bg-surface-inset p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="block text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
              Evaluation Categories
            </span>
            <span
              className={`text-xs font-mono tabular-nums ${
                hasEnoughCategories ? "text-slate-700 dark:text-slate-300" : "text-amber-700 dark:text-amber-300 font-semibold"
              }`}
            >
              {selectedCategories.length}/{WEB_CATEGORIES.length} selected (min 3 required)
            </span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm text-slate-800 dark:text-slate-200">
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
                  className="mr-2.5 h-4 w-4 rounded"
                />
                {category.label}
              </label>
            ))}
          </div>
        </div>

        <div className="rounded-xl bg-surface-inset p-4 space-y-4">
          <label className="inline-flex items-center text-sm font-semibold text-slate-900 dark:text-slate-100 cursor-pointer">
            <input
              type="checkbox"
              checked={includeZap}
              disabled={isWebRunning}
              onChange={(event) => setIncludeZap(event.target.checked)}
              className="mr-2.5 h-4 w-4 rounded"
            />
            Include OWASP ZAP Automated Scan
          </label>
          {includeZap && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2">
              <div>
                <label
                  htmlFor="zap-spider-depth"
                  className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1.5"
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
                  className="w-full rounded-lg bg-surface-elevated px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400/70 disabled:opacity-50"
                />
              </div>
              <div>
                <label
                  htmlFor="zap-spider-duration"
                  className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1.5"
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
                  className="w-full rounded-lg bg-surface-elevated px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-400/70 disabled:opacity-50"
                />
              </div>
            </div>
          )}
        </div>

        {webError && (
          <div
            role="alert"
            className="rounded-xl border-l-4 border-rose-500 dark:border-rose-400 bg-rose-500/10 p-3.5 text-xs text-rose-800 dark:text-rose-200 flex items-center justify-between gap-3"
          >
            <div className="flex items-center space-x-2">
              <XCircle className="h-4 w-4 text-rose-600 dark:text-rose-400 shrink-0" />
              <span>{webError}</span>
            </div>
            <button
              type="button"
              onClick={() => setWebError(null)}
              className="text-[11px] text-rose-700 hover:text-rose-900 dark:text-rose-300 dark:hover:text-rose-100 shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pt-1">
          {!hasEnoughCategories ? (
            <p className="text-xs text-amber-700 dark:text-amber-300">
              Select at least 3 evaluation categories to launch the web assessment.
            </p>
          ) : (
            <span className="text-[11px] text-slate-600 dark:text-slate-400">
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
