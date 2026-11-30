import React, { useEffect, useRef, useState } from "react";
import { Play, AlertTriangle, ShieldCheck } from "lucide-react";
import { useTriggerReconScan, useTriggerWebAssessment, useAssessmentScans } from "../../assessments/hooks";
import { Button } from "../../../components/Button";
import { Input } from "../../../components/Input";
import { Select } from "../../../components/Select";
import type { ScanTool } from "../../../api/types";

export interface ScanLauncherProps {
  assessmentId: string;
  defaultTarget?: string;
}

export function ScanLauncher({ assessmentId, defaultTarget = "" }: ScanLauncherProps) {
  const [reconTool, setReconTool] = useState<ScanTool>("nmap");
  const [customTarget, setCustomTarget] = useState(defaultTarget);
  const [topPorts, setTopPorts] = useState(100);
  const [timing, setTiming] = useState("-T3");
  const [serviceVersion, setServiceVersion] = useState(true);
  const [dnsRecordTypes, setDnsRecordTypes] = useState<string[]>(["A", "AAAA", "MX", "NS"]);
  const [selectedCategories, setSelectedCategories] = useState<string[]>([
    "security_headers",
    "exposed_files",
    "information_disclosure",
    "session_management",
  ]);
  const [includeZap, setIncludeZap] = useState(false);
  const [spiderMaxDepth, setSpiderMaxDepth] = useState(2);
  const [spiderMaxDuration, setSpiderMaxDuration] = useState(2);
  const [queuedReconScanId, setQueuedReconScanId] = useState<string | null>(null);
  const webAssessmentQueued = useRef(false);

  const { data: scans } = useAssessmentScans(assessmentId);
  const isAnyScanRunning = (scans || []).some(
    (scan) => scan.status === "pending" || scan.status === "running"
  );

  const reconMutation = useTriggerReconScan(assessmentId);
  const webMutation = useTriggerWebAssessment(assessmentId);

  useEffect(() => {
    if (!queuedReconScanId || webAssessmentQueued.current) return;

    const reconScan = scans?.find((scan) => scan.id === queuedReconScanId);
    if (!reconScan || reconScan.status === "pending" || reconScan.status === "running") return;

    setQueuedReconScanId(null);
    if (reconScan.status !== "completed") return;

    webAssessmentQueued.current = true;
    webMutation.mutate({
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
  }, [queuedReconScanId, scans, includeZap, selectedCategories, spiderMaxDepth, spiderMaxDuration, webMutation]);

  const handleCombinedSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (isAnyScanRunning || selectedCategories.length === 0) return;

    const options: Record<string, unknown> = {};
    if (reconTool === "nmap") {
      options.top_ports = Number(topPorts);
      options.timing = timing;
      options.service_version = serviceVersion;
    } else {
      options.record_types = dnsRecordTypes;
    }

    webAssessmentQueued.current = false;
    try {
      const reconScan = await reconMutation.mutateAsync({
        tool: reconTool,
        target: customTarget.trim() || undefined,
        options,
      });
      setQueuedReconScanId(reconScan.id);
    } catch {
      setQueuedReconScanId(null);
    }
  };

  const isSubmitting = reconMutation.isPending || webMutation.isPending || !!queuedReconScanId;

  return (
    <div className="space-y-5">
      {isAnyScanRunning && (
        <div className="rounded border border-amber-500/20 bg-amber-950/20 p-4 text-xs text-amber-200 flex items-center space-x-3">
          <AlertTriangle className="h-5 w-5 text-amber-400 shrink-0" />
          <div>
            <span className="font-semibold text-amber-300">Scan pipeline locked: </span>
            A reconnaissance or web assessment is currently running for this target.
          </div>
        </div>
      )}

      <form onSubmit={handleCombinedSubmit} className="space-y-5">
        <section className="space-y-3">
          <div className="border-b border-white/[0.08] pb-2">
            <h3 className="text-xs font-bold uppercase tracking-[0.12em] text-slate-200">
              1. Reconnaissance
            </h3>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <Select
              label="Reconnaissance Tool"
              options={[
                { label: "Nmap Port & Service Scanner", value: "nmap" },
                { label: "DNS Record Resolver", value: "dns" },
              ]}
              value={reconTool}
              onChange={(event) => setReconTool(event.target.value as ScanTool)}
            />
            <Input
              label="Target Hostname / IP"
              placeholder={defaultTarget || "e.g. 127.0.0.1 or localhost"}
              value={customTarget}
              onChange={(event) => setCustomTarget(event.target.value)}
              hint="Scope enforcement is verified before dispatch."
            />
          </div>

          {reconTool === "nmap" ? (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 rounded border border-white/[0.08] bg-[#11131A] p-4">
              <div>
                <label className="block text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                  Top Ports Count (1-1000)
                </label>
                <input
                  type="number"
                  min={1}
                  max={1000}
                  value={topPorts}
                  onChange={(event) => setTopPorts(Number(event.target.value))}
                  className="w-full rounded border border-slate-700 bg-[#090A0F] px-3 py-2 text-sm text-slate-100"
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
                onChange={(event) => setTiming(event.target.value)}
              />
              <label className="inline-flex items-center text-xs text-slate-300 cursor-pointer pt-5">
                <input
                  type="checkbox"
                  checked={serviceVersion}
                  onChange={(event) => setServiceVersion(event.target.checked)}
                  className="mr-2 rounded text-sky-600"
                />
                Service Version Detection (-sV)
              </label>
            </div>
          ) : (
            <div className="rounded border border-white/[0.08] bg-[#11131A] p-4">
              <label className="block text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                DNS Query Types
              </label>
              <div className="flex flex-wrap gap-4 text-xs text-slate-300">
                {["A", "AAAA", "MX", "NS", "TXT", "CNAME"].map((type) => (
                  <label key={type} className="inline-flex items-center cursor-pointer">
                    <input
                      type="checkbox"
                      checked={dnsRecordTypes.includes(type)}
                      onChange={(event) => {
                        setDnsRecordTypes(
                          event.target.checked
                            ? [...dnsRecordTypes, type]
                            : dnsRecordTypes.filter((current) => current !== type)
                        );
                      }}
                      className="mr-1.5 rounded text-sky-600"
                    />
                    {type}
                  </label>
                ))}
              </div>
            </div>
          )}
        </section>

        <section className="space-y-3">
          <div className="border-b border-white/[0.08] pb-2">
            <h3 className="text-xs font-bold uppercase tracking-[0.12em] text-slate-200">
              2. Web Inspection
            </h3>
          </div>

          <div className="rounded border border-sky-500/20 bg-sky-950/10 p-3 text-xs text-sky-200/90 flex items-start space-x-2">
            <ShieldCheck className="h-4 w-4 text-sky-400 shrink-0 mt-0.5" />
            <span>
              Active exploitation and destructive payloads remain disabled. Web inspection runs after successful reconnaissance.
            </span>
          </div>

          <div className="rounded border border-white/[0.08] bg-[#11131A] p-4 space-y-3">
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-400">
              Evaluation Categories
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs text-slate-300">
              {[
                { id: "security_headers", label: "Security configuration and HTTPS headers" },
                { id: "exposed_files", label: "Exposed files and sensitive directories" },
                { id: "information_disclosure", label: "Information disclosure & server banners" },
                { id: "session_management", label: "Session management (cookies, flags)" },
              ].map((category) => (
                <label key={category.id} className="inline-flex items-center cursor-pointer">
                  <input
                    type="checkbox"
                    checked={selectedCategories.includes(category.id)}
                    onChange={(event) => {
                      setSelectedCategories(
                        event.target.checked
                          ? [...selectedCategories, category.id]
                          : selectedCategories.filter((current) => current !== category.id)
                      );
                    }}
                    className="mr-2 rounded text-sky-600"
                  />
                  {category.label}
                </label>
              ))}
            </div>
          </div>

          <div className="rounded border border-white/[0.08] bg-[#11131A] p-4 space-y-3">
            <label className="inline-flex items-center text-xs font-semibold text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={includeZap}
                onChange={(event) => setIncludeZap(event.target.checked)}
                className="mr-2 rounded text-sky-600"
              />
              Include OWASP ZAP Passive Scanner &amp; Spider
            </label>
            {includeZap && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2 border-t border-white/[0.08]">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Spider Max Depth (1-3)</label>
                  <input
                    type="number"
                    min={1}
                    max={3}
                    value={spiderMaxDepth}
                    onChange={(event) => setSpiderMaxDepth(Number(event.target.value))}
                    className="w-full rounded border border-slate-700 bg-[#090A0F] px-3 py-2 text-xs text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Spider Duration (Minutes)</label>
                  <input
                    type="number"
                    min={1}
                    max={5}
                    value={spiderMaxDuration}
                    onChange={(event) => setSpiderMaxDuration(Number(event.target.value))}
                    className="w-full rounded border border-slate-700 bg-[#090A0F] px-3 py-2 text-xs text-slate-100"
                  />
                </div>
              </div>
            )}
          </div>
        </section>

        <div className="flex justify-end pt-2">
          <Button
            type="submit"
            disabled={isAnyScanRunning || isSubmitting || selectedCategories.length === 0}
            isLoading={isSubmitting}
          >
            <Play className="h-4 w-4 mr-1.5" />
            Launch Full Assessment
          </Button>
        </div>
      </form>
    </div>
  );
}
