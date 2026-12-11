import React, { useState } from "react";
import { AlertCircle, Sliders } from "lucide-react";
import { Button } from "../../../components/Button";
import { Select } from "../../../components/Select";
import { Input } from "../../../components/Input";
import { ConfirmDialog } from "../../../components/Modal";
import { useToast } from "../../../components/Toast";
import { useUpdateFindingSeverity } from "../hooks";
import type { FindingRead, FindingSeverity } from "../../../api/types";
import { ApiError } from "../../../api/client";
import { SeverityBadge } from "./FindingBadges";

interface SeverityOverrideFormProps {
  finding: FindingRead;
}

export function SeverityOverrideForm({ finding }: SeverityOverrideFormProps) {
  const { success } = useToast();
  const updateSeverityMutation = useUpdateFindingSeverity(finding.id);

  const [severity, setSeverity] = useState<FindingSeverity>(finding.effective_severity);
  const [justification, setJustification] = useState(finding.severity_justification || "");
  const [cvssScore, setCvssScore] = useState<string>(
    finding.cvss_score !== null && finding.cvss_score !== undefined ? String(finding.cvss_score) : ""
  );
  const [cvssVector, setCvssVector] = useState<string>(finding.cvss_vector || "");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);

  const validate = (): boolean => {
    setErrorMsg(null);
    if (!justification.trim() || justification.trim().length < 10) {
      setErrorMsg("Justification is required and must be at least 10 characters long.");
      return false;
    }

    if (cvssScore !== "") {
      const num = parseFloat(cvssScore);
      if (isNaN(num) || num < 0.0 || num > 10.0) {
        setErrorMsg("CVSS score must be a number between 0.0 and 10.0.");
        return false;
      }
      if (!cvssVector.trim()) {
        setErrorMsg("A CVSS v3.0 or v3.1 vector is required when providing a CVSS score.");
        return false;
      }
    }

    if (cvssVector.trim()) {
      const clean = cvssVector.trim();
      if (clean.startsWith("CVSS:4.")) {
        setErrorMsg("CVSS v4.0 vectors are not supported. Please use a CVSS v3.0 or v3.1 vector.");
        return false;
      }
      if (!clean.startsWith("CVSS:3.1/") && !clean.startsWith("CVSS:3.0/")) {
        setErrorMsg("CVSS vector must start with CVSS:3.1/ or CVSS:3.0/");
        return false;
      }
    }

    return true;
  };

  const handlePreSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (validate()) {
      setConfirmOpen(true);
    }
  };

  const handleConfirmedSubmit = async () => {
    try {
      await updateSeverityMutation.mutateAsync({
        severity,
        justification: justification.trim(),
        cvss_score: cvssScore !== "" ? parseFloat(cvssScore) : null,
        cvss_vector: cvssVector.trim() || null,
      });
      success("Finding severity updated successfully.");
      setConfirmOpen(false);
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setErrorMsg(err.message);
      } else {
        setErrorMsg("Failed to update finding severity.");
      }
      setConfirmOpen(false);
    }
  };

  return (
    <div className="rounded-2xl bg-surface p-6 space-y-4">
      <div className="space-y-2.5 pb-1">
        <div className="flex items-center gap-2">
          <Sliders className="h-4 w-4 shrink-0 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
          <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">Adjust Severity &amp; CVSS</h2>
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs">
          <div className="flex items-center gap-1.5">
            <span className="text-slate-600 dark:text-slate-400">Original:</span>
            <SeverityBadge severity={finding.original_severity} />
          </div>
          <div className="flex items-center gap-1.5">
            <span className="text-slate-600 dark:text-slate-400">Current Effective:</span>
            <SeverityBadge severity={finding.effective_severity} />
          </div>
        </div>
      </div>

      <form onSubmit={handlePreSubmit} className="space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <Select
            label="New Effective Severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as FindingSeverity)}
            options={[
              { label: "Critical", value: "critical" },
              { label: "High", value: "high" },
              { label: "Medium", value: "medium" },
              { label: "Low", value: "low" },
              { label: "Info", value: "info" },
            ]}
          />

          <Input
            label="CVSS Score (0.0 - 10.0)"
            type="number"
            step="0.1"
            min="0.0"
            max="10.0"
            value={cvssScore}
            onChange={(e) => setCvssScore(e.target.value)}
            placeholder="e.g. 7.5"
          />

          <div className="sm:col-span-2">
            <Input
              label="CVSS v3.1 Vector"
              value={cvssVector}
              onChange={(e) => setCvssVector(e.target.value)}
              placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
            />
          </div>
        </div>

        <div>
          <label htmlFor="severity-justification" className="block text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400 mb-1">
            Justification (Required, min 10 chars)
          </label>
          <textarea
            id="severity-justification"
            rows={2}
            value={justification}
            onChange={(e) => setJustification(e.target.value)}
            placeholder="Explain context (e.g. Compensating network controls or internal-only deployment)..."
            className="w-full rounded-lg bg-surface-inset px-3.5 py-2.5 text-xs text-slate-900 dark:text-slate-100 placeholder-slate-400 dark:placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-400/70"
          />
        </div>

        {errorMsg && (
          <div role="alert" className="p-3.5 rounded-xl bg-rose-500/10 text-xs text-rose-800 dark:text-rose-200 flex items-center gap-2">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}

        <div className="flex justify-end pt-1">
          <Button
            type="submit"
            variant="secondary"
            disabled={updateSeverityMutation.isPending}
            isLoading={updateSeverityMutation.isPending}
          >
            Apply Severity Override
          </Button>
        </div>
      </form>

      <ConfirmDialog
        isOpen={confirmOpen}
        onClose={() => setConfirmOpen(false)}
        onConfirm={handleConfirmedSubmit}
        title="Confirm Severity Override"
        itemName={`Severity: ${severity.toUpperCase()}`}
        description="Are you sure you want to change the effective severity? This is recorded in the severity history."
        confirmText="Confirm Override"
        isDangerous={false}
        isLoading={updateSeverityMutation.isPending}
      />
    </div>
  );
}
