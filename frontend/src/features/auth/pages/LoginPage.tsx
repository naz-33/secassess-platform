import React, { useState } from "react";
import { useNavigate, useLocation } from "react-router-dom";
import { Lock, AlertCircle, Clock, Eye, EyeOff } from "lucide-react";
import { useAuth } from "../../../auth";
import { Button } from "../../../components/Button";
import { Input } from "../../../components/Input";
import { PrismBrand } from "../../../components/PrismBrand";
import { ThemeToggle } from "../../../components/ThemeToggle";
import { ApiError } from "../../../api/client";

const PRISM_PILLARS = [
  {
    letter: "P",
    word: "Platform",
    detail: "Unified command center for authorized security engagements.",
    accent: "text-slate-900 dark:text-white",
    bar: "bg-slate-900 dark:bg-white",
  },
  {
    letter: "R",
    word: "Reconnaissance",
    detail: "Scoped Nmap port, service, and DNS asset discovery.",
    accent: "text-cyan-700 dark:text-cyan-400",
    bar: "bg-cyan-600 dark:bg-cyan-400",
  },
  {
    letter: "I",
    word: "Inspection",
    detail: "Non-destructive HTTP probes paired with OWASP ZAP spidering.",
    accent: "text-emerald-700 dark:text-emerald-400",
    bar: "bg-emerald-600 dark:bg-emerald-400",
  },
  {
    letter: "S",
    word: "Security Assessment",
    detail: "Assessor-verified findings with CVSS scoring and audit trails.",
    accent: "text-amber-700 dark:text-amber-400",
    bar: "bg-amber-500 dark:bg-amber-400",
  },
  {
    letter: "M",
    word: "Mitigation Planning",
    detail: "Evidence-grounded AI remediation priorities and executive reports.",
    accent: "text-indigo-700 dark:text-indigo-400",
    bar: "bg-indigo-600 dark:bg-indigo-400",
  },
] as const;

export function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { login, sessionExpired, clearSessionExpired } = useAuth();

  const [activePillarIndex, setActivePillarIndex] = useState(0);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [lockedInfo, setLockedInfo] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const from = (location.state as { from?: { pathname?: string } } | null)?.from?.pathname || "/dashboard";

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setLockedInfo(null);
    clearSessionExpired();

    if (!email.trim() || !password) {
      setErrorMessage("Please enter both email and password.");
      return;
    }

    setIsSubmitting(true);
    try {
      await login({
        email: email.trim(),
        password,
      });
      navigate(from, { replace: true });
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        if (err.message && err.message.toLowerCase().includes("locked")) {
          setLockedInfo(err.message);
        } else if (err.status === 400 || err.status === 401) {
          setErrorMessage("Invalid email or password.");
        } else {
          setErrorMessage(err.message || "Authentication failed. Please try again.");
        }
      } else {
        setErrorMessage("An unexpected network error occurred.");
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <main className="grid min-h-screen lg:grid-cols-12 bg-canvas text-slate-900 dark:text-slate-100 overflow-y-auto">
      {/* Left Brand & Capabilities Column (Flat Tonal Canvas) */}
      <section className="lg:col-span-7 flex flex-col justify-between p-8 sm:p-12 lg:p-16">
        <div className="flex items-center justify-between gap-3">
          <PrismBrand size="lg" subtitle="Security Assessment Platform" />

          <div className="flex items-center gap-2.5">
            <span className="hidden sm:inline-flex items-center gap-2 rounded-md bg-surface px-3 py-1.5 text-xs font-mono text-cyan-700 dark:text-cyan-300">
              <span className="h-2 w-2 rounded-full bg-cyan-600 dark:bg-cyan-400" />
              ASSESSMENT WORKBENCH
            </span>
            <ThemeToggle />
          </div>
        </div>

        <div className="my-12 lg:my-0 max-w-xl space-y-10">
          <div className="space-y-4">
            <h1 className="text-3xl sm:text-4xl lg:text-5xl font-extrabold tracking-tight text-slate-900 dark:text-white leading-[1.12]">
              Scoped reconnaissance to{" "}
              <span className="text-cyan-600 dark:text-cyan-400">verified mitigation.</span>
            </h1>
            <p className="text-base text-slate-600 dark:text-slate-400 leading-relaxed">
              <strong className="text-slate-900 dark:text-slate-200 font-semibold">P</strong>latform for{" "}
              <strong className="text-slate-900 dark:text-slate-200 font-semibold">R</strong>econnaissance,{" "}
              <strong className="text-slate-900 dark:text-slate-200 font-semibold">I</strong>nspection,{" "}
              <strong className="text-slate-900 dark:text-slate-200 font-semibold">S</strong>ecurity Assessment, and Vulnerability{" "}
              <strong className="text-slate-900 dark:text-slate-200 font-semibold">M</strong>itigation Planning.
            </p>
          </div>

          {/* Interactive Optical Spectrum Acronym (Zero Cards/Borders) */}
          <div className="space-y-5 pt-2">
            <div className="flex items-end gap-5 sm:gap-7" role="group" aria-label="PRISM capabilities">
              {PRISM_PILLARS.map((pillar, index) => {
                const isActive = activePillarIndex === index;
                return (
                  <button
                    key={pillar.letter}
                    type="button"
                    aria-pressed={isActive}
                    onMouseEnter={() => setActivePillarIndex(index)}
                    onFocus={() => setActivePillarIndex(index)}
                    onClick={() => setActivePillarIndex(index)}
                    className="group flex flex-col items-start text-left focus:outline-none"
                  >
                    <span
                      className={`font-mono text-3xl sm:text-4xl font-extrabold tracking-tight transition-colors ${
                        isActive ? pillar.accent : "text-slate-400 dark:text-slate-600 group-hover:text-slate-700 dark:group-hover:text-slate-300"
                      }`}
                    >
                      {pillar.letter}
                    </span>
                    <span
                      className={`mt-2 h-1 rounded-full transition-all duration-200 ${
                        isActive ? `w-9 ${pillar.bar}` : "w-3 bg-slate-300 dark:bg-slate-800 group-hover:bg-slate-400 dark:group-hover:bg-slate-700"
                      }`}
                    />
                  </button>
                );
              })}
            </div>

            <div className="min-h-[3.5rem] space-y-1">
              <p className={`text-sm font-bold uppercase tracking-wider ${PRISM_PILLARS[activePillarIndex].accent}`}>
                {PRISM_PILLARS[activePillarIndex].word}
              </p>
              <p className="text-base text-slate-700 dark:text-slate-300 leading-relaxed">
                {PRISM_PILLARS[activePillarIndex].detail}
              </p>
            </div>
          </div>
        </div>

        <p className="text-xs font-mono text-slate-500">
          Authorized security testing &amp; academic lab environments only.
        </p>
      </section>

      {/* Right Sign-In Column (Full-Height Tonal Surface, Zero Outline Borders) */}
      <section className="lg:col-span-5 bg-surface flex flex-col justify-center p-8 sm:p-12 lg:p-16">
        <div className="w-full max-w-md mx-auto space-y-7">
          <div className="space-y-2">
            <span className="inline-block rounded-md bg-cyan-500/15 px-2.5 py-1 text-xs font-semibold uppercase tracking-wider text-cyan-700 dark:text-cyan-300">
              Assessor Access
            </span>
            <h2 className="text-3xl font-extrabold tracking-tight text-slate-900 dark:text-white">
              Sign in
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Enter your credentials to access your assessments.
            </p>
          </div>

          {sessionExpired && (
            <div
              role="status"
              className="flex items-center space-x-3 rounded-xl border-l-4 border-amber-500 dark:border-amber-400 bg-amber-500/10 p-4 text-sm text-amber-900 dark:text-amber-100"
            >
              <Clock className="h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
              <span>Your session has expired. Please log in again to continue.</span>
            </div>
          )}

          {lockedInfo && (
            <div
              role="alert"
              className="flex items-start space-x-3 rounded-xl border-l-4 border-rose-500 bg-rose-500/15 p-4 text-sm text-rose-900 dark:text-rose-100"
            >
              <Lock className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
              <span>{lockedInfo}</span>
            </div>
          )}

          {errorMessage && (
            <div
              role="alert"
              className="flex items-center space-x-3 rounded-xl border-l-4 border-rose-500 bg-rose-500/15 p-4 text-sm text-rose-900 dark:text-rose-100"
            >
              <AlertCircle className="h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
              <span>{errorMessage}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-5">
            <Input
              label="Email Address"
              type="email"
              required
              autoComplete="email"
              placeholder="assessor@secassess.local"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />

            <Input
              label="Password"
              type={showPassword ? "text" : "password"}
              required
              autoComplete="current-password"
              placeholder="Enter your password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="pr-11"
              rightElement={
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  aria-pressed={showPassword}
                  className="absolute inset-y-0 right-0 flex items-center rounded-r-lg px-3.5 text-slate-500 dark:text-slate-400 transition-colors hover:text-slate-900 dark:hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 dark:focus-visible:ring-cyan-400"
                >
                  {showPassword ? (
                    <EyeOff className="h-4 w-4" aria-hidden="true" />
                  ) : (
                    <Eye className="h-4 w-4" aria-hidden="true" />
                  )}
                </button>
              }
            />

            <Button
              type="submit"
              size="lg"
              className="w-full"
              isLoading={isSubmitting}
              disabled={isSubmitting}
            >
              Sign In
            </Button>
          </form>
        </div>
      </section>
    </main>
  );
}
