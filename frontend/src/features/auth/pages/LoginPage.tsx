import React, { useState } from "react";
import { useNavigate, useLocation } from "react-router-dom";
import { Lock, AlertCircle, Clock, Eye, EyeOff } from "lucide-react";
import { useAuth } from "../../../auth";
import { Button } from "../../../components/Button";
import { Input } from "../../../components/Input";
import { ApiError } from "../../../api/client";

export function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { login, sessionExpired, clearSessionExpired } = useAuth();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [lockedInfo, setLockedInfo] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const from = (location.state as any)?.from?.pathname || "/targets";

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
        // Account lock handling
        if (err.message && err.message.toLowerCase().includes("locked")) {
          setLockedInfo(err.message);
        } else if (err.status === 400 || err.status === 401) {
          // Generic secure error message without revealing user existence vs invalid password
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

  const inputClassName =
    "!h-[42px] !rounded-md border !border-slate-600/80 !bg-[#0D1526] !px-3.5 !shadow-none hover:!border-slate-500 hover:!bg-[#101A2E] focus:!border-[#0EA5E9] focus:!ring-2 focus:!ring-[#0EA5E9]/50";

  return (
    <main className="flex min-h-screen flex-col justify-center bg-[#090D16] px-4 py-4 text-slate-100 sm:px-8 sm:py-6">
      <header className="mx-auto flex w-full max-w-[600px] flex-col items-center text-center">
        <img
          src="/prism-logo.png"
          alt=""
          aria-hidden="true"
          className="h-24 w-24 object-contain sm:h-28 sm:w-28"
        />
        <h1 className="mt-1.5 text-2xl font-extrabold leading-none tracking-[0.08em] text-white sm:text-[28px]">
          PRISM
        </h1>
        <p className="mt-1.5 max-w-[540px] text-xs leading-snug text-slate-400 sm:text-[13px]">
          An AI-Assisted Platform for Reconnaissance, Inspection, Security Assessment, and Vulnerability Mitigation Planning
        </p>
      </header>

      <section className="flex justify-center">
        <div className="w-full max-w-[460px] pt-4">
          <div className="rounded-md border border-white/[0.09] bg-[#0D121F] p-5 sm:p-6">
          <div className="mb-4 text-center">
            <h2 className="text-2xl font-semibold leading-tight tracking-tight text-white">
              Sign in
            </h2>
          </div>

          {sessionExpired && (
            <div className="mb-4 flex items-center space-x-2 rounded-md border border-amber-800/80 bg-amber-950/40 p-3 text-xs text-amber-200">
              <Clock className="h-4 w-4 shrink-0 text-amber-400" />
              <span>Your session has expired. Please log in again to continue.</span>
            </div>
          )}

          {lockedInfo && (
            <div className="mb-4 flex items-start space-x-2 rounded-md border border-rose-800 bg-rose-950/50 p-3 text-xs text-rose-200">
              <Lock className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <span>{lockedInfo}</span>
            </div>
          )}

          {errorMessage && (
            <div className="mb-4 flex items-center space-x-2 rounded-md border border-rose-800 bg-rose-950/50 p-3 text-xs text-rose-200">
              <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" />
              <span>{errorMessage}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-3.5">
            <Input
              label="Email Address"
              type="email"
              required
              autoComplete="email"
              placeholder="assessor@example.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className={inputClassName}
            />

            <Input
              label="Password"
              type={showPassword ? "text" : "password"}
              required
              autoComplete="current-password"
              placeholder="Enter your password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className={`${inputClassName} !pr-11`}
              rightElement={
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  aria-pressed={showPassword}
                  className="absolute inset-y-0 right-0 flex items-center rounded-r-md px-3 text-slate-400 transition-colors hover:text-slate-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] focus-visible:text-slate-100"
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
              className="mt-1 !h-[42px] w-full !rounded-md !border-[#0EA5E9] !bg-[#0EA5E9] text-sm font-semibold hover:!bg-sky-500 focus:!ring-[#0EA5E9]"
              isLoading={isSubmitting}
              disabled={isSubmitting}
            >
              Sign In
            </Button>
          </form>
          </div>
        </div>
      </section>
    </main>
  );
}
