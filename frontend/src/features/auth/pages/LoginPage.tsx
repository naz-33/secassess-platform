import React, { useState } from "react";
import { useNavigate, useLocation } from "react-router-dom";
import { Lock, AlertCircle, Clock } from "lucide-react";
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

  return (
    <main className="flex min-h-screen flex-col bg-[#090D16] px-6 text-slate-100 sm:px-10 lg:px-[9.1vw]">
      <header className="mx-auto flex w-full max-w-[680px] flex-col items-center pt-3 text-center sm:pt-4">
        <img
          src="/prism-logo.png"
          alt=""
          aria-hidden="true"
          className="h-24 w-24 object-contain sm:h-28 sm:w-28"
        />
        <h1 className="mt-1 text-[30px] font-extrabold leading-none tracking-[0.18em] text-white sm:text-[34px]">
          PRISM
        </h1>
        <p className="mt-2 max-w-[600px] text-[13px] leading-snug text-slate-400 sm:text-sm">
          An AI-Assisted Platform for Reconnaissance, Inspection, Security Assessment, and Vulnerability Mitigation Planning
        </p>
      </header>

      <section className="flex flex-1 justify-center">
        <div className="w-full max-w-[560px] py-5">
          <div className="rounded-md border border-white/[0.09] bg-[#0D121F] p-5 sm:p-7">
          <div className="mb-6 text-center">
            <p className="mb-2 text-xs font-semibold tracking-[0.14em] text-sky-400">
              AUTHORIZED WORKSPACE
            </p>
            <h2 className="text-[30px] font-semibold leading-tight tracking-tight text-white">
              Sign in
            </h2>
            <p className="mt-1.5 text-sm text-slate-400">
              Continue to the PRISM assessment platform.
            </p>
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

          <form onSubmit={handleSubmit} className="space-y-4">
            <Input
              label="Email Address"
              type="email"
              required
              autoComplete="email"
              placeholder="assessor@example.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="!h-11 !rounded-md !border-slate-700/80 !bg-[#0D1526] !px-4 !shadow-none focus:!border-sky-500 focus:!ring-1 focus:!ring-sky-500"
            />

            <Input
              label="Password"
              type="password"
              required
              autoComplete="current-password"
              placeholder="••••••••••••"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="!h-11 !rounded-md !border-slate-700/80 !bg-[#0D1526] !px-4 !shadow-none focus:!border-sky-500 focus:!ring-1 focus:!ring-sky-500"
            />

            <Button
              type="submit"
              className="mt-1 !h-11 w-full !rounded-md !border-[#0EA5E9] !bg-[#0EA5E9] text-sm font-semibold hover:!bg-sky-500"
              isLoading={isSubmitting}
              disabled={isSubmitting}
            >
              Sign In
            </Button>
          </form>
          </div>
        </div>
      </section>

      <footer className="border-t border-white/[0.06] py-3 text-center text-[11px] text-slate-600">
        Authorized testing only · Use approved targets
      </footer>
    </main>
  );
}
