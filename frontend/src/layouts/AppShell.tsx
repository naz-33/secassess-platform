import { useEffect, useId, useRef, useState } from "react";
import { Link, useLocation, Outlet } from "react-router-dom";
import {
  Shield,
  Layers,
  Terminal,
  BarChart3,
  FileText,
  Users,
  ScrollText,
  LogOut,
  Menu,
  X,
  ChevronDown,
} from "lucide-react";
import { useAuth } from "../auth";
import { RequireRole } from "../auth/RequireRole";
import { AIStatusIndicator } from "../features/ai/components/AIStatusIndicator";

function getInitials(name?: string | null): string {
  const parts = (name ?? "").trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "U";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

function formatRole(role?: string | null): string {
  const value = (role || "viewer").trim();
  return value.charAt(0).toUpperCase() + value.slice(1).toLowerCase();
}

export function AppShell() {
  const { user, role, logout } = useAuth();
  const location = useLocation();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [accountMenuOpen, setAccountMenuOpen] = useState(false);
  const accountMenuRef = useRef<HTMLDivElement>(null);
  const accountTriggerRef = useRef<HTMLButtonElement>(null);
  const signOutRef = useRef<HTMLButtonElement>(null);
  const accountMenuId = useId();

  useEffect(() => {
    if (!accountMenuOpen) return;

    const handlePointerDown = (event: PointerEvent) => {
      if (accountMenuRef.current && !accountMenuRef.current.contains(event.target as Node)) {
        setAccountMenuOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setAccountMenuOpen(false);
        accountTriggerRef.current?.focus();
      }
    };

    document.addEventListener("pointerdown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("pointerdown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [accountMenuOpen]);

  const navItems = [
    { label: "Dashboard", path: "/dashboard", icon: <BarChart3 className="h-4 w-4" /> },
    { label: "Targets & Scope", path: "/targets", icon: <Shield className="h-4 w-4" /> },
    { label: "Assessments", path: "/assessments", icon: <Layers className="h-4 w-4" /> },
    { label: "Findings", path: "/findings", icon: <Terminal className="h-4 w-4" /> },
    { label: "Reports", path: "/reports", icon: <FileText className="h-4 w-4" /> },
  ];

  const adminNavItems = [
    { label: "Users", path: "/users", icon: <Users className="h-4 w-4" /> },
    { label: "Audit Log", path: "/audit", icon: <ScrollText className="h-4 w-4" /> },
  ];

  return (
    <div className="flex h-dvh w-full bg-canvas text-slate-100 overflow-hidden box-border">
      {/* Sidebar for Desktop */}
      <aside className="hidden md:flex md:w-64 md:flex-col h-full bg-surface box-border shrink-0">
        {/* Logo / Header */}
        <div className="flex items-center h-14 shrink-0 px-3">
          <div className="flex items-center gap-3 px-3.5">
            <img
              src="/prism-logo.png"
              alt="PRISM"
              className="h-10 w-10 object-contain shrink-0"
            />
            <span className="font-extrabold text-lg tracking-tight text-white leading-none">
              PRISM
            </span>
          </div>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 min-h-0 overflow-y-auto px-3 py-3">
          <span className="block px-3.5 text-xs font-semibold text-slate-400">
            Workspace
          </span>
          <div className="mt-1.5 space-y-1">
            {navItems.map((item) => {
              const isActive = location.pathname.startsWith(item.path);
              return (
                <Link
                  key={item.path}
                  to={item.path}
                  className={`flex items-center justify-between px-3.5 py-2.5 text-sm rounded-lg transition-colors ${isActive
                      ? "bg-cyan-500/15 text-cyan-300 font-semibold border-l-[3px] border-cyan-400"
                      : "text-slate-300 font-medium hover:bg-surface-elevated hover:text-white"
                    }`}
                >
                  <div className="flex items-center space-x-3">
                    {item.icon}
                    <span>{item.label}</span>
                  </div>
                </Link>
              );
            })}
          </div>

          {/* Admin Placeholders */}
          <RequireRole roles={["admin"]}>
            <div className="mt-3 pt-3 border-t border-slate-800/80">
              <span className="block px-3.5 text-xs font-semibold text-slate-400">
                Administration
              </span>
              <div className="mt-1.5 space-y-1">
                {adminNavItems.map((item) => {
                  const isActive = location.pathname.startsWith(item.path);
                  return (
                    <Link
                      key={item.path}
                      to={item.path}
                      className={`flex items-center justify-between px-3.5 py-2.5 text-sm rounded-lg transition-colors ${isActive
                          ? "bg-cyan-500/15 text-cyan-300 font-semibold border-l-[3px] border-cyan-400"
                          : "text-slate-300 font-medium hover:bg-surface-elevated hover:text-white"
                        }`}
                    >
                      <div className="flex items-center space-x-3">
                        {item.icon}
                        <span>{item.label}</span>
                      </div>
                    </Link>
                  );
                })}
              </div>
            </div>
          </RequireRole>
        </nav>

        {/* Bottom User Profile */}
        <div className="shrink-0 mx-3 mb-3 rounded-xl bg-surface-inset px-3 py-2.5">
          <div className="flex items-center gap-2.5 min-w-0">
            <div
              className="h-8 w-8 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 flex items-center justify-center text-xs font-semibold shrink-0 select-none"
              aria-hidden="true"
            >
              {getInitials(user?.name)}
            </div>
            <div className="min-w-0 flex-1">
              <p
                className="text-sm font-semibold text-slate-100 leading-snug break-words"
                title={user?.name || "User"}
              >
                {user?.name || "User"}
              </p>
              <p className="text-xs text-slate-400 truncate">
                {formatRole(role)}
              </p>
            </div>
            <button
              type="button"
              onClick={logout}
              aria-label="Sign out"
              title="Sign out"
              className="shrink-0 p-1.5 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-surface-elevated/60 transition-colors"
            >
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-h-0 flex-1 min-w-0 flex-col overflow-hidden">
        {/* Top Header Notice Bar */}
        <header className="h-16 bg-surface/50 px-4 sm:px-8 flex items-center justify-between gap-2 min-w-0 shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
              className="md:hidden text-slate-300 hover:text-white p-1.5 rounded-lg bg-surface-elevated focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              aria-label="Toggle navigation"
              aria-expanded={mobileMenuOpen}
            >
              {mobileMenuOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
            </button>
          </div>

          <div className="flex items-center gap-2 sm:gap-3 min-w-0">
            <AIStatusIndicator />

            <div
              ref={accountMenuRef}
              className="relative shrink-0"
              onBlur={(event) => {
                const nextFocus = event.relatedTarget as Node | null;
                if (nextFocus && !accountMenuRef.current?.contains(nextFocus)) {
                  setAccountMenuOpen(false);
                }
              }}
            >
              <button
                ref={accountTriggerRef}
                type="button"
                aria-haspopup="menu"
                aria-expanded={accountMenuOpen}
                aria-controls={accountMenuId}
                aria-label="Account menu"
                onClick={() => setAccountMenuOpen((prev) => !prev)}
                onKeyDown={(event) => {
                  if (event.key === "ArrowDown") {
                    event.preventDefault();
                    setAccountMenuOpen(true);
                    requestAnimationFrame(() => signOutRef.current?.focus());
                  }
                }}
                className="flex items-center gap-2 rounded-full border border-slate-700/70 bg-surface-elevated pl-1.5 pr-2.5 py-1 text-xs font-medium text-slate-200 transition-colors hover:brightness-110 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:ring-offset-2 focus-visible:ring-offset-surface"
              >
                <span
                  className="h-6 w-6 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 flex items-center justify-center text-[11px] font-semibold shrink-0 select-none"
                  aria-hidden="true"
                >
                  {getInitials(user?.name || user?.email)}
                </span>
                <span className="truncate max-w-[5.5rem] sm:max-w-none">{formatRole(role)}</span>
                <ChevronDown
                  className={`h-3.5 w-3.5 text-slate-400 shrink-0 transition-transform ${
                    accountMenuOpen ? "rotate-180" : ""
                  }`}
                  aria-hidden="true"
                />
              </button>

              {accountMenuOpen && (
                <div
                  id={accountMenuId}
                  role="menu"
                  aria-label="Account options"
                  className="absolute right-0 top-full mt-2 z-50 w-60 max-w-[calc(100vw-2rem)] rounded-xl border border-slate-700/80 bg-surface-elevated p-1.5 text-xs text-slate-200 shadow-xl"
                >
                  <div className="px-2.5 py-2 border-b border-slate-700/70">
                    <p className="text-[11px] font-medium text-slate-400">Signed in as</p>
                    <p
                      className="mt-0.5 text-xs font-medium text-slate-100 truncate"
                      title={user?.email || ""}
                    >
                      {user?.email || "Unknown user"}
                    </p>
                  </div>
                  <div className="pt-1">
                    <button
                      ref={signOutRef}
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setAccountMenuOpen(false);
                        logout();
                      }}
                      className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs font-medium text-rose-300 hover:bg-rose-500/10 hover:text-rose-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                    >
                      <LogOut className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>Sign out</span>
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Mobile menu dropdown */}
        {mobileMenuOpen && (
          <div className="md:hidden bg-surface px-4 py-3 space-y-1">
            {navItems.map((item) => (
              <Link
                key={item.path}
                to={item.path}
                onClick={() => setMobileMenuOpen(false)}
                className="block px-3.5 py-2.5 text-sm font-medium text-slate-200 hover:bg-surface-elevated rounded-lg"
              >
                {item.label}
              </Link>
            ))}
            <RequireRole roles={["admin"]}>
              {adminNavItems.map((item) => (
                <Link
                  key={item.path}
                  to={item.path}
                  onClick={() => setMobileMenuOpen(false)}
                  className="block px-3.5 py-2.5 text-sm font-medium text-slate-200 hover:bg-surface-elevated rounded-lg"
                >
                  {item.label}
                </Link>
              ))}
            </RequireRole>
            <div className="pt-2">
              <button
                onClick={logout}
                className="w-full text-left px-3.5 py-2.5 text-sm font-medium text-rose-400 hover:bg-surface-elevated rounded-lg"
              >
                Sign Out
              </button>
            </div>
          </div>
        )}

        {/* Main Routed Page Content */}
        <main className="min-h-0 flex-1 overflow-y-auto p-5 sm:p-8 lg:p-10">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
