import { useState } from "react";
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
} from "lucide-react";
import { useAuth } from "../auth";
import { Badge } from "../components/Badge";
import { RequireRole } from "../auth/RequireRole";
import { AIStatusIndicator } from "../features/ai/components/AIStatusIndicator";

export function AppShell() {
  const { user, role, logout } = useAuth();
  const location = useLocation();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const navItems = [
    { label: "Targets & Scope", path: "/targets", icon: <Shield className="h-4 w-4" /> },
    { label: "Assessments", path: "/assessments", icon: <Layers className="h-4 w-4" /> },
    { label: "Findings", path: "/findings", icon: <Terminal className="h-4 w-4" /> },
    { label: "Dashboard", path: "/dashboard", icon: <BarChart3 className="h-4 w-4" /> },
    { label: "Reports", path: "/reports", icon: <FileText className="h-4 w-4" /> },
  ];

  const adminNavItems = [
    { label: "Users", path: "/users", icon: <Users className="h-4 w-4" /> },
    { label: "Audit Log", path: "/audit", icon: <ScrollText className="h-4 w-4" /> },
  ];

  const getRoleBadgeVariant = (r?: string | null) => {
    switch (r) {
      case "admin":
        return "purple";
      case "assessor":
        return "info";
      default:
        return "neutral";
    }
  };

  return (
    <div className="flex h-screen bg-canvas text-slate-100 overflow-hidden">
      {/* Sidebar for Desktop */}
      <aside className="hidden md:flex md:w-64 md:flex-col md:inset-y-0 bg-surface">
        <div className="flex flex-col flex-1 min-h-0">
          {/* Logo / Header */}
          <div className="flex items-center h-16 shrink-0 px-5">
            <div className="flex items-center space-x-3">
              <img
                src="/prism-logo.png"
                alt="PRISM"
                className="h-9 w-9 object-contain"
              />
              <div>
                <span className="font-extrabold text-lg tracking-tight text-white block leading-none">
                  PRISM
                </span>
                <span className="text-[11px] font-medium text-slate-400">
                  Security Workbench
                </span>
              </div>
            </div>
          </div>

          {/* Navigation Links */}
          <div className="flex-1 flex flex-col justify-between overflow-y-auto px-3 py-5">
            <nav className="space-y-1">
              <span className="px-3.5 text-xs font-semibold uppercase tracking-wider text-slate-500">
                Workspace
              </span>
              <div className="mt-2.5 space-y-1">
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
                <div className="pt-7">
                  <span className="px-3.5 text-xs font-semibold uppercase tracking-wider text-slate-500">
                    Administration
                  </span>
                  <div className="mt-2.5 space-y-1">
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
            <div className="pt-4 mt-4 rounded-xl bg-surface-inset p-3.5 space-y-2.5">
              <p className="text-sm font-semibold text-slate-100 truncate">{user?.name || "User"}</p>
              <div className="flex items-center justify-between">
                <Badge variant={getRoleBadgeVariant(role)} size="sm">
                  {role?.toUpperCase() || "VIEWER"}
                </Badge>
                <button
                  onClick={logout}
                  className="text-slate-400 hover:text-rose-400 text-xs font-medium flex items-center space-x-1.5 transition-colors"
                  title="Sign out"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  <span>Sign Out</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-h-0 flex-1 min-w-0 flex-col overflow-hidden">
        {/* Top Header Notice Bar */}
        <header className="h-16 bg-surface/50 px-5 sm:px-8 flex items-center justify-between shrink-0">
          <div className="flex items-center space-x-3">
            <button
              onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
              className="md:hidden text-slate-300 hover:text-white p-1.5 rounded-lg bg-surface-elevated"
              aria-label="Toggle navigation"
            >
              {mobileMenuOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
            </button>
          </div>

          <div className="flex items-center space-x-3">
            <AIStatusIndicator />
            <span className="hidden sm:inline-block text-xs text-slate-300 font-mono">
              {user?.email}
            </span>
            <Badge variant={getRoleBadgeVariant(role)} size="sm">
              {role?.toUpperCase() || "VIEWER"}
            </Badge>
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
