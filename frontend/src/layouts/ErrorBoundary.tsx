import React from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, Home } from "lucide-react";
import { Button } from "../components/Button";

export function NotFoundPage() {
  return (
    <div className="flex flex-col items-center justify-center min-h-[70vh] text-center px-4">
      <div className="rounded-full bg-surface-elevated p-4 mb-4">
        <AlertTriangle className="h-8 w-8 text-amber-500 dark:text-amber-400" />
      </div>
      <h1 className="text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-100">404 - Page Not Found</h1>
      <p className="text-sm text-slate-600 dark:text-slate-400 max-w-md mt-2">
        The security console resource you requested does not exist or may have been deleted.
      </p>
      <div className="mt-6">
        <Link to="/targets">
          <Button variant="outline">
            <Home className="h-4 w-4 mr-2" />
            Back to Targets
          </Button>
        </Link>
      </div>
    </div>
  );
}

interface ErrorBoundaryState {
  hasError: boolean;
  error: Error | null;
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, ErrorBoundaryState> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, errorInfo: React.ErrorInfo) {
    console.error("ErrorBoundary caught an unhandled error:", error, errorInfo);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="flex flex-col items-center justify-center min-h-screen bg-canvas text-slate-900 dark:text-slate-100 p-6 text-center">
          <div className="max-w-md w-full rounded-2xl bg-surface p-6 shadow-xl">
            <AlertTriangle className="h-10 w-10 text-rose-500 dark:text-rose-400 mx-auto mb-3" />
            <h2 className="text-lg font-bold text-rose-700 dark:text-rose-300">Application Error</h2>
            <p className="text-xs text-slate-600 dark:text-slate-300 mt-2">
              A frontend rendering error occurred in this view.
            </p>
            <div className="mt-4 rounded-xl bg-surface-inset p-3 text-left font-mono text-[11px] text-slate-700 dark:text-slate-400 overflow-x-auto">
              {this.state.error?.message || "Unknown error"}
            </div>
            <div className="mt-4">
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  this.setState({ hasError: false, error: null });
                  window.location.href = "/targets";
                }}
              >
                Reload Console
              </Button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}

