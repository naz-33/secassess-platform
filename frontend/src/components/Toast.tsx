import React, { createContext, useContext, useState, useCallback } from "react";
import { CheckCircle2, AlertTriangle, XCircle, Info, X } from "lucide-react";

export type ToastType = "success" | "error" | "warning" | "info";

export interface ToastItem {
  id: string;
  type: ToastType;
  title: string;
  message?: string;
}

interface ToastContextValue {
  showToast: (type: ToastType, title: string, message?: string) => void;
  success: (title: string, message?: string) => void;
  error: (title: string, message?: string) => void;
  info: (title: string, message?: string) => void;
  warning: (title: string, message?: string) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const removeToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const showToast = useCallback(
    (type: ToastType, title: string, message?: string) => {
      const id = Math.random().toString(36).slice(2, 9);
      setToasts((prev) => [...prev, { id, type, title, message }]);
      setTimeout(() => {
        removeToast(id);
      }, 5000);
    },
    [removeToast]
  );

  const success = useCallback((title: string, msg?: string) => showToast("success", title, msg), [showToast]);
  const error = useCallback((title: string, msg?: string) => showToast("error", title, msg), [showToast]);
  const info = useCallback((title: string, msg?: string) => showToast("info", title, msg), [showToast]);
  const warning = useCallback((title: string, msg?: string) => showToast("warning", title, msg), [showToast]);

  return (
    <ToastContext.Provider value={{ showToast, success, error, info, warning }}>
      {children}
      <aside
        aria-label="Notifications"
        className="fixed bottom-4 right-4 z-50 flex flex-col space-y-2 max-w-sm w-full pointer-events-none"
      >
        {toasts.map((toast) => {
          const icons = {
            success: <CheckCircle2 className="h-5 w-5 text-emerald-600 dark:text-emerald-400 shrink-0" />,
            error: <XCircle className="h-5 w-5 text-rose-600 dark:text-rose-400 shrink-0" />,
            warning: <AlertTriangle className="h-5 w-5 text-amber-600 dark:text-amber-400 shrink-0" />,
            info: <Info className="h-5 w-5 text-cyan-600 dark:text-cyan-400 shrink-0" />,
          };

          const borders = {
            success: "border-l-4 border-emerald-500 dark:border-emerald-400 bg-surface text-emerald-900 dark:text-emerald-100",
            error: "border-l-4 border-rose-500 dark:border-rose-400 bg-surface text-rose-900 dark:text-rose-100",
            warning: "border-l-4 border-amber-500 dark:border-amber-400 bg-surface text-amber-900 dark:text-amber-100",
            info: "border-l-4 border-cyan-500 dark:border-cyan-400 bg-surface text-cyan-900 dark:text-cyan-100",
          };

          return (
            <div
              key={toast.id}
              role="alert"
              className={`pointer-events-auto flex items-start space-x-3 rounded-xl p-4 shadow-2xl backdrop-blur transition-all ${borders[toast.type]}`}
            >
              {icons[toast.type]}
              <div className="flex-1 text-sm">
                <p className="font-semibold">{toast.title}</p>
                {toast.message && <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300 break-words">{toast.message}</p>}
              </div>
              <button
                type="button"
                onClick={() => removeToast(toast.id)}
                className="text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white rounded p-0.5"
                aria-label="Dismiss alert"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          );
        })}
      </aside>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const context = useContext(ToastContext);
  if (!context) {
    throw new Error("useToast must be used within ToastProvider");
  }
  return context;
}

