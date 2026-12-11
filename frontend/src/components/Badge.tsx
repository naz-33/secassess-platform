import React from "react";

export interface BadgeProps {
  children: React.ReactNode;
  variant?: "success" | "danger" | "warning" | "info" | "neutral" | "purple";
  size?: "sm" | "md";
  className?: string;
  icon?: React.ReactNode;
}

export function Badge({
  children,
  variant = "neutral",
  size = "md",
  className = "",
  icon,
}: BadgeProps) {
  const variantStyles = {
    success: "bg-emerald-500/15 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300",
    danger: "bg-rose-500/15 text-rose-700 dark:bg-rose-500/20 dark:text-rose-300",
    warning: "bg-amber-500/15 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300",
    info: "bg-cyan-500/15 text-cyan-700 dark:bg-cyan-500/20 dark:text-cyan-300",
    purple: "bg-indigo-500/15 text-indigo-700 dark:bg-indigo-500/20 dark:text-indigo-300",
    neutral: "bg-surface-elevated text-slate-700 dark:text-slate-300",
  };

  const sizeStyles = {
    sm: "px-2 py-0.5 text-xs font-semibold tracking-wide gap-1.5",
    md: "px-2.5 py-1 text-xs font-semibold tracking-wide gap-1.5",
  };

  return (
    <span
      className={`inline-flex items-center rounded-md uppercase ${variantStyles[variant]} ${sizeStyles[size]} ${className}`}
    >
      {icon && <span className="shrink-0">{icon}</span>}
      <span>{children}</span>
    </span>
  );
}

