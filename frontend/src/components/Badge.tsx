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
    success: "bg-emerald-500/10 text-emerald-300 border-emerald-500/25",
    danger: "bg-rose-500/10 text-rose-300 border-rose-500/25",
    warning: "bg-amber-500/10 text-amber-300 border-amber-500/25",
    info: "bg-sky-500/10 text-sky-300 border-sky-500/25",
    purple: "bg-slate-700/30 text-slate-300 border-white/10",
    neutral: "bg-white/[0.035] text-slate-400 border-white/10",
  };

  const sizeStyles = {
    sm: "px-1.5 py-0.5 text-[10px] font-semibold tracking-wide gap-1",
    md: "px-2 py-0.5 text-[11px] font-semibold tracking-wide gap-1.5",
  };

  return (
    <span
      className={`inline-flex items-center rounded border uppercase ${variantStyles[variant]} ${sizeStyles[size]} ${className}`}
    >
      {icon && <span className="shrink-0">{icon}</span>}
      <span>{children}</span>
    </span>
  );
}

