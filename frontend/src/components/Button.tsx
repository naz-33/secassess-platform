import React from "react";

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "danger" | "ghost" | "outline";
  size?: "sm" | "md" | "lg";
  isLoading?: boolean;
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  (
    {
      children,
      variant = "primary",
      size = "md",
      isLoading = false,
      disabled,
      className = "",
      ...props
    },
    ref
  ) => {
    const baseStyles =
      "inline-flex items-center justify-center font-semibold rounded-lg transition-colors focus:outline-none focus:ring-2 focus:ring-offset-2 disabled:opacity-50 disabled:cursor-not-allowed select-none";

    const variantStyles = {
      primary:
        "bg-cyan-600 text-white hover:bg-cyan-700 focus:ring-cyan-500 focus:ring-offset-canvas dark:bg-cyan-500 dark:text-slate-950 dark:hover:bg-cyan-400 dark:focus:ring-cyan-400",
      secondary:
        "bg-surface-elevated text-slate-800 hover:bg-surface-hover focus:ring-slate-400 focus:ring-offset-canvas dark:text-slate-100",
      danger:
        "bg-rose-600 text-white hover:bg-rose-500 focus:ring-rose-500 focus:ring-offset-canvas",
      outline:
        "bg-surface-elevated text-slate-800 hover:bg-surface-hover focus:ring-slate-400 focus:ring-offset-canvas dark:bg-surface-elevated/70 dark:text-slate-200 dark:hover:text-white dark:focus:ring-slate-500",
      ghost:
        "text-slate-600 hover:text-slate-900 hover:bg-surface-elevated focus:ring-slate-400 focus:ring-offset-canvas dark:text-slate-300 dark:hover:text-white dark:focus:ring-slate-500",
    };

    const sizeStyles = {
      sm: "px-3 py-1.5 text-xs gap-1.5",
      md: "px-4 py-2.5 text-sm gap-2",
      lg: "px-5 py-3 text-base gap-2.5",
    };

    return (
      <button
        ref={ref}
        disabled={disabled || isLoading}
        className={`${baseStyles} ${variantStyles[variant]} ${sizeStyles[size]} ${className}`}
        {...props}
      >
        {isLoading && (
          <span
            data-testid="loading-spinner"
            className="h-4 w-4 animate-spin rounded-full border-2 border-current border-t-transparent"
          />
        )}
        {children}
      </button>
    );
  }
);

Button.displayName = "Button";

