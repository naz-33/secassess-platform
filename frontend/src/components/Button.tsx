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
        "bg-cyan-500 text-slate-950 hover:bg-cyan-400 focus:ring-cyan-400 focus:ring-offset-canvas",
      secondary:
        "bg-surface-elevated text-slate-100 hover:bg-surface-hover focus:ring-slate-400 focus:ring-offset-canvas",
      danger:
        "bg-rose-600 text-white hover:bg-rose-500 focus:ring-rose-500 focus:ring-offset-canvas",
      outline:
        "bg-surface-elevated/70 text-slate-200 hover:bg-surface-hover hover:text-white focus:ring-slate-500 focus:ring-offset-canvas",
      ghost:
        "text-slate-300 hover:text-white hover:bg-surface-elevated focus:ring-slate-500 focus:ring-offset-canvas",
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

