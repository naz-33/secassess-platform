export interface PrismBrandProps {
  size?: "sm" | "lg";
  subtitle?: string;
}

/**
 * Custom flat geometric PRISM brand mark and wordmark.
 */
export function PrismBrand({ size = "sm", subtitle }: PrismBrandProps) {
  const iconSize = size === "lg" ? "h-10 w-10" : "h-8 w-8";
  const titleSize = size === "lg" ? "text-xl tracking-[0.12em]" : "text-[17px] tracking-[0.14em]";

  return (
    <div className="inline-flex items-center gap-3 select-none">
      {/* Flat Faceted Optical Prism Mark */}
      <svg
        viewBox="0 0 36 36"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={`${iconSize} shrink-0`}
        aria-hidden="true"
      >
        {/* Left illuminated facet */}
        <polygon points="18,3 4,29 18,24" fill="#22D3EE" />
        {/* Right shadowed facet */}
        <polygon points="18,3 32,29 18,24" fill="#0E7490" />
        {/* Inner refraction base */}
        <polygon points="4,29 18,24 32,29 18,33" fill="#1E293B" />
        {/* Refracted spectrum accents */}
        <polygon points="18,24 25,29 18,33" fill="#818CF8" />
        <polygon points="18,24 11,29 18,33" fill="#34D399" />
      </svg>

      <div className="flex flex-col">
        <div className="flex items-center gap-2">
          <span className={`font-extrabold text-white leading-none ${titleSize}`}>
            PRISM
          </span>
          {size === "sm" && (
            <span className="h-1.5 w-1.5 rounded-full bg-cyan-400" aria-hidden="true" />
          )}
        </div>
        {subtitle && (
          <span className="mt-1 text-xs font-medium text-slate-400 leading-none">
            {subtitle}
          </span>
        )}
      </div>
    </div>
  );
}
