export interface PrismBrandProps {
  size?: "sm" | "lg";
  subtitle?: string;
}

/**
 * Custom flat geometric PRISM brand mark and bespoke faceted SVG wordmark.
 */
export function PrismBrand({ size = "sm", subtitle }: PrismBrandProps) {
  const iconSize = size === "lg" ? "h-10 w-10" : "h-8 w-8";
  const wordmarkHeight = size === "lg" ? "h-6" : "h-[18px]";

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
        <span className="sr-only">PRISM</span>
        {/* Custom Faceted Geometric Wordmark */}
        <svg
          viewBox="0 0 98 24"
          preserveAspectRatio="xMinYMid meet"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
          className={`${wordmarkHeight} w-auto self-start shrink-0`}
          aria-hidden="true"
        >
          {/* P */}
          <path
            fillRule="evenodd"
            clipRule="evenodd"
            d="M0 21V3H12.8L16 6.2V10.8L12.8 14H3.3V21H0ZM3.3 6.2V10.8H11.4L12.7 9.5V7.5L11.4 6.2H3.3Z"
            className="fill-slate-900 dark:fill-slate-50"
          />
          {/* R */}
          <path
            fillRule="evenodd"
            clipRule="evenodd"
            d="M21 21V3H33.8L37 6.2V10.8L33.8 14H24.3V21H21ZM24.3 6.2V10.8H32.4L33.7 9.5V7.5L32.4 6.2H24.3Z"
            className="fill-slate-900 dark:fill-slate-50"
          />
          <path d="M29.4 13.6H33.4L37.8 21H33.8L29.4 13.6Z" className="fill-slate-900 dark:fill-slate-50" />
          {/* I — diagonally refracted beam */}
          <path d="M43 3H46.5V9.5L43 12V3Z" className="fill-slate-900 dark:fill-slate-50" />
          <path d="M43 14.5L46.5 12V21H43V14.5Z" className="fill-cyan-600 dark:fill-cyan-400" />
          {/* S */}
          <path
            d="M52 5.8L54.8 3H68V6.2H56.2L55.2 7.2V9.4L56.2 10.4H65.2L68 13.2V18.2L65.2 21H52V17.8H63.8L64.8 16.8V14.6L63.8 13.6H54.8L52 10.8V5.8Z"
            className="fill-slate-900 dark:fill-slate-50"
          />
          {/* M */}
          <path d="M73 21V3H76.6L84.5 13.4V18.4L76.3 7.8V21H73Z" className="fill-slate-900 dark:fill-slate-50" />
          <path d="M96 21V3H92.4L84.5 13.4V18.4L92.7 7.8V21H96Z" className="fill-slate-500 dark:fill-slate-300" />
        </svg>

        {subtitle && (
          <span className="mt-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 leading-none">
            {subtitle}
          </span>
        )}
      </div>
    </div>
  );
}
