import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
  PieChart,
  Pie,
  LabelList,
} from "recharts";
import { formatCategoryLabel } from "../../../utils/formatCategory";
import { useTheme } from "../../../theme/ThemeContext";

interface TooltipPayloadItem {
  name?: string | number;
  value?: number | string;
  payload?: {
    severity?: string;
    category?: string;
    displayCategory?: string;
    count?: number;
  };
}

interface ChartTooltipProps {
  active?: boolean;
  payload?: TooltipPayloadItem[];
  label?: string | number;
}

function ChartTooltip({ active, payload, label }: ChartTooltipProps) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }

  const item = payload[0];
  const itemName =
    item.payload?.displayCategory ??
    item.payload?.severity ??
    (label != null ? String(label) : undefined) ??
    (item.name != null ? String(item.name) : "Category");
  const count = item.value ?? item.payload?.count ?? 0;

  return (
    <div className="rounded-xl bg-surface-elevated px-3 py-2 text-xs text-slate-900 dark:text-slate-100 shadow-xl">
      <p className="font-semibold text-slate-900 dark:text-slate-100">{itemName}</p>
      <p className="text-slate-600 dark:text-slate-300 tabular-nums">
        {count} {Number(count) === 1 ? "finding" : "findings"}
      </p>
    </div>
  );
}

interface SeverityChartProps {
  confirmedBySeverity: Record<string, number>;
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#ef4444", // red-500
  high: "#f97316", // orange-500
  medium: "#eab308", // yellow-500
  low: "#3b82f6", // blue-500
  info: "#94a3b8", // slate-400
};

export function SeverityDistributionChart({ confirmedBySeverity }: SeverityChartProps) {
  const { theme } = useTheme();
  const isDark = theme === "dark";
  const axisColor = isDark ? "#334155" : "#cbd5e1";
  const tickColor = isDark ? "#64748b" : "#475569";
  const labelColor = isDark ? "#cbd5e1" : "#334155";

  // Always include all 5 severity levels, including 0s
  const levels = ["critical", "high", "medium", "low", "info"];
  const data = levels.map((lvl) => ({
    severity: lvl.toUpperCase(),
    key: lvl,
    count: confirmedBySeverity?.[lvl] || 0,
  }));

  const total = data.reduce((acc, d) => acc + d.count, 0);
  const highestCount = Math.max(0, ...data.map((d) => d.count));
  const yAxisMax = Math.max(3, highestCount);

  return (
    <div className="rounded-xl bg-surface p-4 space-y-3">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-sm font-bold text-slate-900 dark:text-white">
            Confirmed Severity Distribution
          </h2>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Strictly confirmed vulnerabilities only ({total} total)
          </p>
        </div>
      </div>

      <div className="h-36 w-full" aria-hidden="true">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 18, right: 8, left: -24, bottom: 0 }}>
            <XAxis
              dataKey="severity"
              stroke={tickColor}
              fontSize={11}
              tickLine={false}
              axisLine={{ stroke: axisColor }}
            />
            <YAxis
              stroke={tickColor}
              fontSize={11}
              tickLine={false}
              axisLine={{ stroke: axisColor }}
              allowDecimals={false}
              domain={[0, yAxisMax]}
            />
            <Tooltip
              cursor={{ fill: isDark ? "rgba(148, 163, 184, 0.08)" : "rgba(15, 23, 42, 0.05)" }}
              content={<ChartTooltip />}
            />
            <Bar dataKey="count" radius={[4, 4, 0, 0]}>
              <LabelList
                dataKey="count"
                position="top"
                fill={labelColor}
                fontSize={11}
                fontWeight={600}
              />
              {data.map((entry) => (
                <Cell key={entry.key} fill={SEVERITY_COLORS[entry.key] || "#94a3b8"} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>

      {/* Screen-reader accessible severity summary */}
      <dl className="sr-only">
        {data.map((d) => (
          <div key={d.key}>
            <dt>{d.severity}</dt>
            <dd>{d.count}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

interface CategoryChartProps {
  confirmedByCategory: Record<string, number>;
}

const CATEGORY_COLORS = [
  "#06b6d4", // cyan-500
  "#8b5cf6", // violet-500
  "#3b82f6", // blue-500
  "#10b981", // emerald-500
  "#f59e0b", // amber-500
  "#ec4899", // pink-500
  "#64748b", // slate-500
];

export function CategoryDistributionChart({ confirmedByCategory }: CategoryChartProps) {
  const entries = Object.entries(confirmedByCategory || {});
  const data = entries.map(([category, count]) => ({
    category,
    displayCategory: formatCategoryLabel(category),
    count,
  }));

  const total = data.reduce((acc, d) => acc + d.count, 0);

  return (
    <div className="rounded-xl bg-surface p-4 space-y-3">
      <div>
        <h2 className="text-sm font-bold text-slate-900 dark:text-white">
          Confirmed Findings by Category
        </h2>
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Breakdown across vulnerability categories
        </p>
      </div>

      {data.length === 0 ? (
        <p className="py-10 text-center text-xs text-slate-500">
          No confirmed category data recorded yet.
        </p>
      ) : (
        <div className="flex flex-col sm:flex-row items-center gap-4">
          <div className="h-36 w-36 shrink-0" aria-hidden="true">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data}
                  dataKey="count"
                  nameKey="displayCategory"
                  cx="50%"
                  cy="50%"
                  outerRadius={60}
                  innerRadius={32}
                  paddingAngle={2}
                >
                  {data.map((_, index) => (
                    <Cell
                      key={`cat-cell-${index}`}
                      fill={CATEGORY_COLORS[index % CATEGORY_COLORS.length]}
                    />
                  ))}
                </Pie>
                <Tooltip content={<ChartTooltip />} />
              </PieChart>
            </ResponsiveContainer>
          </div>

          {/* Compact Legend */}
          <ul className="flex-1 w-full space-y-1.5 text-xs max-h-36 overflow-y-auto pr-1">
            {data.map((item, index) => {
              const pct = total > 0 ? Math.round((item.count / total) * 100) : 0;
              return (
                <li key={item.category} className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className="h-2.5 w-2.5 rounded-full shrink-0"
                      style={{ backgroundColor: CATEGORY_COLORS[index % CATEGORY_COLORS.length] }}
                    />
                    <span className="text-[11px] font-medium text-slate-700 dark:text-slate-300 truncate">
                      {item.displayCategory}
                    </span>
                  </div>
                  <span className="text-slate-600 dark:text-slate-400 tabular-nums shrink-0">
                    <strong className="text-slate-900 dark:text-slate-200">{item.count}</strong> ({pct}%)
                  </span>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </div>
  );
}
