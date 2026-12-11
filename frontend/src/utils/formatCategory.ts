/**
 * Format a snake_case finding category (e.g., "security_headers") into a
 * human-readable title-cased label (e.g., "Security Headers").
 */
export function formatCategoryLabel(category: string): string {
  const normalized = category.trim();
  if (!normalized) return "Other";
  return normalized
    .replace(/[_-]+/g, " ")
    .replace(/\s+/g, " ")
    .split(" ")
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase())
    .join(" ");
}
