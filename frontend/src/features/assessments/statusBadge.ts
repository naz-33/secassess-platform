import type { BadgeProps } from "../../components/Badge";
import type { AssessmentStatus } from "../../api/types";

export function getAssessmentStatusBadge(status: AssessmentStatus | string): {
  variant: NonNullable<BadgeProps["variant"]>;
  label: string;
} {
  switch (status) {
    case "draft":
      return { variant: "neutral", label: "DRAFT" };
    case "in_progress":
      return { variant: "info", label: "IN PROGRESS" };
    case "running":
      return { variant: "warning", label: "RUNNING" };
    case "completed":
      return { variant: "success", label: "COMPLETED" };
    case "archived":
      return { variant: "purple", label: "ARCHIVED" };
    default:
      return { variant: "neutral", label: status.replace("_", " ").toUpperCase() };
  }
}
