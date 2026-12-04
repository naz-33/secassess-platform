export interface AiErrorInfo {
  title: string;
  message: string;
  canRetry: boolean;
}

/**
 * Redacts potential API keys or bearer tokens from raw error strings before UI display.
 */
export function sanitizeAiErrorText(raw: string): string {
  return raw
    .replace(/AIza[0-9A-Za-z_-]{10,}/g, "[REDACTED_API_KEY]")
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, "Bearer [REDACTED]")
    .replace(/(api[_-]?key\s*[:=]\s*)[^\s,;]+/gi, "$1[REDACTED]");
}

/**
 * Extracts a safe, printable raw error string for technical details display.
 */
export function formatAiTechnicalDetails(error: unknown): string {
  if (!error) return "";
  let raw = "";
  if (typeof error === "string") {
    raw = error;
  } else if (typeof error === "number") {
    raw = `HTTP ${error}`;
  } else if (error instanceof Error) {
    const status = (error as { status?: unknown }).status;
    if (typeof status === "number" && status > 0 && !error.message.includes(String(status))) {
      raw = `${status}: ${error.message}`;
    } else {
      raw = error.message;
    }
  } else if (typeof error === "object" && "message" in error) {
    const msg = (error as { message?: unknown }).message;
    const status = (error as { status?: unknown }).status;
    if (typeof msg === "string") {
      raw =
        typeof status === "number" && status > 0 && !msg.includes(String(status))
          ? `${status}: ${msg}`
          : msg;
    }
  }
  return sanitizeAiErrorText(raw.trim());
}

/**
 * Maps a raw AI error string, HTTP status code, or ApiError into a user-friendly
 * title, message, and whether retrying is allowed.
 */
export function getAiErrorMessage(error: unknown): AiErrorInfo {
  let status: number | undefined;
  let rawMessage = "";

  if (typeof error === "number") {
    status = error;
  } else if (typeof error === "string") {
    rawMessage = error;
  } else if (error && typeof error === "object") {
    if ("status" in error && typeof (error as { status?: unknown }).status === "number") {
      status = (error as { status: number }).status;
    }
    if ("message" in error && typeof (error as { message?: unknown }).message === "string") {
      rawMessage = (error as { message: string }).message;
    }
  }

  const combined = `${status !== undefined ? status : ""} ${rawMessage}`.toLowerCase();

  if (
    status === 429 ||
    combined.includes("429") ||
    combined.includes("quota") ||
    combined.includes("rate limit")
  ) {
    return {
      title: "AI quota reached",
      message: "The AI service has reached its usage limit. Please try again later.",
      canRetry: false,
    };
  }

  if (
    status === 502 ||
    status === 504 ||
    combined.includes("502") ||
    combined.includes("504") ||
    combined.includes("timed out") ||
    combined.includes("deadline")
  ) {
    return {
      title: "AI took too long",
      message: "The AI service did not respond in time. Please try again in a moment.",
      canRetry: true,
    };
  }

  if (
    status === 503 ||
    combined.includes("503") ||
    combined.includes("disabled") ||
    combined.includes("not configured")
  ) {
    return {
      title: "AI unavailable",
      message: "AI features are currently unavailable.",
      canRetry: false,
    };
  }

  return {
    title: "AI analysis failed",
    message: "Something went wrong while running the analysis. Please try again.",
    canRetry: true,
  };
}
