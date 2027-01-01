export type SafeVerdict = "legitimate" | "suspicious" | "phishing" | "unknown";

const KNOWN_VERDICTS = new Set<string>(["legitimate", "suspicious", "phishing"]);

const SOURCE_LABELS: Record<string, string> = {
  ml_model: "ML Model",
  "ml_model+ip_policy": "ML + IP Policy",
  "ml_model+weak_signal_guard": "ML + Weak-Signal Guard",
  allow_list: "Allow List",
  block_list: "Block List",
};

export function formatDisplayUrl(normalizedUrl?: string | null, rawUrl?: string | null): string {
  const norm = typeof normalizedUrl === "string" ? normalizedUrl.trim() : "";
  if (norm) return norm;
  const raw = typeof rawUrl === "string" ? rawUrl.trim() : "";
  return raw || "Unknown URL";
}

export function normalizeVerdict(verdict?: string | null): SafeVerdict {
  if (typeof verdict !== "string") return "unknown";
  const cleaned = verdict.trim().toLowerCase();
  if (KNOWN_VERDICTS.has(cleaned)) {
    return cleaned as SafeVerdict;
  }
  return "unknown";
}

export function getVerdictPillClass(verdict?: string | null): string {
  const normalized = normalizeVerdict(verdict);
  return normalized === "unknown" ? "pill pill-neutral" : `pill pill-${normalized}`;
}

export function formatRiskScore(score: unknown): string {
  let num: number;
  if (typeof score === "number") {
    num = score;
  } else if (typeof score === "string" && score.trim() !== "") {
    num = Number(score);
  } else {
    return "N/A";
  }
  if (!Number.isFinite(num)) {
    return "N/A";
  }
  const clamped = Math.min(1, Math.max(0, num));
  return `${(clamped * 100).toFixed(1)}%`;
}

export function formatDecisionSource(source?: string | null, cached?: boolean): string {
  const raw = typeof source === "string" ? source.trim() : "";
  const label = raw ? (SOURCE_LABELS[raw] ?? raw) : "Unknown";
  return cached ? `${label} (cached)` : label;
}

export function formatTimestamp(value?: string | null): string {
  if (typeof value !== "string" || !value.trim()) {
    return "Unknown";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return "Unknown";
  }
  return date.toLocaleString();
}
