export type DashboardRange = "24h" | "7d" | "30d" | "90d";

export function parseDashboardRange(raw: string | null | undefined): DashboardRange {
  if (raw === "24h" || raw === "7d" || raw === "30d" || raw === "90d") return raw;
  return "30d";
}

export const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "#f43f5e",
  HIGH: "#f97316",
  MEDIUM: "#eab308",
  LOW: "#38bdf8",
  UNKNOWN: "#94a3b8",
};

export const SOURCE_COLORS: Record<string, string> = {
  openphish: "#38bdf8",
  threatfox: "#a855f7",
  urlhaus: "#f97316",
  feodo: "#ef4444",
  spamhaus_drop: "#eab308",
  malwarebazaar: "#10b981",
  phishing_army: "#ec4899",
  blocklist_de: "#6366f1",
  cinsscore: "#14b8a6",
  manual: "#64748b",
};

export const SOURCE_LABELS: Record<string, string> = {
  openphish: "OpenPhish",
  threatfox: "ThreatFox",
  urlhaus: "URLhaus",
  feodo: "Feodo Tracker",
  spamhaus_drop: "Spamhaus DROP",
  malwarebazaar: "MalwareBazaar",
  phishing_army: "Phishing Army",
  blocklist_de: "Blocklist.de",
  cinsscore: "CINSscore",
  manual: "Manual",
};

export const VERDICT_COLORS: Record<string, string> = {
  malicious: "#f43f5e",
  suspicious: "#f59e0b",
  benign: "#10b981",
  noise: "#a855f7",
  private: "#64748b",
  unknown: "#94a3b8",
};

export const IOC_TYPE_COLORS: Record<string, string> = {
  IPv4: "#38bdf8",
  Domain: "#a855f7",
  Hostname: "#f97316",
  Hash: "#10b981",
  URL: "#eab308",
  CIDR: "#ec4899",
};

export function getSourceColor(source: string): string {
  return SOURCE_COLORS[source.toLowerCase()] ?? "#64748b";
}

export function getSeverityColor(severity: string): string {
  return SEVERITY_COLORS[severity.toUpperCase()] ?? SEVERITY_COLORS.UNKNOWN;
}

export function getVerdictColor(verdict: string): string {
  return VERDICT_COLORS[verdict.toLowerCase()] ?? VERDICT_COLORS.unknown;
}
