"use client";

import { cn } from "@/lib/utils";

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || "UNKNOWN").toUpperCase();
  const styles: Record<string, string> = {
    CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/40",
    HIGH: "bg-orange-500/15 text-orange-300 border-orange-500/40",
    MEDIUM: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    LOW: "bg-sky-500/15 text-sky-300 border-sky-500/40",
    NONE: "bg-slate-700/40 text-slate-300 border-slate-600/40",
    UNKNOWN: "bg-slate-800 text-slate-400 border-slate-700",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-semibold tracking-wide font-mono",
        styles[s] ?? styles.UNKNOWN
      )}
    >
      {s}
    </span>
  );
}

export function VerdictBadge({ verdict }: { verdict: string }) {
  const v = (verdict || "unknown").toLowerCase();
  const styles: Record<string, string> = {
    malicious: "bg-rose-500/20 text-rose-300 border-rose-500/50",
    suspicious: "bg-amber-500/20 text-amber-300 border-amber-500/50",
    noise: "bg-purple-500/15 text-purple-300 border-purple-500/40",
    benign: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
    private: "bg-slate-700/50 text-slate-300 border-slate-600",
    unknown: "bg-slate-800 text-slate-400 border-slate-700",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wider",
        styles[v] ?? styles.unknown
      )}
    >
      {v}
    </span>
  );
}

export function KevBadge({ ransomware }: { ransomware?: boolean }) {
  return (
    <span className="inline-flex items-center gap-1 rounded border border-red-500/50 bg-red-500/20 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-red-300">
      CISA KEV{ransomware ? " · RANSOM" : ""}
    </span>
  );
}

export function PriorityPill({ score }: { score: number }) {
  const color =
    score >= 75
      ? "text-rose-300 bg-rose-500/15 border-rose-500/40"
      : score >= 50
      ? "text-amber-300 bg-amber-500/15 border-amber-500/40"
      : "text-sky-300 bg-sky-500/15 border-sky-500/40";
  return (
    <span
      className={cn(
        "inline-flex items-center rounded border px-2 py-0.5 font-mono text-xs font-bold",
        color
      )}
    >
      {score.toFixed(1)}
    </span>
  );
}
