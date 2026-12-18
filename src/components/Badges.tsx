"use client";

import { cn } from "@/lib/utils";

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || "UNKNOWN").toUpperCase();
  const styles: Record<string, string> = {
    CRITICAL: "bg-[#FF3B5C]/15 text-[#FF3B5C] border-[#FF3B5C]/50",
    HIGH: "bg-[#FF8A3D]/15 text-[#FF8A3D] border-[#FF8A3D]/50",
    MEDIUM: "bg-[#FFD24A]/15 text-[#FFD24A] border-[#FFD24A]/45",
    LOW: "bg-[#3DDC97]/15 text-[#3DDC97] border-[#3DDC97]/45",
    NONE: "bg-slate-800/70 text-[#8FA9CC] border-sky-400/20",
    UNKNOWN: "bg-slate-900/80 text-[#8FA9CC] border-sky-400/20",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center hud-chamfer-sm border px-2 py-0.5 text-[11px] font-semibold tracking-wider font-mono",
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
    malicious: "bg-[#FF3B5C]/20 text-[#FF3B5C] border-[#FF3B5C]/60",
    suspicious: "bg-[#FF8A3D]/20 text-[#FF8A3D] border-[#FF8A3D]/60",
    noise: "bg-purple-500/15 text-purple-300 border-purple-500/45",
    benign: "bg-[#3DDC97]/15 text-[#3DDC97] border-[#3DDC97]/50",
    private: "bg-slate-800/70 text-[#8FA9CC] border-sky-400/25",
    unknown: "bg-slate-900/80 text-[#8FA9CC] border-sky-400/20",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center hud-chamfer-sm border px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-widest font-mono",
        styles[v] ?? styles.unknown
      )}
    >
      {v}
    </span>
  );
}

export function KevBadge({ ransomware }: { ransomware?: boolean }) {
  return (
    <span className="animate-kev-pulse inline-flex items-center gap-1 hud-chamfer-sm border border-[#FF3B5C]/65 bg-gradient-to-r from-[#FF3B5C]/25 to-[#FF8A3D]/25 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-[#FF8A3D]">
      CISA KEV{ransomware ? " · RANSOM" : ""}
    </span>
  );
}

export function PriorityPill({ score }: { score: number }) {
  const color =
    score >= 75
      ? "text-[#FF3B5C] bg-[#FF3B5C]/15 border-[#FF3B5C]/50"
      : score >= 50
      ? "text-[#FFD24A] bg-[#FFD24A]/15 border-[#FFD24A]/45"
      : "text-[#7DD3FC] bg-[#1E90FF]/15 border-sky-400/45";
  return (
    <span
      className={cn(
        "inline-flex items-center hud-chamfer-sm border px-2 py-0.5 font-mono text-xs font-bold",
        color
      )}
    >
      {score.toFixed(1)}
    </span>
  );
}
