"use client";

import { motion } from "motion/react";

export interface RiskFactor {
  source: string;
  label: string;
  points: number;
  detail: string;
}

export function RiskGauge({
  score,
  verdict,
  factors = [],
}: {
  score: number;
  verdict: string;
  factors?: RiskFactor[];
}) {
  const clamped = Math.max(0, Math.min(100, score));
  const r = 56;
  const circ = 2 * Math.PI * r;
  const dash = (clamped / 100) * circ;
  const ringColor =
    clamped >= 70
      ? "#FF3B5C"
      : clamped >= 40
      ? "#FF8A3D"
      : clamped >= 20
      ? "#FFD24A"
      : "#3DDC97";

  return (
    <div className="flex flex-col items-center gap-4">
      <div className="relative flex items-center justify-center w-36 h-36">
        <svg viewBox="0 0 140 140" className="w-full h-full">
          <circle
            cx="70"
            cy="70"
            r={r}
            fill="none"
            stroke="rgba(56, 189, 248, 0.14)"
            strokeWidth="10"
          />
          <circle
            cx="70"
            cy="70"
            r={r + 8}
            fill="none"
            stroke="rgba(30, 144, 255, 0.2)"
            strokeWidth="1"
            strokeDasharray="4 6"
          />
          <motion.circle
            cx="70"
            cy="70"
            r={r}
            fill="none"
            stroke={ringColor}
            strokeWidth="10"
            strokeLinecap="round"
            initial={{ strokeDasharray: `0 ${circ}` }}
            animate={{ strokeDasharray: `${dash} ${circ - dash}` }}
            transition={{ duration: 0.75, ease: [0.22, 1, 0.36, 1] }}
            transform="rotate(-90 70 70)"
            style={{ filter: `drop-shadow(0 0 8px ${ringColor})` }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="font-display text-3xl font-bold text-[#E6F1FF]">{clamped}</span>
          <span className="font-hud text-[10px] uppercase tracking-widest text-[#8FA9CC]">
            {verdict}
          </span>
        </div>
      </div>

      {factors.length > 0 && (
        <div className="w-full space-y-2">
          {factors.map((f, idx) => {
            const pct = Math.min(100, Math.max(8, Math.round((Math.abs(f.points) / 50) * 100)));
            const isNeg = f.points < 0;
            return (
              <div
                key={`${f.source}-${idx}`}
                className="rounded border border-sky-400/20 bg-[#020611]/80 px-3 py-2 text-xs space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-[#E6F1FF] truncate">{f.label}</span>
                  <span
                    className={`font-mono text-[11px] font-bold ${
                      isNeg ? "text-[#3DDC97]" : "text-[#FF3B5C]"
                    }`}
                  >
                    {f.points > 0 ? `+${f.points}` : f.points} pts
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-900">
                  <div
                    className="h-full rounded-full transition-all duration-500"
                    style={{
                      width: `${pct}%`,
                      backgroundColor: isNeg ? "#3DDC97" : ringColor,
                    }}
                  />
                </div>
                <p className="text-[11px] text-[#8FA9CC]">{f.detail}</p>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
