"use client";

import { useRef, type ReactNode } from "react";
import { cn } from "@/lib/utils";

export function GlassCard({
  children,
  className = "",
  brackets = true,
  chamfer = false,
  spotlight = true,
  glowColor = "rgba(34, 211, 238, 0.16)",
}: {
  children: ReactNode;
  className?: string;
  brackets?: boolean;
  chamfer?: boolean;
  spotlight?: boolean;
  glowColor?: string;
}) {
  const cardRef = useRef<HTMLDivElement>(null);

  function handlePointerMove(e: React.PointerEvent<HTMLDivElement>) {
    if (!spotlight || e.pointerType === "touch" || !cardRef.current) return;
    const rect = cardRef.current.getBoundingClientRect();
    cardRef.current.style.setProperty("--hud-x", `${e.clientX - rect.left}px`);
    cardRef.current.style.setProperty("--hud-y", `${e.clientY - rect.top}px`);
    cardRef.current.style.setProperty("--hud-op", "1");
  }

  function handlePointerLeave() {
    if (!spotlight || !cardRef.current) return;
    cardRef.current.style.setProperty("--hud-op", "0");
  }

  return (
    <div
      ref={cardRef}
      onPointerMove={handlePointerMove}
      onPointerLeave={handlePointerLeave}
      style={
        {
          "--hud-glow-col": glowColor,
          "--hud-op": "0",
        } as React.CSSProperties
      }
      className={cn(
        "group relative overflow-hidden border border-sky-400/25 bg-[rgba(8,20,45,0.55)] backdrop-blur-[14px] transition-colors duration-300 hover:border-cyan-400/50",
        chamfer ? "hud-chamfer" : "rounded-lg",
        className
      )}
    >
      {/* Pointer Radial Glow */}
      {spotlight && (
        <div
          aria-hidden
          className="pointer-events-none absolute -inset-px transition-opacity duration-300"
          style={{
            opacity: "var(--hud-op, 0)",
            background:
              "radial-gradient(340px circle at var(--hud-x, 50%) var(--hud-y, 50%), var(--hud-glow-col), transparent 72%)",
          }}
        />
      )}

      {/* Top Glowing Light Line */}
      <span
        aria-hidden
        className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-cyan-400/75 to-transparent"
      />

      {/* 4 Corner HUD Brackets */}
      {brackets && (
        <>
          <span
            aria-hidden
            className="pointer-events-none absolute top-0 left-0 h-2.5 w-2.5 border-t-2 border-l-2 border-cyan-400/80"
          />
          <span
            aria-hidden
            className="pointer-events-none absolute top-0 right-0 h-2.5 w-2.5 border-t-2 border-r-2 border-cyan-400/80"
          />
          <span
            aria-hidden
            className="pointer-events-none absolute bottom-0 left-0 h-2.5 w-2.5 border-b-2 border-l-2 border-cyan-400/80"
          />
          <span
            aria-hidden
            className="pointer-events-none absolute bottom-0 right-0 h-2.5 w-2.5 border-b-2 border-r-2 border-cyan-400/80"
          />
        </>
      )}

      <div className="relative z-10 h-full">{children}</div>
    </div>
  );
}
