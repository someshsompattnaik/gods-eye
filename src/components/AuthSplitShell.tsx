"use client";

import type { ReactNode } from "react";
import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import { GodsEye } from "@/components/GodsEye";
import { WorldMapBackground } from "@/components/WorldMapBackground";
import { GlassCard } from "@/components/ui/GlassCard";
import { MotionProvider } from "@/components/motion/MotionPrimitives";

export function AuthSplitShell({
  title,
  subtitle,
  backHref = "/",
  backLabel = "Back",
  scanning = false,
  glitchError = false,
  children,
}: {
  title: string;
  subtitle: string;
  backHref?: string;
  backLabel?: string;
  terminalLine?: string;
  scanning?: boolean;
  glitchError?: boolean;
  children: ReactNode;
}) {
  return (
    <MotionProvider>
      <div className="relative min-h-screen flex flex-col justify-center bg-[#020611] px-4 py-8 text-[#E6F1FF] overflow-hidden">
        <WorldMapBackground intensity="subtle" />

        <div className="relative z-10 mx-auto w-full max-w-5xl">
          <div className="grid grid-cols-1 lg:grid-cols-12 items-center gap-8 lg:gap-10">
            {/* Left Side: Big Sci-Fi Eye */}
            <div className="hidden lg:flex lg:col-span-6 flex-col items-center justify-center text-center">
              <GodsEye
                variant={glitchError ? "glitch" : "hero"}
                size={380}
                irisContract={scanning}
              />
            </div>

            {/* Right Side: Glass Auth Card with HUD Brackets */}
            <div className="lg:col-span-6 w-full max-w-md mx-auto space-y-4">
              <GlassCard
                chamfer
                glowColor={glitchError ? "rgba(255, 59, 92, 0.25)" : "rgba(30, 144, 255, 0.22)"}
                className={`p-6 sm:p-8 ${
                  glitchError ? "animate-glitch-shake border-[#FF3B5C]/70" : ""
                }`}
              >
                <Link
                  href={backHref}
                  className="inline-flex items-center gap-1.5 font-hud text-xs uppercase tracking-wider text-[#8FA9CC] hover:text-[#22D3EE] mb-5 transition-colors"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  {backLabel}
                </Link>

                <div className="flex items-center gap-3 mb-6">
                  <GodsEye variant={glitchError ? "glitch" : "small"} size={36} />
                  <div>
                    <h1 className="font-display text-lg font-bold tracking-wider text-[#E6F1FF]">
                      {title}
                    </h1>
                    <p className="text-xs text-[#8FA9CC]">{subtitle}</p>
                  </div>
                </div>

                {children}
              </GlassCard>

              <p className="text-center font-hud text-[11px] uppercase tracking-widest text-[#8FA9CC]/85">
                Made With Love By Somesh Som Pattnaik
              </p>
            </div>
          </div>
        </div>
      </div>
    </MotionProvider>
  );
}
