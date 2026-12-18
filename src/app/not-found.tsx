import { GodsEye } from "@/components/GodsEye";
import { WorldMapBackground } from "@/components/WorldMapBackground";
import { GlassCard } from "@/components/ui/GlassCard";
import { NeonLink } from "@/components/ui/NeonButton";
import { MotionProvider } from "@/components/motion/MotionPrimitives";

export default function NotFoundPage() {
  return (
    <MotionProvider>
      <div className="relative min-h-screen flex items-center justify-center bg-[#020611] px-4 py-12 text-[#E6F1FF] overflow-hidden">
        <WorldMapBackground intensity="subtle" />

        <GlassCard chamfer glowColor="rgba(255, 59, 92, 0.2)" className="relative z-10 max-w-md w-full p-8 text-center">
          <div className="flex flex-col items-center space-y-5">
            <GodsEye variant="glitch" />
            <div className="space-y-2">
              <div className="font-mono text-xs tracking-widest text-[#FF3B5C]">
                ERR // 404 TELEMETRY LOST
              </div>
              <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-wider text-[#E6F1FF]">
                TARGET NOT FOUND
              </h1>
              <p className="text-xs sm:text-sm text-[#8FA9CC] leading-relaxed">
                Orbital sweep could not locate the requested sector or endpoint. Return to the main command center.
              </p>
            </div>
            <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
              <NeonLink href="/" variant="primary">
                Return Home
              </NeonLink>
              <NeonLink href="/console" variant="outline">
                Open Console
              </NeonLink>
            </div>
          </div>
        </GlassCard>
      </div>
    </MotionProvider>
  );
}
