"use client";

import { useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { Database, Hash, Search, ShieldAlert } from "lucide-react";
import { TiltedStage } from "@/components/motion/MotionPrimitives";
import { GlassCard } from "@/components/ui/GlassCard";
import { cn } from "@/lib/utils";

const SCREENSHOTS = [
  {
    id: "dashboard",
    title: "CVE Console",
    fullTitle: "CVE & KEV Command Console",
    caption:
      "Track daily NVD 2.0 vulnerabilities, CISA KEV active exploits, EPSS probabilities, and affected vendors/products in one priority view.",
    src: "/screenshots/dashboard.png",
    icon: ShieldAlert,
  },
  {
    id: "triage",
    title: "IP Triage Workbench",
    fullTitle: "IP & Network Triage Workbench",
    caption:
      "Inspect ASN, RIR, BGP routing, Shodan InternetDB ports/CVEs, transparent Risk Score Breakdowns, and local Threat Feed evidence.",
    src: "/screenshots/triage.png",
    icon: Search,
  },
  {
    id: "intel",
    title: "Threat Feeds & Excel Export",
    fullTitle: "Threat Feeds & 500-IOC Excel Export",
    caption:
      "Unified IOC inventory across IPv4, PSL-classified Domains & Hostnames, Hashes, URLs, and CIDRs with live defanging and .xlsx exports.",
    src: "/screenshots/intel.png",
    icon: Database,
  },
  {
    id: "hashes",
    title: "File Hashes & Malware",
    fullTitle: "File Hashes & Malware Family View",
    caption:
      "Browse MalwareBazaar & ThreatFox samples with separated File Type pills, one-click MD5/SHA1/SHA256 copy buttons, and full detail drawers.",
    src: "/screenshots/hashes.png",
    icon: Hash,
  },
];

export function LandingShowcase() {
  const [activeId, setActiveId] = useState(SCREENSHOTS[0].id);
  const current = SCREENSHOTS.find((s) => s.id === activeId) ?? SCREENSHOTS[0];

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {SCREENSHOTS.map((shot) => {
          const Icon = shot.icon;
          const active = shot.id === current.id;
          return (
            <button
              key={shot.id}
              type="button"
              onClick={() => setActiveId(shot.id)}
              className={cn(
                "relative flex items-start gap-3 hud-chamfer-sm border p-4 text-left transition-all cursor-pointer overflow-hidden",
                active
                  ? "border-cyan-400/75 text-white shadow-[0_0_24px_rgba(30,144,255,0.28)]"
                  : "border-sky-400/25 bg-[rgba(8,20,45,0.55)] backdrop-blur-md text-[#E6F1FF] hover:border-cyan-400/45"
              )}
            >
              {active && (
                <motion.div
                  layoutId="showcase-active-pill"
                  transition={{ type: "spring", stiffness: 360, damping: 30 }}
                  className="absolute inset-0 bg-gradient-to-br from-[#1E90FF]/25 to-[#22D3EE]/10"
                />
              )}
              <Icon
                className={cn(
                  "relative z-10 h-4 w-4 mt-0.5 shrink-0",
                  active ? "text-[#22D3EE]" : "text-[#8FA9CC]"
                )}
              />
              <div className="relative z-10 min-w-0">
                <div className="font-hud text-sm font-bold tracking-wide uppercase text-[#E6F1FF]">
                  {shot.title}
                </div>
                <div className="mt-1 text-[11px] text-[#8FA9CC] line-clamp-2">
                  {shot.caption}
                </div>
              </div>
            </button>
          );
        })}
      </div>

      <TiltedStage>
        <GlassCard className="p-3 sm:p-4 shadow-[0_0_40px_rgba(30,144,255,0.2)]">
          <div className="flex items-center justify-between gap-2 pb-3 px-1">
            <div className="flex items-center gap-2 min-w-0">
              <span className="h-2.5 w-2.5 rounded-full bg-[#FF3B5C] shrink-0" />
              <span className="h-2.5 w-2.5 rounded-full bg-[#FFD24A] shrink-0" />
              <span className="h-2.5 w-2.5 rounded-full bg-[#3DDC97] shrink-0" />
              <span className="ml-2 font-mono text-xs text-[#7DD3FC] truncate">
                GOD&apos;S EYE // {current.fullTitle.toUpperCase()}
              </span>
            </div>
            <span className="hidden sm:inline font-mono text-[11px] text-[#22D3EE] shrink-0">
              ORBITAL TELEMETRY LIVE
            </span>
          </div>

          <div className="relative overflow-hidden rounded border border-sky-400/25 bg-[#020611]">
            {/* Scanning light beam overlay across preview */}
            <div
              aria-hidden
              className="pointer-events-none absolute inset-x-0 top-0 z-20 h-20 bg-gradient-to-b from-transparent via-cyan-400/15 to-transparent animate-scanline-sweep"
            />
            <AnimatePresence mode="wait">
              <motion.div
                key={current.id}
                initial={{ opacity: 0, scale: 0.985, y: 6 }}
                animate={{ opacity: 1, scale: 1, y: 0 }}
                exit={{ opacity: 0, scale: 0.985, y: -6 }}
                transition={{ duration: 0.25, ease: [0.22, 1, 0.36, 1] }}
              >
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img
                  src={current.src}
                  alt={current.fullTitle}
                  className="w-full h-auto object-cover"
                />
              </motion.div>
            </AnimatePresence>
          </div>

          <p className="mt-3 px-1 text-xs text-[#8FA9CC]">{current.caption}</p>
        </GlassCard>
      </TiltedStage>
    </div>
  );
}
