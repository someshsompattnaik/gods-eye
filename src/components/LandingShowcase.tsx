"use client";

import { useState } from "react";
import { Database, Hash, Search, ShieldAlert } from "lucide-react";
import { cn } from "@/lib/utils";

const SCREENSHOTS = [
  {
    id: "dashboard",
    title: "CVE & KEV Command Console",
    caption:
      "Track daily NVD 2.0 vulnerabilities, CISA KEV active exploits, EPSS probabilities, and affected vendors/products in one priority view.",
    src: "/screenshots/dashboard.png",
    icon: ShieldAlert,
  },
  {
    id: "triage",
    title: "IP & Network Triage Workbench",
    caption:
      "Inspect ASN, RIR, BGP routing, Shodan InternetDB ports/CVEs, transparent Risk Score Breakdowns, and local Threat Feed evidence.",
    src: "/screenshots/triage.png",
    icon: Search,
  },
  {
    id: "intel",
    title: "Threat Feeds & 500-IOC Excel Export",
    caption:
      "Unified IOC inventory across IPv4, PSL-classified Domains & Hostnames, Hashes, URLs, and CIDRs with live defanging and .xlsx exports.",
    src: "/screenshots/intel.png",
    icon: Database,
  },
  {
    id: "hashes",
    title: "File Hashes & Malware Family View",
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
                "flex items-start gap-3 rounded-xl border p-4 text-left transition-all cursor-pointer",
                active
                  ? "border-sky-400/60 bg-sky-500/15 text-white shadow-lg shadow-sky-500/10"
                  : "border-slate-800 bg-[#080e1c]/90 text-slate-200 hover:border-slate-700"
              )}
            >
              <Icon
                className={cn(
                  "h-4 w-4 mt-0.5 shrink-0",
                  active ? "text-sky-300" : "text-slate-300"
                )}
              />
              <div className="min-w-0">
                <div className="text-xs font-semibold text-white">{shot.title}</div>
                <div className="mt-1 text-[11px] text-slate-300 line-clamp-2">
                  {shot.caption}
                </div>
              </div>
            </button>
          );
        })}
      </div>

      <div className="rounded-2xl border border-slate-800 bg-[#080e1c]/95 p-3 sm:p-4 shadow-2xl shadow-black/60">
        <div className="flex items-center justify-between gap-2 pb-3 px-1">
          <div className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-full bg-rose-500/80" />
            <span className="h-2.5 w-2.5 rounded-full bg-amber-400/80" />
            <span className="h-2.5 w-2.5 rounded-full bg-emerald-400/80" />
            <span className="ml-2 font-mono text-xs text-slate-200">
              GOD&apos;S Eye — {current.title}
            </span>
          </div>
          <span className="hidden sm:inline font-mono text-[11px] text-sky-300">
            Live Console Preview
          </span>
        </div>

        <div className="overflow-hidden rounded-xl border border-slate-800/90 bg-[#04070f]">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img
            src={current.src}
            alt={current.title}
            className="w-full h-auto object-cover"
          />
        </div>

        <p className="mt-3 px-1 text-xs text-slate-200">{current.caption}</p>
      </div>
    </div>
  );
}
