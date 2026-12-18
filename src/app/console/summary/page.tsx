"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useAutoRefresh } from "@/lib/hooks/use-auto-refresh";
import { ArrowLeft, Printer } from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { GlassCard } from "@/components/ui/GlassCard";
import { NeonButton, NeonLink } from "@/components/ui/NeonButton";
import { CountUpStat } from "@/components/motion/CountUpStat";
import {
  ChartCard,
  HorizontalBarChart,
  ScatterMatrixChart,
  StackedBarChart,
} from "@/components/charts/SvgCharts";
import { SEVERITY_COLORS, SOURCE_COLORS, SOURCE_LABELS } from "@/lib/analytics/colors";

interface SummaryResponse {
  stats: {
    totalCves: number;
    criticalCves: number;
    kevCount: number;
    activeIocs: number;
  };
  analytics?: {
    todayStrip: {
      date: string;
      newCves24h: number;
      newIocs24h: number;
      newKev7d: number;
      kevDue14d: number;
    };
    vulnerabilities: {
      priorityMatrix: Array<{
        cveId: string;
        cvss: number;
        epss: number;
        isKev: boolean;
        severity: string;
        priority: number;
      }>;
      volumeByDay: Array<{
        date: string;
        critical: number;
        high: number;
        medium: number;
        total: number;
      }>;
    };
    threatFeeds: {
      dailyBySource: Array<{ date: string; sources: Record<string, number> }>;
      topMalwareFamilies: Array<{ label: string; count: number }>;
    };
  } | null;
}

export default function WeeklySummaryPage() {
  const router = useRouter();
  const [data, setData] = useState<SummaryResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const loadSummary = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const res = await fetch("/api/dashboard?range=7d", { cache: "no-store" });
      if (res.ok) {
        setData(await res.json());
      }
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const id = setTimeout(() => {
      void loadSummary();
    }, 0);
    return () => clearTimeout(id);
  }, [loadSummary]);

  useAutoRefresh(() => loadSummary(true), 60_000);

  const analytics = data?.analytics;

  const cveVolume7d = useMemo(
    () =>
      (analytics?.vulnerabilities.volumeByDay ?? []).map((d) => ({
        label: d.date,
        values: { CRITICAL: d.critical, HIGH: d.high, MEDIUM: d.medium },
      })),
    [analytics?.vulnerabilities.volumeByDay]
  );

  const feedSeries = useMemo(() => {
    const seen = new Set<string>();
    for (const r of analytics?.threatFeeds.dailyBySource ?? []) {
      for (const [k, v] of Object.entries(r.sources)) {
        if (v > 0) seen.add(k);
      }
    }
    return Array.from(seen).map((src) => ({
      key: src,
      label: SOURCE_LABELS[src] ?? src,
      color: SOURCE_COLORS[src] ?? "#64748b",
    }));
  }, [analytics?.threatFeeds.dailyBySource]);

  const iocDaily7d = useMemo(
    () =>
      (analytics?.threatFeeds.dailyBySource ?? []).map((d) => ({
        label: d.date,
        values: d.sources,
      })),
    [analytics?.threatFeeds.dailyBySource]
  );

  return (
    <SocShell
      title="Weekly Executive Threat Summary"
      subtitle="7-day briefing combining CVE priority, daily vulnerability trends, threat feed ingestion & malware leaders"
      actions={
        <div className="flex items-center gap-2">
          <NeonLink href="/console" variant="outline" className="px-3 py-1.5 text-xs">
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>Back to Console</span>
          </NeonLink>
          <NeonButton
            type="button"
            variant="primary"
            onClick={() => window.print()}
            className="px-3 py-1.5 text-xs"
          >
            <Printer className="h-3.5 w-3.5" />
            <span>Print / Save PDF</span>
          </NeonButton>
        </div>
      }
    >
      {/* Weekly Snapshot Strip */}
      <div className="mb-6 grid grid-cols-2 gap-3 sm:grid-cols-4">
        <GlassCard className="p-4">
          <p className="font-hud text-xs uppercase tracking-wider text-[#8FA9CC]">Tracked CVEs</p>
          <p className="mt-1 font-display text-2xl font-bold text-[#E6F1FF]">
            <CountUpStat to={data?.stats.totalCves ?? 0} />
          </p>
        </GlassCard>
        <GlassCard glowColor="rgba(255, 59, 92, 0.2)" className="border-[#FF3B5C]/30 p-4">
          <p className="font-hud text-xs uppercase tracking-wider text-[#FF3B5C]">Critical CVEs</p>
          <p className="mt-1 font-display text-2xl font-bold text-[#E6F1FF]">
            <CountUpStat to={data?.stats.criticalCves ?? 0} />
          </p>
        </GlassCard>
        <GlassCard glowColor="rgba(255, 210, 74, 0.2)" className="border-[#FFD24A]/30 p-4">
          <p className="font-hud text-xs uppercase tracking-wider text-[#FFD24A]">New KEV (7d)</p>
          <p className="mt-1 font-display text-2xl font-bold text-[#E6F1FF]">
            <CountUpStat to={analytics?.todayStrip.newKev7d ?? 0} />
          </p>
        </GlassCard>
        <GlassCard glowColor="rgba(34, 211, 238, 0.2)" className="border-cyan-400/30 p-4">
          <p className="font-hud text-xs uppercase tracking-wider text-[#22D3EE]">KEV Due ≤14d</p>
          <p className="mt-1 font-display text-2xl font-bold text-[#E6F1FF]">
            <CountUpStat to={analytics?.todayStrip.kevDue14d ?? 0} />
          </p>
        </GlassCard>
      </div>

      {/* Best 4 Charts */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <ChartCard
          title="1. CVE Priority Matrix (7d)"
          subtitle="CVSS vs EPSS with PATCH NOW top-right quadrant & KEV highlighted"
          filename="weekly-priority-matrix"
          loading={loading}
          isEmpty={!analytics?.vulnerabilities.priorityMatrix.length}
        >
          <ScatterMatrixChart
            points={analytics?.vulnerabilities.priorityMatrix ?? []}
            severityColors={SEVERITY_COLORS}
            onSelectCve={(id) => router.push(`/cves?q=${encodeURIComponent(id)}`)}
          />
        </ChartCard>

        <ChartCard
          title="2. Daily CVE Volume (7d)"
          subtitle="Split by Critical, High and Medium severity"
          filename="weekly-cve-volume"
          loading={loading}
          isEmpty={!cveVolume7d.some((d) => d.values.CRITICAL + d.values.HIGH + d.values.MEDIUM > 0)}
        >
          <StackedBarChart
            data={cveVolume7d}
            series={[
              { key: "CRITICAL", label: "Critical", color: SEVERITY_COLORS.CRITICAL },
              { key: "HIGH", label: "High", color: SEVERITY_COLORS.HIGH },
              { key: "MEDIUM", label: "Medium", color: SEVERITY_COLORS.MEDIUM },
            ]}
            onSeriesClick={(sev) => router.push(`/cves?severity=${sev}`)}
          />
        </ChartCard>

        <ChartCard
          title="3. New IOCs per Day by Source (7d)"
          subtitle="Daily threat indicator intake across OpenPhish, ThreatFox, URLhaus, Feodo & Spamhaus"
          filename="weekly-ioc-intake"
          loading={loading}
          isEmpty={!iocDaily7d.some((d) => Object.keys(d.values).length > 0)}
        >
          <StackedBarChart
            data={iocDaily7d}
            series={feedSeries}
            onSeriesClick={(src) => router.push(`/intel?source=${encodeURIComponent(src)}`)}
          />
        </ChartCard>

        <ChartCard
          title="4. Top Malware Families (7d)"
          subtitle="Dominant malware campaigns across active hashes & IOCs"
          filename="weekly-top-malware"
          loading={loading}
          isEmpty={!analytics?.threatFeeds.topMalwareFamilies.length}
        >
          <HorizontalBarChart
            color="#10b981"
            items={analytics?.threatFeeds.topMalwareFamilies ?? []}
            onSelect={(family) => router.push(`/hashes?q=${encodeURIComponent(family)}`)}
          />
        </ChartCard>
      </div>
    </SocShell>
  );
}
