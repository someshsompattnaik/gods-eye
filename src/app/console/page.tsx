"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import { motion, MotionConfig } from "motion/react";
import { useAutoRefresh } from "@/lib/hooks/use-auto-refresh";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Calendar,
  Clock,
  Cpu,
  FileBarChart2,
  Filter,
  Flame,
  Radar,
  RefreshCw,
  ShieldAlert,
  TrendingDown,
  TrendingUp,
} from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { GlassCard } from "@/components/ui/GlassCard";
import { NeonButton, NeonLink } from "@/components/ui/NeonButton";
import { HudTable } from "@/components/ui/HudTable";
import { CountUpStat } from "@/components/motion/CountUpStat";
import { KevBadge, PriorityPill, SeverityBadge, VerdictBadge } from "@/components/Badges";
import { formatRelativeDate } from "@/lib/utils";
import {
  ChartCard,
  DonutChart,
  HistogramChart,
  HorizontalBarChart,
  KevCountdownSvgChart,
  RadialQuotaGauge,
  RepeatIpTimelineChart,
  ScatterMatrixChart,
  SparklineSvg,
  StackedBarChart,
} from "@/components/charts/SvgCharts";
import {
  IOC_TYPE_COLORS,
  SEVERITY_COLORS,
  SOURCE_COLORS,
  SOURCE_LABELS,
  VERDICT_COLORS,
  type DashboardRange,
} from "@/lib/analytics/colors";

interface DashboardAnalytics {
  range: DashboardRange;
  compareLabel: string;
  todayStrip: {
    date: string;
    newCves24h: number;
    newIocs24h: number;
    newKev7d: number;
    kevDue14d: number;
  };
  kpiTrends: {
    totalCvesDelta: number;
    criticalCvesDelta: number;
    kevDelta: number;
    newKev7d: number;
    newKev7dDelta: number;
    kevDue14d: number;
    iocsDelta: number;
    cveSpark: number[];
    criticalSpark: number[];
    iocSpark: number[];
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
    kevWeekly: Array<{
      week: string;
      ransomware: number;
      other: number;
    }>;
    severityDonut: Array<{ label: string; count: number }>;
    topVendors: Array<{ label: string; count: number }>;
    topProducts: Array<{ label: string; count: number }>;
    epssDistribution: Array<{ label: string; count: number }>;
    kevCountdown: Array<{
      cveId: string;
      dueDate: string;
      daysLeft: number;
      ransomware: boolean;
      component: string;
    }>;
    cweBreakdown: Array<{ label: string; count: number }>;
  };
  threatFeeds: {
    iocMix: Array<{ label: string; count: number }>;
    dailyBySource: Array<{ date: string; sources: Record<string, number> }>;
    sourceContribution: Array<{ label: string; count: number }>;
    topMalwareFamilies: Array<{ label: string; count: number }>;
    phishingHostingAbuse: Array<{ label: string; count: number }>;
    tldRanking: Array<{ label: string; count: number }>;
    iocAgeHistogram: Array<{ label: string; count: number }>;
    confidenceDistribution: Array<{ label: string; count: number }>;
  };
  ipTriage: {
    countries: Array<{ label: string; count: number }>;
    topAsns: Array<{ label: string; count: number }>;
    verdictSplit: Array<{ label: string; count: number }>;
    openPorts: Array<{ label: string; count: number }>;
    repeatIpTimelines: Array<{
      ip: string;
      points: Array<{ timestamp: string; riskScore: number; verdict: string }>;
    }>;
  };
  system: {
    syncHistory: Array<{
      id: string;
      jobName: string;
      status: string;
      recordsUpserted: number;
      startedAt: string;
    }>;
    feedFreshness: Array<{
      source: string;
      lastSeen: string | null;
      health: "green" | "amber" | "red";
      activeCount: number;
    }>;
    analystActivity: Array<{
      date: string;
      cacheHits: number;
      freshCalls: number;
    }>;
  };
}

interface DashboardResponse {
  dbConfigured: boolean;
  isGuest?: boolean;
  services: Record<string, boolean>;
  quotas: Record<string, { used: number; limit: number; windowSeconds: number }>;
  analytics?: DashboardAnalytics | null;
  stats: {
    totalCves: number;
    criticalCves: number;
    kevCount: number;
    openAlerts: number;
    activeIocs: number;
    triagedIps: number;
  };
  topCves: Array<{
    cveId: string;
    severity: string;
    cvssV3Score: number | null;
    cvssV4Score: number | null;
    epssScore: number | null;
    isKev: boolean;
    priorityScore: number;
    description: string;
    vendors?: string[];
    products?: string[];
  }>;
  recentIps: Array<{
    ip: string;
    riskScore: number;
    verdict: string;
    updatedAt: string;
  }>;
  recentRuns: Array<{
    id: string;
    jobName: string;
    status: string;
    recordsUpserted: number;
    startedAt: string;
    errorMessage: string | null;
  }>;
}

type DashboardTab = "vulnerabilities" | "feeds" | "triage" | "system";
const RANGES: DashboardRange[] = ["24h", "7d", "30d", "90d"];

function formatQuotaReset(windowSeconds: number, nowMs: number | null): string {
  if (!nowMs) return "Reset window active";
  const now = new Date(nowMs);
  if (windowSeconds <= 120) {
    const secsLeft = 60 - now.getUTCSeconds();
    return `Resets in ${secsLeft}s`;
  }
  if (windowSeconds <= 86400) {
    const nextMidnight = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1);
    const diffMin = Math.max(1, Math.round((nextMidnight - now.getTime()) / 60_000));
    const hrs = Math.floor(diffMin / 60);
    const mins = diffMin % 60;
    return hrs > 0 ? `Resets in ${hrs}h ${mins}m` : `Resets in ${mins}m`;
  }
  const daysInMonth = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 0)).getUTCDate();
  const daysLeft = Math.max(1, daysInMonth - now.getUTCDate() + 1);
  return `Resets in ${daysLeft}d`;
}

function formatCveComponent(cve: { vendors?: string[]; products?: string[] }): string {
  const vendor = cve.vendors?.[0];
  const product = cve.products?.[0];
  if (vendor && product) {
    const cleanP = product.replaceAll("_", " ");
    return vendor.toLowerCase() === cleanP.toLowerCase() ? vendor : `${vendor} · ${cleanP}`;
  }
  return vendor || (product ? product.replaceAll("_", " ") : "Multiple / Unmapped");
}

function getShortCveTitle(description: string): string {
  const clean = description.replace(/\s+/g, " ").trim();
  const firstSentence = clean.split(/(?<=[.!?])\s+/)[0] || clean;
  return firstSentence.length > 105 ? `${firstSentence.slice(0, 102)}...` : firstSentence;
}

function DeltaBadge({ delta, label }: { delta: number; label: string }) {
  const isPositive = delta > 0;
  const isNegative = delta < 0;
  return (
    <div className="mt-1.5 flex items-center gap-1 text-[11px]">
      {isPositive ? (
        <TrendingUp className="h-3 w-3 text-rose-400" />
      ) : isNegative ? (
        <TrendingDown className="h-3 w-3 text-emerald-400" />
      ) : null}
      <span
        className={
          isPositive
            ? "font-semibold text-rose-300"
            : isNegative
            ? "font-semibold text-emerald-300"
            : "text-slate-300"
        }
      >
        {delta > 0 ? `+${delta}` : delta}
      </span>
      <span className="text-slate-300">{label}</span>
    </div>
  );
}

export default function ConsoleDashboardPage() {
  const router = useRouter();
  const [range, setRange] = useState<DashboardRange>("30d");
  const [activeTab, setActiveTab] = useState<DashboardTab>("vulnerabilities");
  const [vendorOrProduct, setVendorOrProduct] = useState<"vendors" | "products">("vendors");
  const [cveSeverityFilter, setCveSeverityFilter] = useState<string>("ALL");

  const [data, setData] = useState<DashboardResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [syncMessage, setSyncMessage] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState<number | null>(null);

  const load = useCallback(async (targetRange: DashboardRange, silent = false) => {
    if (!silent) setLoading(true);
    try {
      const res = await fetch(`/api/dashboard?range=${targetRange}`, { cache: "no-store" });
      if (res.ok) {
        setData(await res.json());
        setNowMs(Date.now());
      }
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const id = setTimeout(() => {
      void load(range);
    }, 0);
    return () => clearTimeout(id);
  }, [load, range]);

  useAutoRefresh(() => load(range, true), 60_000);

  async function triggerSync(endpoint: string, label: string) {
    setSyncing(true);
    setSyncMessage(null);
    try {
      const res = await fetch(endpoint, { method: "POST" });
      const json = await res.json();
      if (!res.ok) {
        setSyncMessage(`${label} failed: ${json.error || res.statusText}`);
      } else {
        const abuseNotice = json.result?.skippedAbuseCh
          ? " Add your own abuse.ch Auth-Key in Settings to also sync ThreatFox, URLhaus & MalwareBazaar."
          : "";
        setSyncMessage(
          `${label} complete (${json.result?.upserted ?? 0} records upserted).${abuseNotice}`
        );
        await load(range, true);
      }
    } catch (e) {
      setSyncMessage(`${label} failed: ${e instanceof Error ? e.message : "Network error"}`);
    } finally {
      setSyncing(false);
    }
  }

  const analytics = data?.analytics;
  const compareLabel = analytics?.compareLabel ?? "vs prev period";

  const filteredTopCves = useMemo(() => {
    const list = data?.topCves ?? [];
    if (cveSeverityFilter === "ALL") return list.slice(0, 12);
    return list.filter((c) => c.severity.toUpperCase() === cveSeverityFilter).slice(0, 12);
  }, [data?.topCves, cveSeverityFilter]);

  const dailyFeedSources = useMemo(() => {
    const rows = analytics?.threatFeeds.dailyBySource ?? [];
    const seen = new Set<string>();
    for (const r of rows) {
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

  const iocDailyStackedData = useMemo(
    () =>
      (analytics?.threatFeeds.dailyBySource ?? []).map((d) => ({
        label: d.date,
        values: d.sources,
      })),
    [analytics?.threatFeeds.dailyBySource]
  );

  const cveVolumeData = useMemo(
    () =>
      (analytics?.vulnerabilities.volumeByDay ?? []).map((d) => ({
        label: d.date,
        values: {
          CRITICAL: d.critical,
          HIGH: d.high,
          MEDIUM: d.medium,
        },
      })),
    [analytics?.vulnerabilities.volumeByDay]
  );

  const kevWeeklyData = useMemo(
    () =>
      (analytics?.vulnerabilities.kevWeekly ?? []).map((w) => ({
        label: w.week,
        values: {
          ransomware: w.ransomware,
          other: w.other,
        },
      })),
    [analytics?.vulnerabilities.kevWeekly]
  );

  const analystDailyData = useMemo(
    () =>
      (analytics?.system.analystActivity ?? []).map((d) => ({
        label: d.date,
        values: {
          cacheHits: d.cacheHits,
          freshCalls: d.freshCalls,
        },
      })),
    [analytics?.system.analystActivity]
  );

  return (
    <MotionConfig reducedMotion="user">
    <SocShell
      title="Threat Intelligence Console"
      subtitle="Live risk telemetry, KEV prioritization, IOC analytics & system health"
      actions={
        <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 w-full sm:w-auto">
          {/* Date Range Switcher */}
          <div className="inline-flex items-center rounded-lg border border-slate-800 bg-slate-900 p-0.5">
            {RANGES.map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => setRange(r)}
                className={`relative rounded-md px-2 py-1 text-[11px] sm:px-2.5 sm:text-xs font-medium transition ${
                  range === r ? "text-white" : "text-slate-300 hover:text-white"
                }`}
              >
                {range === r && (
                  <motion.span
                    layoutId="console-range-pill"
                    transition={{ type: "spring", stiffness: 380, damping: 32 }}
                    className="absolute inset-0 rounded-md bg-sky-600"
                  />
                )}
                <span className="relative z-10">{r}</span>
              </button>
            ))}
          </div>

          <NeonLink href="/console/summary" variant="outline" className="px-2.5 py-1.5 text-[11px] sm:px-3 sm:text-xs">
            <FileBarChart2 className="h-3.5 w-3.5 text-[#22D3EE]" />
            <span className="sm:hidden">Summary</span>
            <span className="hidden sm:inline">Weekly Summary</span>
          </NeonLink>

          <NeonButton
            type="button"
            variant="outline"
            disabled={syncing || data?.isGuest}
            onClick={() => triggerSync("/api/cron/sync-cves", "CVE + KEV + EPSS Sync")}
            className="px-2.5 py-1.5 text-[11px] sm:px-3 sm:text-xs"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${syncing ? "animate-spin" : ""}`} />
            <span>Sync CVEs</span>
          </NeonButton>

          <NeonButton
            type="button"
            variant="primary"
            disabled={syncing || data?.isGuest}
            onClick={() => triggerSync("/api/cron/sync-feeds", "Threat Feed Sync")}
            className="px-2.5 py-1.5 text-[11px] sm:px-3 sm:text-xs"
          >
            <Radar className="h-3.5 w-3.5" />
            <span>Sync Feeds</span>
          </NeonButton>
        </div>
      }
    >
      {/* Compact Today Strip */}
      <div className="mb-4 rounded-xl border border-sky-500/20 bg-slate-900/75 px-3.5 py-2.5 text-xs space-y-2 sm:space-y-0 sm:flex sm:flex-wrap sm:items-center sm:justify-between sm:gap-3">
        <div className="grid grid-cols-2 gap-x-3 gap-y-1.5 sm:flex sm:flex-wrap sm:items-center sm:gap-4">
          <span className="col-span-2 sm:col-span-1 inline-flex items-center gap-1.5 font-semibold text-sky-300">
            <Calendar className="h-3.5 w-3.5" />
            Today ({analytics?.todayStrip.date ?? "UTC"})
          </span>
          <span className="text-slate-200">
            New CVEs (24h):{" "}
            <strong className="font-mono text-white">
              {(analytics?.todayStrip.newCves24h ?? 0).toLocaleString()}
            </strong>
          </span>
          <span className="text-slate-200">
            New IOCs (24h):{" "}
            <strong className="font-mono text-white">
              {(analytics?.todayStrip.newIocs24h ?? 0).toLocaleString()}
            </strong>
          </span>
          <span className="text-slate-200">
            New KEV (7d):{" "}
            <strong className="font-mono text-amber-300">
              {analytics?.todayStrip.newKev7d ?? 0}
            </strong>
          </span>
          <span className="text-slate-200">
            KEV Due ≤14d:{" "}
            <strong className="font-mono text-rose-300">
              {analytics?.todayStrip.kevDue14d ?? 0}
            </strong>
          </span>
        </div>
        <span className="block text-[11px] text-slate-300">
          Window: <strong className="text-sky-300 uppercase">{range}</strong> · Tap charts to drill down
        </span>
      </div>

      {data && !data.dbConfigured && (
        <div className="mb-5 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-sm text-amber-200">
          Database is not configured yet. Connect Neon PostgreSQL in Vercel/environment variables
          and run schema push to populate live feeds.
        </div>
      )}

      {syncMessage && (
        <div className="mb-5 hud-chamfer-sm border border-cyan-400/45 bg-[#1E90FF]/15 px-4 py-2.5 font-mono text-xs text-[#7DD3FC]">
          &gt; SCAN COMPLETE // {syncMessage}
        </div>
      )}

      {/* Top Row KPI Stat Cards with GlassCard + Sparklines + CountUp */}
      <div className="grid grid-cols-2 gap-2.5 sm:gap-3 lg:grid-cols-3 xl:grid-cols-6 mb-5 sm:mb-6">
        <Link href="/cves" className="block">
          <GlassCard className="p-4 h-full">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="font-hud text-xs uppercase tracking-wider font-semibold text-[#8FA9CC]">Tracked CVEs</p>
                <p className="mt-1 font-display text-2xl font-bold text-[#E6F1FF]">
                  {loading && !data ? "—" : <CountUpStat to={data?.stats.totalCves ?? 0} />}
                </p>
              </div>
              <SparklineSvg values={analytics?.kpiTrends.cveSpark ?? []} color="#22D3EE" />
            </div>
            <DeltaBadge delta={analytics?.kpiTrends.totalCvesDelta ?? 0} label={compareLabel} />
          </GlassCard>
        </Link>

        <Link href="/cves?severity=CRITICAL" className="block">
          <GlassCard glowColor="rgba(255, 59, 92, 0.22)" className="border-[#FF3B5C]/35 p-4 h-full">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="font-hud text-xs uppercase tracking-wider font-semibold text-[#FF3B5C]">Critical CVEs</p>
                <p className="mt-1 font-display text-2xl font-bold text-[#E6F1FF]">
                  {loading && !data ? "—" : <CountUpStat to={data?.stats.criticalCves ?? 0} />}
                </p>
              </div>
              <SparklineSvg values={analytics?.kpiTrends.criticalSpark ?? []} color="#FF3B5C" />
            </div>
            <DeltaBadge delta={analytics?.kpiTrends.criticalCvesDelta ?? 0} label={compareLabel} />
          </GlassCard>
        </Link>

        <Link href="/cves?kev=true" className="block">
          <GlassCard glowColor="rgba(255, 138, 61, 0.22)" className="border-[#FF8A3D]/35 p-4 h-full">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="font-hud text-xs uppercase tracking-wider font-semibold text-[#FF8A3D]">Total CISA KEV</p>
                <p className="mt-1 font-display text-2xl font-bold text-[#E6F1FF]">
                  {loading && !data ? "—" : <CountUpStat to={data?.stats.kevCount ?? 0} />}
                </p>
              </div>
              <Flame className="h-5 w-5 text-[#FF8A3D]" />
            </div>
            <DeltaBadge delta={analytics?.kpiTrends.kevDelta ?? 0} label={compareLabel} />
          </GlassCard>
        </Link>

        <Link href="/cves?kev=true" className="block">
          <GlassCard glowColor="rgba(255, 210, 74, 0.2)" className="border-[#FFD24A]/35 p-4 h-full">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="font-hud text-xs uppercase tracking-wider font-semibold text-[#FFD24A]">New KEV (7d)</p>
                <p className="mt-1 font-display text-2xl font-bold text-[#E6F1FF]">
                  {loading && !data ? "—" : <CountUpStat to={analytics?.kpiTrends.newKev7d ?? 0} />}
                </p>
              </div>
              <ShieldAlert className="h-5 w-5 text-[#FFD24A]" />
            </div>
            <DeltaBadge delta={analytics?.kpiTrends.newKev7dDelta ?? 0} label="vs prev 7d" />
          </GlassCard>
        </Link>

        <button
          type="button"
          onClick={() => setActiveTab("vulnerabilities")}
          className="text-left block w-full"
        >
          <GlassCard glowColor="rgba(255, 59, 92, 0.25)" className="border-[#FF3B5C]/40 bg-[#FF3B5C]/10 p-4 h-full">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="font-hud text-xs uppercase tracking-wider font-semibold text-[#FF3B5C]">KEV Due ≤14d</p>
                <p className="mt-1 font-display text-2xl font-bold text-[#E6F1FF]">
                  {loading && !data ? "—" : <CountUpStat to={analytics?.kpiTrends.kevDue14d ?? 0} />}
                </p>
              </div>
              <Clock className="h-5 w-5 text-[#FF3B5C]" />
            </div>
            <p className="mt-1.5 font-mono text-[11px] text-[#FFD24A]">Federal deadline</p>
          </GlassCard>
        </button>

        <Link href="/intel" className="block">
          <GlassCard glowColor="rgba(61, 220, 151, 0.2)" className="border-[#3DDC97]/30 p-4 h-full">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="font-hud text-xs uppercase tracking-wider font-semibold text-[#3DDC97]">Active IOCs</p>
                <p className="mt-1 font-display text-2xl font-bold text-[#E6F1FF]">
                  {loading && !data ? "—" : <CountUpStat to={data?.stats.activeIocs ?? 0} />}
                </p>
              </div>
              <SparklineSvg values={analytics?.kpiTrends.iocSpark ?? []} color="#3DDC97" />
            </div>
            <DeltaBadge delta={analytics?.kpiTrends.iocsDelta ?? 0} label={compareLabel} />
          </GlassCard>
        </Link>
      </div>

      {/* Category Tabs */}
      <div className="mb-5 flex items-center gap-2 overflow-x-auto no-scrollbar border-b border-slate-800 pb-3">
        {(
          [
            { id: "vulnerabilities", label: "Vulnerabilities", icon: AlertTriangle },
            { id: "feeds", label: "Threat Feeds", icon: Radar },
            { id: "triage", label: "IP Triage", icon: Activity },
            { id: "system", label: "System & Health", icon: Cpu },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`relative shrink-0 inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-semibold transition ${
                active
                  ? "border-sky-500/50 text-sky-200"
                  : "border-slate-800 bg-slate-900/60 text-slate-300 hover:border-slate-700 hover:text-white"
              }`}
            >
              {active && (
                <motion.span
                  layoutId="console-tab-pill"
                  transition={{ type: "spring", stiffness: 360, damping: 32 }}
                  className="absolute inset-0 rounded-lg bg-sky-500/15"
                />
              )}
              <Icon className="relative z-10 h-3.5 w-3.5" />
              <span className="relative z-10">{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* TAB 1: VULNERABILITIES */}
      {activeTab === "vulnerabilities" && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <ChartCard
              title="CVE Priority Matrix (CVSS vs EPSS)"
              subtitle="Top-right = PATCH NOW (CVSS ≥ 7 & EPSS ≥ 50%). KEV highlighted in amber."
              filename="cve-priority-matrix"
              loading={loading && !data}
              isEmpty={!analytics?.vulnerabilities.priorityMatrix.length}
            >
              <ScatterMatrixChart
                points={analytics?.vulnerabilities.priorityMatrix ?? []}
                severityColors={SEVERITY_COLORS}
                onSelectCve={(cveId) => router.push(`/cves?q=${encodeURIComponent(cveId)}`)}
              />
            </ChartCard>

            <ChartCard
              title="CVE Volume Over Time"
              subtitle={`Daily CVEs split by severity (${range})`}
              filename="cve-volume-over-time"
              loading={loading && !data}
              isEmpty={!cveVolumeData.some((d) => d.values.CRITICAL + d.values.HIGH + d.values.MEDIUM > 0)}
            >
              <StackedBarChart
                data={cveVolumeData}
                series={[
                  { key: "CRITICAL", label: "Critical", color: SEVERITY_COLORS.CRITICAL },
                  { key: "HIGH", label: "High", color: SEVERITY_COLORS.HIGH },
                  { key: "MEDIUM", label: "Medium", color: SEVERITY_COLORS.MEDIUM },
                ]}
                onSeriesClick={(sev) => router.push(`/cves?severity=${sev}`)}
              />
            </ChartCard>

            <ChartCard
              title="Severity Distribution"
              subtitle="Click a slice to filter the Highest Priority CVEs table below"
              filename="cve-severity-donut"
              loading={loading && !data}
              isEmpty={!analytics?.vulnerabilities.severityDonut.some((s) => s.count > 0)}
              headerAction={
                cveSeverityFilter !== "ALL" ? (
                  <button
                    type="button"
                    onClick={() => setCveSeverityFilter("ALL")}
                    className="rounded-md border border-sky-500/40 bg-sky-500/10 px-2 py-0.5 text-[11px] text-sky-300"
                  >
                    Filter: {cveSeverityFilter} ✕
                  </button>
                ) : null
              }
            >
              <DonutChart
                centerLabel="CVEs"
                activeLabel={cveSeverityFilter === "ALL" ? null : cveSeverityFilter}
                slices={(analytics?.vulnerabilities.severityDonut ?? []).map((s) => ({
                  label: s.label,
                  count: s.count,
                  color: SEVERITY_COLORS[s.label] ?? "#64748b",
                }))}
                onSelect={(sev) =>
                  setCveSeverityFilter((prev) => (prev === sev ? "ALL" : sev))
                }
              />
            </ChartCard>

            <ChartCard
              title="KEV Additions Timeline"
              subtitle="Weekly CISA KEV entries (Ransomware-linked highlighted)"
              filename="kev-additions-weekly"
              loading={loading && !data}
              isEmpty={!kevWeeklyData.length}
            >
              <StackedBarChart
                data={kevWeeklyData}
                series={[
                  { key: "ransomware", label: "Ransomware Linked", color: "#f43f5e" },
                  { key: "other", label: "Other Exploited KEV", color: "#f59e0b" },
                ]}
                onSeriesClick={() => router.push("/cves?kev=true")}
              />
            </ChartCard>

            <ChartCard
              title={`Top ${vendorOrProduct === "vendors" ? "Vendors" : "Products"} Affected`}
              subtitle="Spot exposure across your infrastructure stack"
              filename={`top-${vendorOrProduct}`}
              loading={loading && !data}
              isEmpty={
                !(
                  vendorOrProduct === "vendors"
                    ? analytics?.vulnerabilities.topVendors.length
                    : analytics?.vulnerabilities.topProducts.length
                )
              }
              headerAction={
                <div className="inline-flex rounded-md border border-slate-700 bg-slate-950 p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setVendorOrProduct("vendors")}
                    className={`rounded px-2 py-0.5 ${
                      vendorOrProduct === "vendors" ? "bg-sky-600 text-white" : "text-slate-300"
                    }`}
                  >
                    Vendors
                  </button>
                  <button
                    type="button"
                    onClick={() => setVendorOrProduct("products")}
                    className={`rounded px-2 py-0.5 ${
                      vendorOrProduct === "products" ? "bg-sky-600 text-white" : "text-slate-300"
                    }`}
                  >
                    Products
                  </button>
                </div>
              }
            >
              <HorizontalBarChart
                color="#38bdf8"
                items={
                  vendorOrProduct === "vendors"
                    ? analytics?.vulnerabilities.topVendors ?? []
                    : analytics?.vulnerabilities.topProducts ?? []
                }
                onSelect={(term) => router.push(`/cves?q=${encodeURIComponent(term)}`)}
              />
            </ChartCard>

            <ChartCard
              title="EPSS Exploitability Distribution"
              subtitle="Why risk-based patching prioritizes high-EPSS vulnerabilities"
              filename="epss-distribution"
              loading={loading && !data}
              isEmpty={!analytics?.vulnerabilities.epssDistribution.some((b) => b.count > 0)}
            >
              <HistogramChart
                bars={(analytics?.vulnerabilities.epssDistribution ?? []).map((b, i) => ({
                  label: b.label,
                  count: b.count,
                  color: i >= 4 ? "#f43f5e" : i >= 2 ? "#f97316" : "#38bdf8",
                }))}
                onSelect={() => router.push("/cves")}
              />
            </ChartCard>

            <ChartCard
              title="KEV Due-Date Countdown"
              subtitle="Upcoming and recently overdue CISA remediation deadlines"
              filename="kev-due-countdown"
              loading={loading && !data}
              isEmpty={!analytics?.vulnerabilities.kevCountdown.length}
            >
              <KevCountdownSvgChart
                items={analytics?.vulnerabilities.kevCountdown ?? []}
                onSelectCve={(cveId) => router.push(`/cves?q=${encodeURIComponent(cveId)}`)}
              />
            </ChartCard>

            <ChartCard
              title="CWE Weakness Breakdown"
              subtitle="Root weakness classes (Injection/RCE, Memory Safety, Auth)"
              filename="cwe-breakdown"
              loading={loading && !data}
              isEmpty={!analytics?.vulnerabilities.cweBreakdown.length}
            >
              <HorizontalBarChart
                color="#a855f7"
                items={analytics?.vulnerabilities.cweBreakdown ?? []}
                onSelect={(label) =>
                  router.push(`/cves?q=${encodeURIComponent(label.split(" ")[0])}`)
                }
              />
            </ChartCard>
          </div>

          {/* Interactive Highest Priority CVEs Table */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-5 py-3.5">
              <div className="flex items-center gap-2">
                <BarChart3 className="h-4 w-4 text-sky-400" />
                <h2 className="text-sm font-semibold text-white">Highest Priority CVEs</h2>
                {cveSeverityFilter !== "ALL" && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-sky-500/40 bg-sky-500/15 px-2.5 py-0.5 text-[11px] font-medium text-sky-200">
                    <Filter className="h-3 w-3" />
                    {cveSeverityFilter}
                    <button
                      type="button"
                      onClick={() => setCveSeverityFilter("ALL")}
                      className="ml-1 text-sky-300 hover:text-white"
                    >
                      ✕
                    </button>
                  </span>
                )}
              </div>
              <Link href="/cves" className="text-xs font-medium text-sky-400 hover:text-sky-300">
                View all CVEs →
              </Link>
            </div>
            {/* Mobile Card View */}
            <div className="md:hidden divide-y divide-slate-800/80">
              {filteredTopCves.length === 0 ? (
                <div className="px-4 py-8 text-center text-xs text-slate-300">
                  {cveSeverityFilter !== "ALL"
                    ? `No ${cveSeverityFilter} CVEs in current priority slice.`
                    : "No CVEs ingested yet. Tap Sync CVEs above."}
                </div>
              ) : (
                filteredTopCves.map((c) => (
                  <Link
                    key={c.cveId}
                    href={`/cves?q=${c.cveId}`}
                    className="block p-4 space-y-2 hover:bg-slate-800/35 active:bg-slate-800/50"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className="font-mono text-sm font-semibold text-sky-400">
                          {c.cveId}
                        </span>
                        {c.isKev && <KevBadge />}
                      </div>
                      <PriorityPill score={c.priorityScore} />
                    </div>
                    <p className="text-xs leading-snug text-slate-200 line-clamp-2">
                      {getShortCveTitle(c.description)}
                    </p>
                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px]">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={c.severity} />
                        <span className="text-slate-300 truncate max-w-[160px]">
                          {formatCveComponent(c)}
                        </span>
                      </div>
                      <span className="font-mono text-slate-200">
                        CVSS {c.cvssV4Score ?? c.cvssV3Score ?? "—"} · EPSS{" "}
                        {c.epssScore !== null ? `${(c.epssScore * 100).toFixed(1)}%` : "—"}
                      </span>
                    </div>
                  </Link>
                ))
              )}
            </div>

            {/* Desktop Table */}
            <div className="hidden md:block">
              <HudTable headers={["CVE / Summary", "Vendor · Product", "Severity", "CVSS / EPSS", "Priority"]}>
                  {filteredTopCves.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-4 py-8 text-center text-[#8FA9CC]">
                        {cveSeverityFilter !== "ALL"
                          ? `No ${cveSeverityFilter} CVEs in current priority slice.`
                          : "No CVEs ingested yet. Click Sync CVEs above."}
                      </td>
                    </tr>
                  ) : (
                    filteredTopCves.map((c) => (
                      <tr key={c.cveId}>
                        <td className="px-4 py-3 max-w-md">
                          <div className="flex items-center gap-1.5">
                            <Link
                              href={`/cves?q=${c.cveId}`}
                              className="font-mono font-semibold text-[#7DD3FC] hover:text-[#22D3EE] hover:underline"
                            >
                              {c.cveId}
                            </Link>
                            {c.isKev && <KevBadge />}
                          </div>
                          <p className="mt-1 text-[11px] leading-snug text-[#E6F1FF]/90 line-clamp-2">
                            {getShortCveTitle(c.description)}
                          </p>
                        </td>
                        <td className="px-4 py-3 text-[#E6F1FF] font-medium">
                          {formatCveComponent(c)}
                        </td>
                        <td className="px-4 py-3">
                          <SeverityBadge severity={c.severity} />
                        </td>
                        <td className="px-4 py-3 font-mono text-[#E6F1FF]">
                          {c.cvssV4Score ?? c.cvssV3Score ?? "—"} /{" "}
                          {c.epssScore !== null ? `${(c.epssScore * 100).toFixed(1)}%` : "—"}
                        </td>
                        <td className="px-4 py-3">
                          <PriorityPill score={c.priorityScore} />
                        </td>
                      </tr>
                    ))
                  )}
              </HudTable>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: THREAT FEEDS */}
      {activeTab === "feeds" && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <ChartCard
            title="IOC Mix"
            subtitle="Active IOC breakdown (click a category to open its section)"
            filename="ioc-mix-donut"
            loading={loading && !data}
            isEmpty={!analytics?.threatFeeds.iocMix.some((s) => s.count > 0)}
          >
            <DonutChart
              centerLabel="IOCs"
              slices={(analytics?.threatFeeds.iocMix ?? []).map((s) => ({
                label: s.label,
                count: s.count,
                color: IOC_TYPE_COLORS[s.label] ?? "#64748b",
              }))}
              onSelect={(label) => {
                if (label === "Domain") router.push("/domains");
                else if (label === "Hostname") router.push("/hostnames");
                else if (label === "Hash") router.push("/hashes");
                else router.push("/intel?type=ip");
              }}
            />
          </ChartCard>

          <ChartCard
            title="New IOCs per Day by Source"
            subtitle={`Stacked daily ingestion (${range})`}
            filename="new-iocs-daily-by-source"
            loading={loading && !data}
            isEmpty={!iocDailyStackedData.some((d) => Object.keys(d.values).length > 0)}
          >
            <StackedBarChart
              data={iocDailyStackedData}
              series={dailyFeedSources}
              onSeriesClick={(src) => router.push(`/intel?source=${encodeURIComponent(src)}`)}
            />
          </ChartCard>

          <ChartCard
            title="Source Contribution"
            subtitle="Which threat feed supplies the most active IOCs"
            filename="source-contribution"
            loading={loading && !data}
            isEmpty={!analytics?.threatFeeds.sourceContribution.length}
          >
            <HorizontalBarChart
              items={(analytics?.threatFeeds.sourceContribution ?? []).map((s) => ({
                label: SOURCE_LABELS[s.label] ?? s.label,
                count: s.count,
              }))}
              colorForLabel={(display) => {
                const key =
                  Object.entries(SOURCE_LABELS).find(([, v]) => v === display)?.[0] ?? display;
                return SOURCE_COLORS[key] ?? "#38bdf8";
              }}
              onSelect={(display) => {
                const key =
                  Object.entries(SOURCE_LABELS).find(([, v]) => v === display)?.[0] ?? display;
                router.push(`/intel?source=${encodeURIComponent(key)}`);
              }}
            />
          </ChartCard>

          <ChartCard
            title="Top Malware Families"
            subtitle="Click a malware family to open matching hashes"
            filename="top-malware-families"
            loading={loading && !data}
            isEmpty={!analytics?.threatFeeds.topMalwareFamilies.length}
          >
            <HorizontalBarChart
              color="#10b981"
              items={analytics?.threatFeeds.topMalwareFamilies ?? []}
              onSelect={(family) => router.push(`/hashes?q=${encodeURIComponent(family)}`)}
            />
          </ChartCard>

          <ChartCard
            title="Phishing Hosting Abuse"
            subtitle="Top parent hosting services seen in malicious hostnames"
            filename="phishing-hosting-abuse"
            loading={loading && !data}
            isEmpty={!analytics?.threatFeeds.phishingHostingAbuse.length}
          >
            <HorizontalBarChart
              color="#f97316"
              items={analytics?.threatFeeds.phishingHostingAbuse ?? []}
              onSelect={(root) => router.push(`/hostnames?q=${encodeURIComponent(root)}`)}
            />
          </ChartCard>

          <ChartCard
            title="TLD Ranking"
            subtitle="Top-level domains attracting malicious domains & phishing"
            filename="tld-ranking"
            loading={loading && !data}
            isEmpty={!analytics?.threatFeeds.tldRanking.length}
          >
            <HorizontalBarChart
              color="#a855f7"
              items={analytics?.threatFeeds.tldRanking ?? []}
              onSelect={(tld) => router.push(`/domains?q=${encodeURIComponent(tld)}`)}
            />
          </ChartCard>

          <ChartCard
            title="IOC Age Distribution"
            subtitle="Indicator freshness to guide TTL & expiry rules"
            filename="ioc-age-histogram"
            loading={loading && !data}
            isEmpty={!analytics?.threatFeeds.iocAgeHistogram.some((b) => b.count > 0)}
          >
            <HistogramChart
              defaultColor="#38bdf8"
              bars={analytics?.threatFeeds.iocAgeHistogram ?? []}
              onSelect={() => router.push("/intel")}
            />
          </ChartCard>

          <ChartCard
            title="Confidence Distribution"
            subtitle="Active IOC volume across feed confidence tiers"
            filename="confidence-distribution"
            loading={loading && !data}
            isEmpty={!analytics?.threatFeeds.confidenceDistribution.some((b) => b.count > 0)}
          >
            <HistogramChart
              bars={(analytics?.threatFeeds.confidenceDistribution ?? []).map((b, i) => ({
                label: b.label,
                count: b.count,
                color: i >= 3 ? "#f43f5e" : i === 2 ? "#f59e0b" : "#38bdf8",
              }))}
              onSelect={() => router.push("/intel")}
            />
          </ChartCard>
        </div>
      )}

      {/* TAB 3: IP TRIAGE */}
      {activeTab === "triage" && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <ChartCard
              title="Country Breakdown (Triaged IPs)"
              subtitle="Geographic distribution of investigated & suspicious IPs"
              filename="ip-triage-countries"
              loading={loading && !data}
              isEmpty={!analytics?.ipTriage.countries.length}
            >
              <HorizontalBarChart
                color="#38bdf8"
                items={analytics?.ipTriage.countries ?? []}
                onSelect={() => router.push("/triage")}
              />
            </ChartCard>

            <ChartCard
              title="Top ASNs & Hosting Providers"
              subtitle="Autonomous systems where investigated infrastructure clusters"
              filename="ip-triage-asns"
              loading={loading && !data}
              isEmpty={!analytics?.ipTriage.topAsns.length}
            >
              <HorizontalBarChart
                color="#a855f7"
                items={analytics?.ipTriage.topAsns ?? []}
                onSelect={() => router.push("/triage")}
              />
            </ChartCard>

            <ChartCard
              title="Verdict Split"
              subtitle="Triaged IP outcomes across Malicious, Suspicious & Clean"
              filename="ip-verdict-split"
              loading={loading && !data}
              isEmpty={!analytics?.ipTriage.verdictSplit.length}
            >
              <HistogramChart
                bars={(analytics?.ipTriage.verdictSplit ?? []).map((v) => ({
                  label: v.label,
                  count: v.count,
                  color: VERDICT_COLORS[v.label] ?? "#64748b",
                }))}
                onSelect={() => router.push("/triage")}
              />
            </ChartCard>

            <ChartCard
              title="Common Open Ports"
              subtitle="Most frequent open ports seen in Shodan InternetDB lookups"
              filename="ip-common-ports"
              loading={loading && !data}
              isEmpty={!analytics?.ipTriage.openPorts.length}
            >
              <HorizontalBarChart
                color="#f97316"
                items={(analytics?.ipTriage.openPorts ?? []).map((p) => ({
                  label: `Port ${p.label}`,
                  count: p.count,
                }))}
                onSelect={() => router.push("/triage")}
              />
            </ChartCard>

            <div className="lg:col-span-2">
              <ChartCard
                title="Risk Score Timeline (Repeat-Checked IPs)"
                subtitle="Tracks how an IP's risk score evolves when checked multiple times"
                filename="repeat-ip-risk-timeline"
                loading={loading && !data}
                isEmpty={!analytics?.ipTriage.repeatIpTimelines.length}
                emptyMessage="Check the same IP more than once in IP Triage to track its risk score over time."
              >
                <RepeatIpTimelineChart
                  timelines={analytics?.ipTriage.repeatIpTimelines ?? []}
                  onSelectIp={(ip) => router.push(`/triage?ip=${encodeURIComponent(ip)}`)}
                />
              </ChartCard>
            </div>
          </div>

          <GlassCard className="overflow-hidden" brackets={false}>
            <div className="flex items-center justify-between border-b border-sky-400/20 px-5 py-3.5">
              <div className="flex items-center gap-2">
                <Activity className="h-4 w-4 text-cyan-300" />
                <h2 className="font-display text-xs uppercase tracking-[0.14em] text-white">Recent IP Triages</h2>
              </div>
              <Link href="/triage" className="text-xs font-medium text-cyan-300 hover:text-cyan-200">
                Open IP Triage →
              </Link>
            </div>
            {/* Mobile IP Triage Cards */}
            <div className="md:hidden divide-y divide-sky-400/15">
              {!data?.recentIps?.length ? (
                <div className="px-4 py-8 text-center text-xs text-slate-300">
                  {data?.isGuest
                    ? "Sign in with an operator account to inspect saved IP triage history."
                    : "No IPs triaged yet. Go to IP Triage to inspect an address."}
                </div>
              ) : (
                data.recentIps.map((item) => (
                  <Link
                    key={item.ip}
                    href={`/triage?ip=${encodeURIComponent(item.ip)}`}
                    className="flex items-center justify-between gap-3 p-4 hover:bg-sky-500/10 transition"
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="font-mono text-sm font-semibold text-cyan-300 truncate">
                        {item.ip}
                      </div>
                      <div className="text-[11px] text-slate-300">
                        Checked {formatRelativeDate(item.updatedAt)}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="font-mono text-xs text-slate-100">{item.riskScore}/100</span>
                      <VerdictBadge verdict={item.verdict} />
                    </div>
                  </Link>
                ))
              )}
            </div>

            {/* Desktop Table */}
            <div className="hidden md:block">
              <HudTable headers={["IP Address", "Verdict", "Risk", "Checked"]}>
                {!data?.recentIps?.length ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-8 text-center text-slate-300">
                      {data?.isGuest
                        ? "Sign in with an operator account to inspect saved IP triage history."
                        : "No IPs triaged yet. Go to IP Triage to inspect an address."}
                    </td>
                  </tr>
                ) : (
                  data.recentIps.map((item) => (
                    <tr key={item.ip}>
                      <td className="px-4 py-2.5 font-mono text-cyan-300">
                        <Link href={`/triage?ip=${encodeURIComponent(item.ip)}`} className="hover:underline">
                          {item.ip}
                        </Link>
                      </td>
                      <td className="px-4 py-2.5">
                        <VerdictBadge verdict={item.verdict} />
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-100">{item.riskScore}/100</td>
                      <td className="px-4 py-2.5 text-slate-300">
                        {formatRelativeDate(item.updatedAt)}
                      </td>
                    </tr>
                  ))
                )}
              </HudTable>
            </div>
          </GlassCard>
        </div>
      )}

      {/* TAB 4: SYSTEM & HEALTH */}
      {activeTab === "system" && (
        <div className="space-y-6">
          {/* Quota Gauges (Radial SVG gauges with resets-in countdown) */}
          <GlassCard className="p-4">
            <div className="mb-3 flex items-center justify-between">
              <div>
                <h3 className="font-display text-xs uppercase tracking-[0.14em] text-white">API Quota Gauges</h3>
                <p className="text-xs text-slate-300 mt-0.5">
                  Live provider request budgets and upcoming window resets
                </p>
              </div>
              <Link href="/settings" className="text-xs font-medium text-cyan-300 hover:text-cyan-200">
                Manage API Keys →
              </Link>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {Object.entries(data?.quotas ?? {}).map(([provider, q]) => (
                <RadialQuotaGauge
                  key={provider}
                  provider={provider}
                  used={q.used}
                  limit={q.limit}
                  resetsInLabel={formatQuotaReset(q.windowSeconds, nowMs)}
                />
              ))}
            </div>
          </GlassCard>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <ChartCard
              title="Cron Sync History"
              subtitle="Records upserted per run (green = success, amber = partial, red = failed)"
              filename="sync-history"
              loading={loading && !data}
              isEmpty={!analytics?.system.syncHistory.length}
            >
              <HistogramChart
                bars={(analytics?.system.syncHistory ?? []).map((r) => ({
                  label: r.jobName.replace("sync_", ""),
                  count: r.recordsUpserted,
                  color:
                    r.status === "success"
                      ? "#10b981"
                      : r.status === "partial"
                      ? "#f59e0b"
                      : "#f43f5e",
                  subtitle: `${r.jobName} · ${r.status} · ${r.recordsUpserted.toLocaleString()} rows (${formatRelativeDate(r.startedAt)})`,
                }))}
              />
            </ChartCard>

            <ChartCard
              title="Analyst Activity & Quota Saved"
              subtitle="Daily IP triage lookups split by Cache Hits vs Fresh API Calls"
              filename="analyst-activity"
              loading={loading && !data}
              isEmpty={
                !analystDailyData.some((d) => d.values.cacheHits + d.values.freshCalls > 0)
              }
              emptyMessage="No personal IP lookup telemetry recorded in this date window."
            >
              <StackedBarChart
                data={analystDailyData}
                series={[
                  { key: "cacheHits", label: "Cache Hits (Quota Saved)", color: "#10b981" },
                  { key: "freshCalls", label: "Fresh API Calls", color: "#38bdf8" },
                ]}
              />
            </ChartCard>
          </div>

          {/* Feed Freshness Status Row */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/65 p-4">
            <div className="mb-3 flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-white">Feed Freshness Status</h3>
                <p className="text-xs text-slate-300">
                  Last active indicator ingestion time per upstream threat feed
                </p>
              </div>
              <div className="flex items-center gap-3 text-[11px] text-slate-300">
                <span className="inline-flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-emerald-400" /> ≤24h
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-amber-400" /> ≤72h
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-rose-500" /> Stale
                </span>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
              {(analytics?.system.feedFreshness ?? []).map((f) => {
                const dotClass =
                  f.health === "green"
                    ? "bg-emerald-400"
                    : f.health === "amber"
                    ? "bg-amber-400"
                    : "bg-rose-500";
                return (
                  <Link
                    key={f.source}
                    href={`/intel?source=${encodeURIComponent(f.source)}`}
                    className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 text-xs hover:border-sky-500/40 transition"
                  >
                    <div className="flex items-center gap-2.5">
                      <span className={`h-2.5 w-2.5 rounded-full ${dotClass}`} />
                      <div>
                        <p className="font-semibold text-slate-100">
                          {SOURCE_LABELS[f.source] ?? f.source}
                        </p>
                        <p className="text-[11px] text-slate-300">
                          {f.lastSeen ? formatRelativeDate(f.lastSeen) : "Not synced yet"}
                        </p>
                      </div>
                    </div>
                    <span className="font-mono text-slate-200">
                      {f.activeCount.toLocaleString()} IOCs
                    </span>
                  </Link>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </SocShell>
    </MotionConfig>
  );
}
