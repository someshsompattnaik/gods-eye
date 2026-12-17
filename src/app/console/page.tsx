"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  AlertTriangle,
  ArrowRight,
  Database,
  KeyRound,
  RefreshCw,
  Search,
  ShieldAlert,
  Zap,
} from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { KevBadge, PriorityPill, SeverityBadge, VerdictBadge } from "@/components/Badges";
import { formatRelativeDate } from "@/lib/utils";

interface DashboardData {
  dbConfigured: boolean;
  isGuest?: boolean;
  user?: { name: string; email: string; role?: string };
  services: Record<string, boolean>;
  quotas: Array<{
    provider: string;
    label: string;
    window: string;
    used: number;
    limit: number;
    remaining: number;
  }>;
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
    isKev: boolean;
    kevRansomware: boolean;
    epssScore: number | null;
    priorityScore: number;
    description: string;
    vendors?: string[];
    products?: string[];
    publishedAt: string;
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
    errorSummary: string | null;
  }>;
}

function summarizeCveTitle(description: string): string {
  const clean = description.replace(/\s+/g, " ").trim();
  if (!clean) return "No summary available.";
  const firstSentence = clean.split(/(?<=[.!?])\s+/)[0] ?? clean;
  if (firstSentence.length <= 96) return firstSentence;
  return `${firstSentence.slice(0, 93).trimEnd()}...`;
}

export default function ConsoleBriefingPage() {
  const router = useRouter();
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [quickIp, setQuickIp] = useState("");
  const [syncing, setSyncing] = useState<"cves" | "feeds" | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/dashboard", { cache: "no-store" });
      if (res.ok) {
        setData(await res.json());
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const id = setTimeout(() => {
      void load();
    }, 0);
    return () => clearTimeout(id);
  }, [load]);

  async function triggerSync(kind: "cves" | "feeds") {
    setSyncing(kind);
    setToast(null);
    try {
      const endpoint = kind === "cves" ? "/api/cron/sync-cves" : "/api/cron/sync-feeds";
      const res = await fetch(endpoint, { method: "POST" });
      const json = await res.json();
      if (!res.ok) {
        setToast(`Sync error: ${json.error || res.statusText}`);
      } else {
        setToast(
          kind === "cves"
            ? `CVE sync done: ${json.result.upserted.toLocaleString()} of ${(
                json.result.totalAvailable ?? json.result.fetched
              ).toLocaleString()} NVD CVEs upserted (${json.result.alertsCreated} new alerts)${
                json.result.truncated ? " — run again to fetch remaining pages" : "."
              }`
            : `Threat feed sync done: ${json.result.upserted.toLocaleString()} IOCs upserted.`
        );
        await load();
      }
    } finally {
      setSyncing(null);
    }
  }

  function onQuickIpSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = quickIp.trim();
    if (!trimmed) return;
    router.push(`/triage?ip=${encodeURIComponent(trimmed)}`);
  }

  const missingCoreKeys =
    data &&
    !data.isGuest &&
    (!data.services.nvdKey ||
      !data.services.abuseIpDbKey ||
      !data.services.abuseChKey ||
      !data.services.virusTotalKey);

  return (
    <SocShell
      title="Dashboard"
      subtitle={
        data?.user
          ? `Signed in as ${data.user.name} (${data.user.email})`
          : "Daily Critical CVEs, CISA KEV Advisories & IP Telemetry"
      }
      actions={
        <>
          <button
            type="button"
            disabled={syncing !== null || !data?.dbConfigured || Boolean(data?.isGuest)}
            title={data?.isGuest ? "Disabled in Guest Demo mode" : "Sync latest NVD CVEs"}
            onClick={() => triggerSync("cves")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/25 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${syncing === "cves" ? "animate-spin" : ""}`} />
            Sync CVEs
          </button>
          <button
            type="button"
            disabled={syncing !== null || !data?.dbConfigured || Boolean(data?.isGuest)}
            title={data?.isGuest ? "Disabled in Guest Demo mode" : "Sync Threat Feeds"}
            onClick={() => triggerSync("feeds")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
          >
            <Database className={`h-3.5 w-3.5 ${syncing === "feeds" ? "animate-spin" : ""}`} />
            Sync Feeds
          </button>
        </>
      }
    >
      {toast && (
        <div className="rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-2.5 text-xs text-cyan-200">
          {toast}
        </div>
      )}

      {missingCoreKeys && (
        <div className="rounded-xl border border-cyan-500/40 bg-cyan-500/10 p-4 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-sm font-semibold text-cyan-200">
              <KeyRound className="h-4 w-4 text-cyan-300" />
              Add Your Threat Intel API Keys in Settings
            </div>
            <p className="text-xs text-cyan-100/80">
              Your NVD, AbuseIPDB, abuse.ch, and VirusTotal keys are stored encrypted per operator in your API Key Vault.
            </p>
          </div>
          <Link
            href="/settings"
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-400 px-3.5 py-2 text-xs font-bold text-slate-950 hover:bg-cyan-300"
          >
            Open API Key Vault <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
      )}

      {data && !data.dbConfigured && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-sm text-amber-200">
          <div className="flex items-center gap-2 font-semibold mb-1">
            <AlertTriangle className="h-4 w-4 text-amber-400" />
            Neon PostgreSQL not connected yet (Local Dev Mode active)
          </div>
          <p className="text-xs text-amber-200/80 leading-relaxed">
            Connect{" "}
            <code className="font-mono bg-black/30 px-1 py-0.5 rounded">DATABASE_URL</code> in{" "}
            <code className="font-mono bg-black/30 px-1 py-0.5 rounded">.env.local</code> (or Vercel)
            to enable persistent CVE &amp; IOC feed storage.
          </p>
        </div>
      )}

      {/* Quick IP Triage Bar */}
      <form
        onSubmit={onQuickIpSubmit}
        className="flex flex-col sm:flex-row gap-3 rounded-xl border border-slate-800 bg-[#070d1c] p-4"
      >
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-300" />
          <input
            type="text"
            value={quickIp}
            onChange={(e) => setQuickIp(e.target.value)}
            placeholder="Quick IP triage (e.g. 185.220.101.1 or 8.8.8.8) — uses your Settings API keys"
            className="w-full rounded-lg border border-slate-700 bg-[#040814] pl-9 pr-4 py-2 text-sm text-white placeholder-slate-400 focus:border-cyan-500 focus:outline-none font-mono"
          />
        </div>
        <button
          type="submit"
          className="inline-flex items-center justify-center gap-2 rounded-lg bg-cyan-400 px-4 py-2 text-sm font-bold text-slate-950 hover:bg-cyan-300 transition-colors"
        >
          <Zap className="h-4 w-4" />
          Triage IP
        </button>
      </form>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
        {[
          { label: "Tracked CVEs", value: data?.stats.totalCves ?? 0, tone: "text-white" },
          { label: "Critical CVEs", value: data?.stats.criticalCves ?? 0, tone: "text-rose-400" },
          { label: "CISA KEV Hits", value: data?.stats.kevCount ?? 0, tone: "text-red-400" },
          { label: "Watchlist Alerts", value: data?.stats.openAlerts ?? 0, tone: "text-amber-400" },
          { label: "Active Threat IOCs", value: data?.stats.activeIocs ?? 0, tone: "text-cyan-400" },
          { label: "Your Triaged IPs", value: data?.stats.triagedIps ?? 0, tone: "text-emerald-400" },
        ].map((kpi) => (
          <div
            key={kpi.label}
            className="rounded-xl border border-slate-800/90 bg-[#070d1c] p-4"
          >
            <div className="text-[11px] uppercase tracking-wider text-slate-300">
              {kpi.label}
            </div>
            <div className={`mt-1.5 text-2xl font-bold font-mono ${kpi.tone}`}>
              {loading ? "—" : kpi.value.toLocaleString()}
            </div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="xl:col-span-2 rounded-xl border border-slate-800 bg-[#070d1c] overflow-hidden">
          <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-rose-400" />
              <h2 className="text-sm font-semibold text-white">Highest Priority CVEs</h2>
            </div>
            <Link
              href="/cves"
              className="inline-flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300"
            >
              View all <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-900/70 text-slate-300 uppercase tracking-wider text-[11px]">
                <tr>
                  <th className="px-3 py-2.5">CVE ID</th>
                  <th className="px-3 py-2.5">Vendor / Product &amp; Summary</th>
                  <th className="px-3 py-2.5">Priority</th>
                  <th className="px-3 py-2.5">Severity / KEV</th>
                  <th className="px-3 py-2.5">CVSS / EPSS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {(data?.topCves ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-slate-300">
                      No CVEs synced yet. Add your NVD key in Settings and click &ldquo;Sync CVEs&rdquo; once Neon is connected.
                    </td>
                  </tr>
                ) : (
                  data!.topCves.map((c) => {
                    const cvss = c.cvssV4Score ?? c.cvssV3Score;
                    const vendorProduct =
                      [...(c.vendors ?? []).slice(0, 2), ...(c.products ?? []).slice(0, 2)]
                        .filter(Boolean)
                        .join(" · ") || "Vendor metadata pending";
                    return (
                      <tr key={c.cveId} className="hover:bg-slate-800/40">
                        <td className="px-3 py-2.5 whitespace-nowrap align-top">
                          <Link
                            href={`/cves?q=${encodeURIComponent(c.cveId)}`}
                            className="font-mono font-semibold text-cyan-300 hover:underline"
                          >
                            {c.cveId}
                          </Link>
                          <div className="mt-0.5 text-[11px] text-slate-300">
                            {formatRelativeDate(c.publishedAt)}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 min-w-[160px] max-w-[230px] align-top">
                          <div className="font-mono text-[11px] font-medium text-sky-200 truncate">
                            {vendorProduct}
                          </div>
                          <div
                            title={c.description}
                            className="mt-0.5 text-[11px] text-slate-300 line-clamp-2"
                          >
                            {summarizeCveTitle(c.description)}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 align-top">
                          <PriorityPill score={c.priorityScore} />
                        </td>
                        <td className="px-3 py-2.5 align-top">
                          <div className="flex flex-wrap gap-1">
                            <SeverityBadge severity={c.severity} />
                            {c.isKev && <KevBadge ransomware={c.kevRansomware} />}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 font-mono text-slate-200 whitespace-nowrap align-top">
                          {cvss !== null ? cvss.toFixed(1) : "—"} ·{" "}
                          {c.epssScore !== null ? `${(c.epssScore * 100).toFixed(1)}%` : "—"}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="space-y-6">
          <div className="rounded-xl border border-slate-800 bg-[#070d1c] p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">API Quota Health</h2>
              <Link href="/settings" className="text-xs text-cyan-400 hover:underline">
                Manage Keys
              </Link>
            </div>
            <div className="space-y-3">
              {(data?.quotas ?? []).map((q) => {
                const pct = Math.min(100, Math.round((q.used / q.limit) * 100));
                return (
                  <div key={q.provider}>
                    <div className="flex justify-between text-xs mb-1">
                      <span className="text-slate-200">{q.label}</span>
                      <span className="font-mono text-slate-300">
                        {q.used}/{q.limit} ({q.window})
                      </span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                      <div
                        className={`h-full rounded-full ${
                          pct > 85 ? "bg-rose-500" : pct > 60 ? "bg-amber-500" : "bg-cyan-400"
                        }`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#070d1c] p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">Recent IP Triage</h2>
              <Link href="/triage" className="text-xs text-cyan-400 hover:underline">
                Workbench
              </Link>
            </div>
            {(data?.recentIps ?? []).length === 0 ? (
              <p className="text-xs text-slate-300">No IP lookups recorded yet.</p>
            ) : (
              <div className="space-y-2">
                {data!.recentIps.map((item) => (
                  <Link
                    key={item.ip}
                    href={`/triage?ip=${encodeURIComponent(item.ip)}`}
                    className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-[#040814] px-3 py-2 hover:border-slate-700"
                  >
                    <div>
                      <div className="font-mono text-xs font-semibold text-slate-100">
                        {item.ip}
                      </div>
                      <div className="text-[11px] text-slate-300">
                        {formatRelativeDate(item.updatedAt)}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-slate-300">{item.riskScore}/100</span>
                      <VerdictBadge verdict={item.verdict} />
                    </div>
                  </Link>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </SocShell>
  );
}
