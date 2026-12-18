"use client";

import { Suspense, useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { motion } from "motion/react";
import {
  AlertCircle,
  Cpu,
  Globe,
  Lock,
  Network,
  RefreshCw,
  Search,
  Server,
  Shield,
} from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { KevBadge, SeverityBadge, VerdictBadge } from "@/components/Badges";
import { GlassCard, GodsEye, HudTable, NeonButton, RiskGauge } from "@/components/ui";
import { formatRelativeDate } from "@/lib/utils";
import { useAutoRefresh } from "@/lib/hooks/use-auto-refresh";

const PORT_SERVICES: Record<number, string> = {
  21: "FTP",
  22: "SSH",
  23: "Telnet",
  25: "SMTP",
  53: "DNS",
  80: "HTTP",
  110: "POP3",
  123: "NTP",
  143: "IMAP",
  161: "SNMP",
  389: "LDAP",
  443: "HTTPS",
  445: "SMB",
  465: "SMTPS",
  587: "Submission",
  636: "LDAPS",
  993: "IMAPS",
  995: "POP3S",
  1433: "MSSQL",
  3306: "MySQL",
  3389: "RDP",
  5432: "PostgreSQL",
  5900: "VNC",
  6379: "Redis",
  8080: "HTTP-Alt",
  8443: "HTTPS-Alt",
  9200: "Elasticsearch",
  27017: "MongoDB",
};

interface TriageReport {
  ip: string;
  isPrivateOrReserved: boolean;
  reservedReason?: string;
  riskScore: number;
  verdict: string;
  reasons: string[];
  scoreBreakdown?: Array<{
    source: string;
    label: string;
    points: number;
    detail: string;
  }>;
  geo: {
    network: string | null;
    asn: string | null;
    asLabel: string | null;
    rir: string | null;
    country: string | null;
    countryCode: string | null;
    continent: string | null;
    continentCode: string | null;
    region: string | null;
    city: string | null;
    postal: string | null;
    timezone: string | null;
    coordinates: string | null;
    isp: string | null;
    orgDomain: string | null;
    bgpAnnounced: boolean | null;
    ptrRecords: string[];
    cidr: string | null;
    networkName: string | null;
    netHandle: string | null;
    netRange: string | null;
    ipStatus: string[];
    registrationDate: string | null;
    lastChangedDate: string | null;
    abuseContact: string | null;
  } | null;
  internetDb: {
    available: boolean;
    ports: number[];
    hostnames: string[];
    tags: string[];
    cpes: string[];
    vulns: string[];
    error?: string;
  } | null;
  abuseIpDb: {
    configured: boolean;
    available: boolean;
    abuseConfidenceScore: number;
    totalReports: number;
    numDistinctUsers: number;
    countryCode: string | null;
    isp: string | null;
    domain: string | null;
    usageType: string | null;
    isTor: boolean;
    isWhitelisted: boolean;
    lastReportedAt: string | null;
    error?: string;
  } | null;
  otx: {
    configured: boolean;
    available: boolean;
    pulseCount: number;
    pulses: Array<{ id: string; name: string; tags: string[] }>;
  } | null;
  virusTotal: {
    configured: boolean;
    available: boolean;
    malicious: number;
    suspicious: number;
    harmless: number;
    undetected: number;
    reputation: number;
    asn: number | null;
    asOwner: string | null;
    network: string | null;
    regionalInternetRegistry: string | null;
    country: string | null;
    continent: string | null;
    jarm: string | null;
    tags: string[];
    totalVotes: { harmless: number; malicious: number } | null;
    httpsCert: {
      subjectCn: string | null;
      issuer: string | null;
      validAfter: string | null;
      validUntil: string | null;
      sans: string[];
    } | null;
    lastAnalysisDate: string | null;
    error?: string;
  } | null;
  greyNoise: {
    configured: boolean;
    available: boolean;
    noise: boolean;
    riot: boolean;
    classification: string | null;
    name: string | null;
    lastSeen: string | null;
    link: string | null;
    error?: string;
  } | null;
  shodan: {
    configured: boolean;
    available: boolean;
    ip: string;
    org: string | null;
    isp: string | null;
    asn: string | null;
    os: string | null;
    city: string | null;
    countryName: string | null;
    countryCode: string | null;
    ports: number[];
    hostnames: string[];
    domains: string[];
    tags: string[];
    vulns: string[];
    lastUpdate: string | null;
    services: Array<{
      port: number;
      transport: string;
      product: string | null;
      version: string | null;
      cpe: string[];
      httpTitle: string | null;
      sslSubject: string | null;
      sslIssuer: string | null;
      jarm: string | null;
      banner: string | null;
    }>;
    error?: string;
  } | null;
  matchedIocs: Array<{
    id: string;
    iocType: string;
    value: string;
    rawValue?: string | null;
    port?: number | null;
    source: string;
    threatType: string;
    malwareFamily: string | null;
    confidence: number;
    tags?: string[];
    firstSeen?: string | null;
    lastSeen?: string | null;
    referenceUrl?: string | null;
    matchReason?: string;
  }>;
  matchedCves: Array<{
    cveId: string;
    severity: string;
    isKev: boolean;
    priorityScore: number;
  }>;
  updatedAt: string;
  fromCache: boolean;
}

interface HistoryRow {
  ip: string;
  riskScore: number;
  verdict: string;
  updatedAt: string;
}

function PropRow({
  label,
  value,
  mono = false,
}: {
  label: string;
  value: string | null | undefined;
  mono?: boolean;
}) {
  return (
    <div className="flex items-start justify-between gap-4 border-b border-slate-800/60 py-1.5 last:border-b-0 text-xs">
      <span className="text-slate-300 shrink-0">{label}</span>
      <span
        className={`text-right text-slate-100 break-words ${
          mono ? "font-mono" : ""
        }`}
      >
        {value && value.trim() ? value : "—"}
      </span>
    </div>
  );
}

function TriageContent() {
  const searchParams = useSearchParams();
  const initialIp = searchParams.get("ip") || "";

  const [mode, setMode] = useState<"single" | "bulk">("single");
  const [ipInput, setIpInput] = useState(initialIp);
  const [bulkText, setBulkText] = useState("");
  const [report, setReport] = useState<TriageReport | null>(null);
  const [bulkReports, setBulkReports] = useState<TriageReport[]>([]);
  const [history, setHistory] = useState<HistoryRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadHistory = useCallback(async () => {
    const res = await fetch("/api/triage/ip", { cache: "no-store" });
    if (res.ok) {
      const json = await res.json();
      setHistory(json.history ?? []);
    }
  }, []);

  const runSingleLookup = useCallback(
    async (targetIp: string, forceRefresh = false) => {
      if (!targetIp.trim()) return;
      setError(null);
      setLoading(true);

      try {
        const res = await fetch("/api/triage/ip", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ip: targetIp.trim(), deepCheck: true, forceRefresh }),
        });
        const json = await res.json();
        if (!res.ok) {
          setError(json.error || "Lookup failed");
          return;
        }
        setReport(json.report);
        setBulkReports([]);
        await loadHistory();
      } finally {
        setLoading(false);
      }
    },
    [loadHistory]
  );

  useEffect(() => {
    const id = setTimeout(() => {
      void loadHistory();
      if (initialIp) {
        void runSingleLookup(initialIp);
      }
    }, 0);
    return () => clearTimeout(id);
  }, [initialIp, loadHistory, runSingleLookup]);

  useAutoRefresh(loadHistory, 60_000);

  async function onSubmitSingle(e: React.FormEvent) {
    e.preventDefault();
    await runSingleLookup(ipInput);
  }

  async function onSubmitBulk(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await fetch("/api/triage/ip", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ bulkText }),
      });
      const json = await res.json();
      if (!res.ok) {
        setError(json.error || "Bulk lookup failed");
        return;
      }
      setBulkReports(json.reports ?? []);
      setReport(null);
      await loadHistory();
    } finally {
      setLoading(false);
    }
  }

  // Merge Basic Properties cleanly from Tier-1 BGP/RDAP/Geo + VT (if Deep Check ran)
  const networkPrefix =
    report?.geo?.network || report?.geo?.cidr || report?.virusTotal?.network || null;
  const asnDisplay =
    report?.geo?.asn || (report?.virusTotal?.asn ? `AS${report.virusTotal.asn}` : null);
  const asLabelDisplay =
    report?.geo?.asLabel || report?.virusTotal?.asOwner || report?.abuseIpDb?.isp || null;
  const rirDisplay =
    report?.geo?.rir || report?.virusTotal?.regionalInternetRegistry || null;
  const countryDisplay = report?.geo?.country
    ? `${report.geo.country}${report.geo.countryCode ? ` (${report.geo.countryCode})` : ""}`
    : report?.geo?.countryCode || report?.virusTotal?.country || report?.abuseIpDb?.countryCode || null;
  const continentDisplay = report?.geo?.continent
    ? `${report.geo.continent}${report.geo.continentCode ? ` (${report.geo.continentCode})` : ""}`
    : report?.virusTotal?.continent || null;

  return (
    <SocShell
      title="IP & IOC Triage Workbench"
      subtitle="Full concurrent enrichment: BGP/RIR Routing, Reverse DNS, Shodan Host API & InternetDB, AbuseIPDB, VirusTotal, GreyNoise, and Threat Feeds"
    >
      <div className="grid grid-cols-1 xl:grid-cols-4 gap-6">
        <div className="xl:col-span-3 space-y-5">
          {/* Command Search Card */}
          <GlassCard className="p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setMode("single")}
                  className={`relative hud-chamfer-sm border px-3 py-1.5 text-xs font-hud uppercase tracking-wider transition-colors ${
                    mode === "single"
                      ? "text-cyan-200 border-cyan-400/50"
                      : "text-slate-300 hover:text-white border-sky-400/20"
                  }`}
                >
                  {mode === "single" && (
                    <motion.span
                      layoutId="triage-mode-pill"
                      transition={{ type: "spring", stiffness: 360, damping: 30 }}
                      className="absolute inset-0 bg-sky-500/20"
                    />
                  )}
                  <span className="relative z-10">Single IP Lookup</span>
                </button>
                <button
                  type="button"
                  onClick={() => setMode("bulk")}
                  className={`relative hud-chamfer-sm border px-3 py-1.5 text-xs font-hud uppercase tracking-wider transition-colors ${
                    mode === "bulk"
                      ? "text-cyan-200 border-cyan-400/50"
                      : "text-slate-300 hover:text-white border-sky-400/20"
                  }`}
                >
                  {mode === "bulk" && (
                    <motion.span
                      layoutId="triage-mode-pill"
                      transition={{ type: "spring", stiffness: 360, damping: 30 }}
                      className="absolute inset-0 bg-sky-500/20"
                    />
                  )}
                  <span className="relative z-10">Bulk Log Extraction (up to 25 IPs)</span>
                </button>
              </div>
              <span className="hidden sm:inline font-mono text-[11px] uppercase tracking-widest text-cyan-300/80">
                &gt; ORBITAL IP RECON ENGINE
              </span>
            </div>

            {mode === "single" ? (
              <form onSubmit={onSubmitSingle} className="flex flex-col sm:flex-row gap-3">
                <div className="relative flex-1">
                  <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-cyan-300" />
                  <input
                    type="text"
                    value={ipInput}
                    onChange={(e) => setIpInput(e.target.value)}
                    placeholder="> ENTER IPv4 / IPv6 TARGET (e.g. 8.8.8.8 or 185.220.101.1)"
                    className="w-full rounded border border-sky-400/30 bg-[#020611]/90 pl-10 pr-4 py-3 text-sm font-mono text-white placeholder-slate-400 focus:border-cyan-400 focus:shadow-[0_2px_16px_rgba(34,211,238,0.25)] focus:outline-none"
                  />
                </div>
                <NeonButton type="submit" disabled={loading} className="!py-3 !px-6">
                  {loading ? "Scanning Target..." : "Inspect IP"}
                </NeonButton>
              </form>
            ) : (
              <form onSubmit={onSubmitBulk} className="space-y-3">
                <textarea
                  rows={4}
                  value={bulkText}
                  onChange={(e) => setBulkText(e.target.value)}
                  placeholder="> PASTE FIREWALL LOGS, NGINX ACCESS LINES, OR NEWLINE-SEPARATED IPs..."
                  className="w-full rounded border border-sky-400/30 bg-[#020611]/90 p-3 text-xs font-mono text-white placeholder-slate-400 focus:border-cyan-400 focus:outline-none"
                />
                <NeonButton type="submit" disabled={loading}>
                  {loading ? "Extracting & Triaging..." : "Extract & Triage Unique IPs"}
                </NeonButton>
              </form>
            )}

            {loading && (
              <div className="flex items-center gap-3 rounded border border-cyan-400/35 bg-sky-500/10 px-4 py-3 text-xs font-mono text-cyan-200">
                <GodsEye variant="loader" size={34} />
                <span>
                  &gt; CORRELATING BGP, RDAP, SHODAN HOST API, INTERNETDB, ABUSEIPDB, VIRUSTOTAL, GREYNOISE &amp; THREAT FEEDS...
                </span>
              </div>
            )}

            {error && (
              <div className="flex items-center gap-2 rounded border border-rose-500/50 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                <AlertCircle className="h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}
          </GlassCard>

          {/* Single Report */}
          {report && (
            <motion.div
              key={report.ip}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.25, ease: [0.22, 1, 0.36, 1] }}
              className="space-y-5"
            >
              {/* Target Header & Actions */}
              <GlassCard className="p-5 flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-2">
                  <div className="flex items-center gap-3 flex-wrap">
                    <h2 className="text-2xl font-bold font-mono text-white hud-text-glow">
                      {report.ip}
                    </h2>
                    <VerdictBadge verdict={report.verdict} />
                    <span className="rounded border border-sky-400/25 bg-[#020611]/80 px-2.5 py-0.5 font-mono text-xs text-cyan-200">
                      Risk: {report.riskScore}/100
                    </span>
                    {report.fromCache && (
                      <span className="text-[11px] font-mono text-slate-300">
                        Cached ({formatRelativeDate(report.updatedAt)})
                      </span>
                    )}
                  </div>
                  <ul className="space-y-1 text-xs text-slate-200">
                    {report.reasons.length === 0 ? (
                      <li className="text-slate-300">
                        No malicious indicators observed across Tier-1 sources.
                      </li>
                    ) : (
                      report.reasons.map((r, i) => <li key={i}>• {r}</li>)
                    )}
                  </ul>
                </div>

                {!report.isPrivateOrReserved && (
                  <div className="flex flex-wrap items-center gap-2">
                    <NeonButton
                      type="button"
                      variant="outline"
                      disabled={loading}
                      onClick={() => runSingleLookup(report.ip, true)}
                    >
                      <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
                      {loading ? "Refreshing All..." : "Refresh All Intel"}
                    </NeonButton>
                  </div>
                )}
              </GlassCard>

              {!report.isPrivateOrReserved && (
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                  {/* Left: Target Identity (Basic Properties + Geo/RDAP) */}
                  <GlassCard className="p-4 space-y-4">
                    <div className="space-y-1.5">
                      <div className="flex items-center gap-2 font-display text-xs uppercase tracking-wider text-cyan-300 pb-1">
                        <Network className="h-3.5 w-3.5" />
                        Target Identity &amp; Routing
                      </div>
                      <PropRow label="Network" value={networkPrefix} mono />
                      <PropRow label="ASN" value={asnDisplay} mono />
                      <PropRow label="AS Label" value={asLabelDisplay} />
                      <PropRow label="RIR" value={rirDisplay} mono />
                      <PropRow label="Country" value={countryDisplay} />
                      <PropRow label="Continent" value={continentDisplay} />
                      <PropRow
                        label="BGP Status"
                        value={
                          report.geo?.bgpAnnounced === true
                            ? "Announced in Global BGP"
                            : report.geo?.bgpAnnounced === false
                            ? "Not Announced"
                            : "—"
                        }
                      />
                    </div>

                    <div className="border-t border-sky-400/20 pt-3 space-y-1.5">
                      <div className="flex items-center gap-2 font-display text-xs uppercase tracking-wider text-cyan-300 pb-1">
                        <Globe className="h-3.5 w-3.5" />
                        Geo, DNS &amp; RDAP
                      </div>
                      <PropRow
                        label="Location"
                        value={
                          [report.geo?.city, report.geo?.region, report.geo?.postal]
                            .filter(Boolean)
                            .join(", ") || null
                        }
                      />
                      <PropRow
                        label="Coords / TZ"
                        value={
                          [report.geo?.timezone, report.geo?.coordinates]
                            .filter(Boolean)
                            .join(" · ") || null
                        }
                        mono
                      />
                      <PropRow
                        label="Reverse DNS"
                        value={
                          report.geo?.ptrRecords?.length
                            ? report.geo.ptrRecords.join(", ")
                            : null
                        }
                        mono
                      />
                      <PropRow
                        label="ISP / Org"
                        value={
                          [report.geo?.isp, report.geo?.orgDomain]
                            .filter(Boolean)
                            .join(" · ") || null
                        }
                      />
                      <PropRow
                        label="Netblock"
                        value={
                          [report.geo?.networkName, report.geo?.netHandle]
                            .filter(Boolean)
                            .join(" · ") || null
                        }
                        mono
                      />
                      <PropRow label="Alloc Range" value={report.geo?.netRange} mono />
                      <PropRow label="Abuse Email" value={report.geo?.abuseContact} mono />
                    </div>
                  </GlassCard>

                  {/* Center: Animated Risk Gauge + Score Breakdown */}
                  <GlassCard className="p-4 space-y-4">
                    <div className="text-center">
                      <div className="font-display text-xs uppercase tracking-wider text-cyan-300">
                        Threat Risk Matrix
                      </div>
                      <div className="text-[11px] font-mono text-slate-300 mt-0.5">
                        Composite multi-source verdict score
                      </div>
                    </div>
                    <RiskGauge
                      score={report.riskScore}
                      verdict={report.verdict}
                      factors={report.scoreBreakdown ?? []}
                    />
                  </GlassCard>

                  {/* Right: Shodan InternetDB + AbuseIPDB / OTX */}
                  <div className="space-y-4">
                    <GlassCard className="p-4 space-y-3">
                      <div className="flex items-center gap-2 font-display text-xs uppercase tracking-wider text-emerald-300">
                        <Server className="h-3.5 w-3.5" />
                        Open Ports &amp; CVEs (Shodan / InternetDB)
                      </div>
                      <div className="space-y-1.5">
                        <div className="text-[11px] text-slate-300">Exposed Ports</div>
                        {(() => {
                          const mergedPorts = Array.from(
                            new Set([
                              ...(report.internetDb?.ports ?? []),
                              ...(report.shodan?.available ? report.shodan.ports : []),
                            ])
                          ).sort((a, b) => a - b);
                          return mergedPorts.length > 0 ? (
                            <div className="flex flex-wrap gap-1.5">
                              {mergedPorts.map((p) => (
                                <span
                                  key={p}
                                  className="rounded border border-emerald-400/35 bg-[#020611]/80 px-2 py-0.5 font-mono text-[11px] text-emerald-300"
                                >
                                  {p}
                                  {PORT_SERVICES[p] ? ` (${PORT_SERVICES[p]})` : ""}
                                </span>
                              ))}
                            </div>
                          ) : (
                            <div className="text-xs text-slate-300">No open ports observed</div>
                          );
                        })()}
                      </div>

                      {report.internetDb?.hostnames && report.internetDb.hostnames.length > 0 && (
                        <PropRow
                          label="Hostnames"
                          value={report.internetDb.hostnames.join(", ")}
                          mono
                        />
                      )}

                      {report.internetDb?.tags && report.internetDb.tags.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {report.internetDb.tags.map((tag) => (
                            <span
                              key={tag}
                              className="rounded border border-sky-400/20 bg-[#020611]/75 px-2 py-0.5 font-mono text-[10px] text-slate-300"
                            >
                              #{tag}
                            </span>
                          ))}
                        </div>
                      )}

                      {report.internetDb?.cpes && report.internetDb.cpes.length > 0 && (
                        <div className="space-y-1">
                          <div className="text-[11px] text-slate-300">Detected Software (CPE)</div>
                          <div className="max-h-24 overflow-y-auto rounded border border-sky-400/20 bg-[#020611]/85 p-2 font-mono text-[10px] text-slate-300 space-y-0.5">
                            {report.internetDb.cpes.map((c) => (
                              <div key={c} className="truncate">{c}</div>
                            ))}
                          </div>
                        </div>
                      )}

                      {report.matchedCves.length > 0 && (
                        <div className="space-y-1.5 pt-1">
                          <div className="text-[11px] font-semibold text-slate-300">
                            Exposed CVEs (KEV/CVE DB)
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {report.matchedCves.map((c) => (
                              <Link
                                key={c.cveId}
                                href={`/cves?q=${encodeURIComponent(c.cveId)}`}
                                className="inline-flex items-center gap-1 rounded border border-sky-400/25 bg-[#020611]/85 px-2 py-1 text-[11px] font-mono text-cyan-300 hover:border-cyan-300"
                              >
                                {c.cveId}
                                <SeverityBadge severity={c.severity} />
                                {c.isKev && <KevBadge />}
                              </Link>
                            ))}
                          </div>
                        </div>
                      )}
                    </GlassCard>

                    <GlassCard className="p-4 space-y-3">
                      <div className="flex items-center gap-2 font-display text-xs uppercase tracking-wider text-amber-300">
                        <Shield className="h-3.5 w-3.5" />
                        AbuseIPDB &amp; Threat Pulses
                      </div>
                      {!report.abuseIpDb?.configured ? (
                        <div className="flex items-start gap-2.5 rounded border border-sky-400/20 bg-[#020611]/75 p-3 text-xs text-slate-300">
                          <Lock className="h-4 w-4 text-cyan-300 shrink-0 mt-0.5" />
                          <div>
                            <div className="font-medium text-white">Locked — API Key Required</div>
                            <p className="mt-0.5">
                              Add your AbuseIPDB key in the{" "}
                              <Link href="/settings" className="text-cyan-300 hover:underline">
                                Encrypted API Vault
                              </Link>{" "}
                              to unlock community abuse confidence reports.
                            </p>
                          </div>
                        </div>
                      ) : !report.abuseIpDb.available ? (
                        <p className="text-xs text-rose-300">{report.abuseIpDb.error}</p>
                      ) : (
                        <div>
                          <PropRow
                            label="Abuse Confidence"
                            value={`${report.abuseIpDb.abuseConfidenceScore}%`}
                            mono
                          />
                          <PropRow
                            label="Reports / Users"
                            value={`${report.abuseIpDb.totalReports} reports (${report.abuseIpDb.numDistinctUsers} users)`}
                            mono
                          />
                          <PropRow label="Usage Type" value={report.abuseIpDb.usageType} />
                          <PropRow
                            label="ISP / Domain"
                            value={`${report.abuseIpDb.isp || "—"} (${report.abuseIpDb.domain || "—"})`}
                          />
                          <PropRow
                            label="Flags"
                            value={`Tor: ${report.abuseIpDb.isTor ? "Yes" : "No"} · Whitelisted: ${
                              report.abuseIpDb.isWhitelisted ? "Yes" : "No"
                            }`}
                          />
                          <PropRow
                            label="Last Reported"
                            value={
                              report.abuseIpDb.lastReportedAt
                                ? formatRelativeDate(report.abuseIpDb.lastReportedAt)
                                : "Never"
                            }
                          />
                        </div>
                      )}

                      {report.otx?.available && (
                        <div className="border-t border-sky-400/20 pt-2.5 space-y-1.5">
                          <div className="text-xs font-medium text-slate-300">
                            AlienVault OTX Pulses:{" "}
                            <strong className="font-mono text-cyan-300">{report.otx.pulseCount}</strong>
                          </div>
                          {report.otx.pulses.slice(0, 4).map((p) => (
                            <div
                              key={p.id}
                              className="rounded border border-sky-400/20 bg-[#020611]/80 px-2.5 py-1 text-[11px] text-slate-300 truncate"
                            >
                              {p.name}
                            </div>
                          ))}
                        </div>
                      )}
                    </GlassCard>
                  </div>
                </div>
              )}

              {!report.isPrivateOrReserved && (
                <GlassCard className="p-4 space-y-4">
                  <div className="flex items-center gap-2 font-display text-xs uppercase tracking-wider text-cyan-300">
                    <Cpu className="h-3.5 w-3.5" />
                    Local Threat Feeds &amp; Tier-2 Deep Inspection (VirusTotal TLS / JARM &amp; GreyNoise)
                  </div>

                  <div className="text-xs">
                    <span className="text-slate-300">Local Threat Feed Matches: </span>
                    {report.matchedIocs.length === 0 ? (
                      <span className="text-slate-300">None</span>
                    ) : (
                      <div className="mt-2 grid grid-cols-1 md:grid-cols-2 gap-3">
                        {report.matchedIocs.map((m) => (
                          <div
                            key={m.id}
                            className="rounded border border-rose-500/45 bg-rose-500/10 p-3 space-y-1.5 text-xs"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-mono font-semibold text-rose-200">
                                [{m.source}] {m.malwareFamily || m.threatType}
                              </span>
                              <span className="rounded bg-rose-500/20 px-2 py-0.5 font-mono text-[11px] text-rose-200">
                                Confidence: {m.confidence}%
                              </span>
                            </div>
                            <div className="text-[11px] text-slate-200">
                              <span className="text-slate-300">Why matched: </span>
                              <span className="font-mono">
                                {m.matchReason || `${m.iocType.toUpperCase()} match (${m.value})`}
                              </span>
                            </div>
                            <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-300 font-mono">
                              <span>Type: {m.threatType}</span>
                              {m.rawValue && <span>Feed Indicator: {m.rawValue}</span>}
                              {m.firstSeen && (
                                <span title={m.firstSeen}>
                                  First seen: {formatRelativeDate(m.firstSeen)} ({m.firstSeen.slice(0, 10)})
                                </span>
                              )}
                              {m.lastSeen && (
                                <span title={m.lastSeen}>
                                  Last seen: {formatRelativeDate(m.lastSeen)}
                                </span>
                              )}
                            </div>
                            <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
                              <div className="flex flex-wrap gap-1">
                                {(m.tags ?? []).slice(0, 5).map((tag) => (
                                  <span
                                    key={tag}
                                    className="rounded bg-[#020611]/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                                  >
                                    #{tag}
                                  </span>
                                ))}
                              </div>
                              {m.referenceUrl && (
                                <a
                                  href={m.referenceUrl}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="font-mono text-[11px] text-cyan-300 hover:underline"
                                >
                                  Feed Reference →
                                </a>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    {report.virusTotal ? (
                      <div className="rounded border border-sky-400/20 bg-[#020611]/80 p-3.5 space-y-2">
                        <div className="text-xs font-semibold text-white">VirusTotal v3 Analysis</div>
                        {report.virusTotal.available ? (
                          <>
                            <PropRow
                              label="Engine Detections"
                              value={`${report.virusTotal.malicious} malicious · ${report.virusTotal.suspicious} suspicious · ${report.virusTotal.harmless} harmless`}
                              mono
                            />
                            <PropRow
                              label="Reputation / Votes"
                              value={`Score ${report.virusTotal.reputation}${
                                report.virusTotal.totalVotes
                                  ? ` · Votes: +${report.virusTotal.totalVotes.harmless} / -${report.virusTotal.totalVotes.malicious}`
                                  : ""
                              }`}
                              mono
                            />
                            <PropRow label="JARM Fingerprint" value={report.virusTotal.jarm} mono />
                            {report.virusTotal.httpsCert && (
                              <>
                                <PropRow
                                  label="HTTPS Cert Subject"
                                  value={report.virusTotal.httpsCert.subjectCn}
                                  mono
                                />
                                <PropRow
                                  label="HTTPS Cert Issuer"
                                  value={report.virusTotal.httpsCert.issuer}
                                />
                                <PropRow
                                  label="Cert Valid Until"
                                  value={report.virusTotal.httpsCert.validUntil}
                                  mono
                                />
                              </>
                            )}
                          </>
                        ) : !report.virusTotal.configured ? (
                          <div className="flex items-center gap-2 text-xs text-slate-300">
                            <Lock className="h-3.5 w-3.5 text-cyan-300 shrink-0" />
                            <span>
                              Locked — Add your VirusTotal key in{" "}
                              <Link href="/settings" className="text-cyan-300 hover:underline">
                                Settings
                              </Link>
                              .
                            </span>
                          </div>
                        ) : (
                          <p className="text-xs text-slate-300">{report.virusTotal.error}</p>
                        )}
                      </div>
                    ) : (
                      <div className="rounded border border-dashed border-sky-400/25 bg-[#020611]/55 p-3.5 text-xs text-slate-300">
                        Sign in and configure a VirusTotal key in{" "}
                        <Link href="/settings" className="text-cyan-300 hover:underline">
                          Settings
                        </Link>{" "}
                        to automatically load engine verdicts, community votes, JARM fingerprint, and TLS certificate metadata.
                      </div>
                    )}

                    {report.greyNoise ? (
                      <div className="rounded border border-sky-400/20 bg-[#020611]/80 p-3.5 space-y-2">
                        <div className="text-xs font-semibold text-white">GreyNoise Community</div>
                        {report.greyNoise.available ? (
                          <>
                            <PropRow
                              label="Classification"
                              value={report.greyNoise.classification || "unknown"}
                              mono
                            />
                            <PropRow
                              label="Background Scanner (Noise)"
                              value={report.greyNoise.noise ? "Yes" : "No"}
                            />
                            <PropRow
                              label="Benign Service (RIOT)"
                              value={report.greyNoise.riot ? "Yes" : "No"}
                            />
                            <PropRow label="Actor / Service Name" value={report.greyNoise.name} />
                            <PropRow label="Last Seen" value={report.greyNoise.lastSeen} mono />
                          </>
                        ) : !report.greyNoise.configured ? (
                          <div className="flex items-center gap-2 text-xs text-slate-300">
                            <Lock className="h-3.5 w-3.5 text-cyan-300 shrink-0" />
                            <span>
                              Locked — Add your GreyNoise key in{" "}
                              <Link href="/settings" className="text-cyan-300 hover:underline">
                                Settings
                              </Link>
                              .
                            </span>
                          </div>
                        ) : (
                          <p className="text-xs text-slate-300">{report.greyNoise.error}</p>
                        )}
                      </div>
                    ) : (
                      <div className="rounded border border-dashed border-sky-400/25 bg-[#020611]/55 p-3.5 text-xs text-slate-300">
                        Sign in and configure a GreyNoise key in{" "}
                        <Link href="/settings" className="text-cyan-300 hover:underline">
                          Settings
                        </Link>{" "}
                        to automatically check whether this IP is internet scanner noise or a benign provider (RIOT).
                      </div>
                    )}
                  </div>

                  {/* Shodan Host API Full Banners, OS & SSL */}
                  <div className="rounded border border-sky-400/20 bg-[#020611]/80 p-3.5 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="text-xs font-semibold text-white">
                        Shodan Host Intelligence (Service Banners, OS &amp; TLS)
                      </div>
                      {report.shodan?.available && report.shodan.lastUpdate && (
                        <span className="font-mono text-[10px] text-slate-300">
                          Updated: {report.shodan.lastUpdate.slice(0, 10)}
                        </span>
                      )}
                    </div>

                    {!report.shodan ? (
                      <div className="rounded border border-dashed border-sky-400/25 bg-[#020611]/55 p-3 text-xs text-slate-300">
                        Sign in and add your Shodan API key in{" "}
                        <Link href="/settings" className="text-cyan-300 hover:underline">
                          Settings
                        </Link>{" "}
                        to inspect full service banners, OS fingerprints, SSL certificates, and HTTP titles.
                      </div>
                    ) : !report.shodan.configured ? (
                      <div className="flex items-center gap-2 text-xs text-slate-300">
                        <Lock className="h-3.5 w-3.5 text-cyan-300 shrink-0" />
                        <span>
                          Locked — Add your Shodan API key in{" "}
                          <Link href="/settings" className="text-cyan-300 hover:underline">
                            Settings
                          </Link>{" "}
                          to unlock full Shodan Host service banners &amp; OS detection (free Shodan InternetDB ports &amp; CVEs remain active above).
                        </span>
                      </div>
                    ) : !report.shodan.available ? (
                      <p className="text-xs text-rose-300">{report.shodan.error}</p>
                    ) : (
                      <div className="space-y-3">
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-1">
                          <PropRow label="Organization" value={report.shodan.org} />
                          <PropRow label="ISP / ASN" value={[report.shodan.isp, report.shodan.asn].filter(Boolean).join(" · ") || null} mono />
                          <PropRow label="Operating System" value={report.shodan.os} mono />
                          <PropRow
                            label="Domains / Hostnames"
                            value={
                              Array.from(
                                new Set([...report.shodan.domains, ...report.shodan.hostnames])
                              ).join(", ") || null
                            }
                            mono
                          />
                        </div>

                        {report.shodan.services.length === 0 ? (
                          <p className="text-xs text-slate-300">
                            No active Shodan service banners indexed for this IP.
                          </p>
                        ) : (
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                            {report.shodan.services.map((svc, idx) => (
                              <div
                                key={`${svc.port}-${svc.transport}-${idx}`}
                                className="rounded border border-sky-400/20 bg-[#040a18] p-2.5 space-y-1 text-xs"
                              >
                                <div className="flex items-center justify-between gap-2">
                                  <span className="font-mono font-semibold text-cyan-300">
                                    {svc.port}/{svc.transport.toUpperCase()}
                                    {svc.product ? ` · ${svc.product}` : ""}
                                    {svc.version ? ` ${svc.version}` : ""}
                                  </span>
                                  {svc.httpTitle && (
                                    <span className="truncate max-w-[160px] text-[10px] font-mono text-emerald-300">
                                      {svc.httpTitle}
                                    </span>
                                  )}
                                </div>
                                {svc.sslSubject && (
                                  <div className="font-mono text-[10px] text-slate-300 truncate">
                                    TLS CN: {svc.sslSubject}
                                    {svc.sslIssuer ? ` (Issuer: ${svc.sslIssuer})` : ""}
                                  </div>
                                )}
                                {svc.jarm && (
                                  <div className="font-mono text-[10px] text-slate-300 truncate">
                                    JARM: {svc.jarm}
                                  </div>
                                )}
                                {svc.banner && (
                                  <pre className="mt-1 max-h-20 overflow-y-auto whitespace-pre-wrap break-all rounded bg-[#020611] p-1.5 font-mono text-[10px] text-slate-300">
                                    {svc.banner}
                                  </pre>
                                )}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                </GlassCard>
              )}
            </motion.div>
          )}

          {/* Bulk Results Table */}
          {bulkReports.length > 0 && (
            <GlassCard className="overflow-hidden" brackets={false}>
              <div className="border-b border-sky-400/20 px-4 py-3 font-display text-xs uppercase tracking-wider text-white">
                Bulk Triage Results ({bulkReports.length} IPs)
              </div>
              <HudTable headers={["IP", "Verdict", "Risk", "ASN / Country", "AbuseIPDB", "Open Ports"]}>
                {bulkReports.map((r) => (
                  <tr
                    key={r.ip}
                    onClick={() => {
                      setIpInput(r.ip);
                      setReport(r);
                      setBulkReports([]);
                    }}
                    className="cursor-pointer"
                  >
                    <td className="px-4 py-2.5 font-mono text-cyan-300">{r.ip}</td>
                    <td className="px-4 py-2.5">
                      <VerdictBadge verdict={r.verdict} />
                    </td>
                    <td className="px-4 py-2.5 font-mono">{r.riskScore}/100</td>
                    <td className="px-4 py-2.5 text-slate-300">
                      {r.geo?.asn || "—"} · {r.geo?.countryCode || "—"}
                    </td>
                    <td className="px-4 py-2.5 font-mono">
                      {r.abuseIpDb?.available ? `${r.abuseIpDb.abuseConfidenceScore}%` : "—"}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">
                      {r.internetDb?.ports.slice(0, 6).join(", ") || "—"}
                    </td>
                  </tr>
                ))}
              </HudTable>
            </GlassCard>
          )}
        </div>

        {/* History Sidebar */}
        <GlassCard className="p-4 space-y-3 h-fit">
          <h2 className="font-display text-xs uppercase tracking-wider text-cyan-300">
            Recent Lookups
          </h2>
          {history.length === 0 ? (
            <div className="flex flex-col items-center gap-2 py-4 text-xs text-slate-300">
              <GodsEye variant="closed" size={40} />
              <span>No history yet.</span>
            </div>
          ) : (
            <div className="space-y-2">
              {history.map((h) => (
                <button
                  key={h.ip}
                  type="button"
                  onClick={() => {
                    setIpInput(h.ip);
                    runSingleLookup(h.ip);
                  }}
                  className="flex w-full items-center justify-between rounded border border-sky-400/20 bg-[#020611]/75 px-3 py-2 text-left hover:border-cyan-400/50 transition"
                >
                  <div>
                    <div className="font-mono text-xs text-slate-100">{h.ip}</div>
                    <div className="text-[10px] text-slate-300">
                      {formatRelativeDate(h.updatedAt)}
                    </div>
                  </div>
                  <VerdictBadge verdict={h.verdict} />
                </button>
              ))}
            </div>
          )}
        </GlassCard>
      </div>
    </SocShell>
  );
}

export default function TriagePage() {
  return (
    <Suspense fallback={<div className="p-8 text-sm text-slate-300">Loading IP Triage...</div>}>
      <TriageContent />
    </Suspense>
  );
}
