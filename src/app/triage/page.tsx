"use client";

import { Suspense, useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  AlertCircle,
  Cpu,
  Globe,
  Network,
  RefreshCw,
  Search,
  Server,
  Shield,
  Sparkles,
} from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { KevBadge, SeverityBadge, VerdictBadge } from "@/components/Badges";
import { formatRelativeDate } from "@/lib/utils";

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
  const [deepLoading, setDeepLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadHistory = useCallback(async () => {
    const res = await fetch("/api/triage/ip", { cache: "no-store" });
    if (res.ok) {
      const json = await res.json();
      setHistory(json.history ?? []);
    }
  }, []);

  const runSingleLookup = useCallback(
    async (targetIp: string, deepCheck = false, forceRefresh = false) => {
      if (!targetIp.trim()) return;
      setError(null);
      if (deepCheck) setDeepLoading(true);
      else setLoading(true);

      try {
        const res = await fetch("/api/triage/ip", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ip: targetIp.trim(), deepCheck, forceRefresh }),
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
        setDeepLoading(false);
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
      subtitle="Basic Properties, BGP/RIR Routing, Reverse DNS, Shodan Ports & CVEs, AbuseIPDB, and VirusTotal/GreyNoise Deep Check"
    >
      <div className="grid grid-cols-1 xl:grid-cols-4 gap-6">
        <div className="xl:col-span-3 space-y-5">
          {/* Input Card */}
          <div className="rounded-xl border border-slate-800 bg-[#080e1c] p-5 space-y-4">
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setMode("single")}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium ${
                  mode === "single"
                    ? "bg-sky-500/20 text-sky-300 border border-sky-500/40"
                    : "text-slate-300 hover:text-white border border-slate-800"
                }`}
              >
                Single IP Lookup
              </button>
              <button
                type="button"
                onClick={() => setMode("bulk")}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium ${
                  mode === "bulk"
                    ? "bg-sky-500/20 text-sky-300 border border-sky-500/40"
                    : "text-slate-300 hover:text-white border border-slate-800"
                }`}
              >
                Bulk Log Extraction (up to 25 IPs)
              </button>
            </div>

            {mode === "single" ? (
              <form onSubmit={onSubmitSingle} className="flex flex-col sm:flex-row gap-3">
                <div className="relative flex-1">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-300" />
                  <input
                    type="text"
                    value={ipInput}
                    onChange={(e) => setIpInput(e.target.value)}
                    placeholder="Enter IPv4 or IPv6 (e.g. 8.8.8.8 or 185.220.101.1)"
                    className="w-full rounded-lg border border-slate-700 bg-[#04070f] pl-9 pr-4 py-2.5 text-sm font-mono text-white placeholder-slate-400 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <button
                  type="submit"
                  disabled={loading}
                  className="rounded-lg bg-sky-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                >
                  {loading ? "Enriching..." : "Inspect IP"}
                </button>
              </form>
            ) : (
              <form onSubmit={onSubmitBulk} className="space-y-3">
                <textarea
                  rows={4}
                  value={bulkText}
                  onChange={(e) => setBulkText(e.target.value)}
                  placeholder="Paste firewall logs, nginx access lines, or newline-separated IPs. Tier-1 enrichment runs in parallel."
                  className="w-full rounded-lg border border-slate-700 bg-[#04070f] p-3 text-xs font-mono text-white placeholder-slate-400 focus:border-sky-500 focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={loading}
                  className="rounded-lg bg-sky-500 px-5 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                >
                  {loading ? "Extracting & Triaging..." : "Extract & Triage Unique IPs"}
                </button>
              </form>
            )}

            {error && (
              <div className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                <AlertCircle className="h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}
          </div>

          {/* Single Report */}
          {report && (
            <div className="space-y-5">
              {/* Verdict Header */}
              <div className="rounded-xl border border-slate-800 bg-[#080e1c] p-5 flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-2">
                  <div className="flex items-center gap-3 flex-wrap">
                    <h2 className="text-2xl font-bold font-mono text-white">{report.ip}</h2>
                    <VerdictBadge verdict={report.verdict} />
                    <span className="rounded border border-slate-700 bg-[#04070f] px-2.5 py-0.5 font-mono text-xs text-slate-300">
                      Risk: {report.riskScore}/100
                    </span>
                    {report.fromCache && (
                      <span className="text-[11px] text-slate-300">
                        Cached ({formatRelativeDate(report.updatedAt)})
                      </span>
                    )}
                  </div>
                  <ul className="space-y-1 text-xs text-slate-300">
                    {report.reasons.length === 0 ? (
                      <li className="text-slate-300">
                        No malicious indicators observed across Tier-1 sources.
                      </li>
                    ) : (
                      report.reasons.map((r, i) => <li key={i}>• {r}</li>)
                    )}
                  </ul>

                  {report.scoreBreakdown && report.scoreBreakdown.length > 0 && (
                    <div className="mt-3 rounded-lg border border-slate-800/90 bg-[#04070f] p-3 space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-300">
                        Risk Score Breakdown (Total: {report.riskScore}/100)
                      </div>
                      <div className="space-y-1">
                        {report.scoreBreakdown.map((item, idx) => (
                          <div
                            key={`${item.source}-${idx}`}
                            className="flex flex-wrap items-center justify-between gap-2 text-xs"
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <span
                                className={`inline-block w-12 text-center rounded px-1.5 py-0.5 font-mono text-[11px] font-semibold ${
                                  item.points > 0
                                    ? "bg-rose-500/20 text-rose-300 border border-rose-500/40"
                                    : item.points < 0
                                    ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                                    : "bg-slate-800 text-slate-300 border border-slate-700"
                                }`}
                              >
                                {item.points > 0 ? `+${item.points}` : item.points}
                              </span>
                              <span className="font-medium text-slate-200">{item.label}</span>
                            </div>
                            <span className="text-[11px] text-slate-300 font-mono">
                              {item.detail}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>

                {!report.isPrivateOrReserved && (
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={loading || deepLoading}
                      onClick={() => runSingleLookup(report.ip, Boolean(report.virusTotal), true)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
                    >
                      <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
                      Refresh
                    </button>
                    <button
                      type="button"
                      disabled={deepLoading}
                      onClick={() => runSingleLookup(report.ip, true, true)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-purple-500/40 bg-purple-500/15 px-3.5 py-2 text-xs font-semibold text-purple-200 hover:bg-purple-500/25 disabled:opacity-50"
                    >
                      <Sparkles className="h-3.5 w-3.5" />
                      {deepLoading ? "Querying VT + GN..." : "Deep Check (VT + GreyNoise)"}
                    </button>
                  </div>
                )}
              </div>

              {!report.isPrivateOrReserved && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {/* Basic Properties */}
                  <div className="rounded-xl border border-slate-800 bg-[#080e1c] p-4 space-y-2">
                    <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-sky-400 pb-1">
                      <Network className="h-3.5 w-3.5" />
                      Basic Properties
                    </div>
                    <PropRow label="Network" value={networkPrefix} mono />
                    <PropRow label="Autonomous System Number" value={asnDisplay} mono />
                    <PropRow label="Autonomous System Label" value={asLabelDisplay} />
                    <PropRow label="Regional Internet Registry" value={rirDisplay} mono />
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

                  {/* Extended Geolocation, DNS & RDAP */}
                  <div className="rounded-xl border border-slate-800 bg-[#080e1c] p-4 space-y-2">
                    <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-sky-400 pb-1">
                      <Globe className="h-3.5 w-3.5" />
                      Geolocation, DNS &amp; RDAP Registry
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
                      label="Timezone / Coords"
                      value={
                        [report.geo?.timezone, report.geo?.coordinates]
                          .filter(Boolean)
                          .join(" · ") || null
                      }
                      mono
                    />
                    <PropRow
                      label="Reverse DNS (PTR)"
                      value={
                        report.geo?.ptrRecords?.length
                          ? report.geo.ptrRecords.join(", ")
                          : null
                      }
                      mono
                    />
                    <PropRow
                      label="ISP / Org Domain"
                      value={
                        [report.geo?.isp, report.geo?.orgDomain]
                          .filter(Boolean)
                          .join(" · ") || null
                      }
                    />
                    <PropRow
                      label="Netblock Name / Handle"
                      value={
                        [report.geo?.networkName, report.geo?.netHandle]
                          .filter(Boolean)
                          .join(" · ") || null
                      }
                      mono
                    />
                    <PropRow label="IP Allocation Range" value={report.geo?.netRange} mono />
                    <PropRow
                      label="Registered / Updated"
                      value={
                        [report.geo?.registrationDate, report.geo?.lastChangedDate]
                          .filter(Boolean)
                          .join(" / ") || null
                      }
                      mono
                    />
                    <PropRow label="Abuse Contact" value={report.geo?.abuseContact} mono />
                  </div>

                  {/* AbuseIPDB & OTX */}
                  <div className="rounded-xl border border-slate-800 bg-[#080e1c] p-4 space-y-3">
                    <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-amber-400">
                      <Shield className="h-3.5 w-3.5" />
                      AbuseIPDB &amp; Threat Pulses
                    </div>
                    {!report.abuseIpDb?.configured ? (
                      <p className="text-xs text-slate-300">
                        Add your AbuseIPDB key in Settings to view abuse reports.
                      </p>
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
                          label="Total Reports / Users"
                          value={`${report.abuseIpDb.totalReports} reports (${report.abuseIpDb.numDistinctUsers} users)`}
                          mono
                        />
                        <PropRow label="Usage Type" value={report.abuseIpDb.usageType} />
                        <PropRow label="ISP / Domain" value={`${report.abuseIpDb.isp || "—"} (${report.abuseIpDb.domain || "—"})`} />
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
                      <div className="border-t border-slate-800 pt-2.5 space-y-1.5">
                        <div className="text-xs font-medium text-slate-300">
                          AlienVault OTX Pulses: <strong className="font-mono">{report.otx.pulseCount}</strong>
                        </div>
                        {report.otx.pulses.slice(0, 4).map((p) => (
                          <div
                            key={p.id}
                            className="rounded border border-slate-800 bg-[#04070f] px-2.5 py-1 text-[11px] text-slate-300 truncate"
                          >
                            {p.name}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Shodan InternetDB */}
                  <div className="rounded-xl border border-slate-800 bg-[#080e1c] p-4 space-y-3">
                    <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-emerald-400">
                      <Server className="h-3.5 w-3.5" />
                      Exposed Services, CPEs &amp; CVEs (InternetDB)
                    </div>
                    <div className="space-y-1.5">
                      <div className="text-[11px] text-slate-300">Open Ports</div>
                      {report.internetDb?.ports.length ? (
                        <div className="flex flex-wrap gap-1.5">
                          {report.internetDb.ports.map((p) => (
                            <span
                              key={p}
                              className="rounded border border-slate-700 bg-[#04070f] px-2 py-0.5 font-mono text-[11px] text-emerald-300"
                            >
                              {p}
                              {PORT_SERVICES[p] ? ` (${PORT_SERVICES[p]})` : ""}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <div className="text-xs text-slate-300">No open ports observed</div>
                      )}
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
                            className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300"
                          >
                            #{tag}
                          </span>
                        ))}
                      </div>
                    )}

                    {report.internetDb?.cpes && report.internetDb.cpes.length > 0 && (
                      <div className="space-y-1">
                        <div className="text-[11px] text-slate-300">Detected Software (CPE)</div>
                        <div className="max-h-24 overflow-y-auto rounded border border-slate-800 bg-[#04070f] p-2 font-mono text-[10px] text-slate-300 space-y-0.5">
                          {report.internetDb.cpes.map((c) => (
                            <div key={c} className="truncate">{c}</div>
                          ))}
                        </div>
                      </div>
                    )}

                    {report.matchedCves.length > 0 && (
                      <div className="space-y-1.5 pt-1">
                        <div className="text-[11px] font-semibold text-slate-300">
                          Exposed CVEs (Linked to KEV/CVE DB)
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {report.matchedCves.map((c) => (
                            <Link
                              key={c.cveId}
                              href={`/cves?q=${encodeURIComponent(c.cveId)}`}
                              className="inline-flex items-center gap-1 rounded border border-slate-700 bg-[#04070f] px-2 py-1 text-[11px] font-mono text-sky-300 hover:border-sky-500"
                            >
                              {c.cveId}
                              <SeverityBadge severity={c.severity} />
                              {c.isKev && <KevBadge />}
                            </Link>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>

                  {/* Local Feeds & Tier-2 Deep Check (VirusTotal + TLS + GreyNoise) */}
                  <div className="md:col-span-2 rounded-xl border border-slate-800 bg-[#080e1c] p-4 space-y-4">
                    <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-purple-300">
                      <Cpu className="h-3.5 w-3.5" />
                      Local Blocklists &amp; Tier-2 Deep Inspection (VirusTotal TLS / JARM &amp; GreyNoise)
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
                              className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 space-y-1.5 text-xs"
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
                                      className="rounded bg-slate-900/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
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
                                    className="font-mono text-[11px] text-sky-300 hover:underline"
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
                        <div className="rounded-lg border border-slate-800 bg-[#04070f] p-3.5 space-y-2">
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
                          ) : (
                            <p className="text-xs text-slate-300">{report.virusTotal.error}</p>
                          )}
                        </div>
                      ) : (
                        <div className="rounded-lg border border-dashed border-slate-800 bg-[#04070f]/50 p-3.5 text-xs text-slate-300">
                          Click <strong className="text-slate-300">Deep Check (VT + GreyNoise)</strong> above to fetch VirusTotal engine verdicts, community votes, JARM fingerprint, and HTTPS certificate metadata.
                        </div>
                      )}

                      {report.greyNoise ? (
                        <div className="rounded-lg border border-slate-800 bg-[#04070f] p-3.5 space-y-2">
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
                          ) : (
                            <p className="text-xs text-slate-300">{report.greyNoise.error}</p>
                          )}
                        </div>
                      ) : (
                        <div className="rounded-lg border border-dashed border-slate-800 bg-[#04070f]/50 p-3.5 text-xs text-slate-300">
                          GreyNoise Community checks whether this IP is internet scanner noise or a benign provider (RIOT) — 50 lookups/week limit.
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Bulk Results Table */}
          {bulkReports.length > 0 && (
            <div className="rounded-xl border border-slate-800 bg-[#080e1c] overflow-hidden">
              <div className="border-b border-slate-800 px-4 py-3 text-xs font-semibold text-white">
                Bulk Triage Results ({bulkReports.length} IPs)
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-900/70 text-slate-300 uppercase text-[11px]">
                    <tr>
                      <th className="px-4 py-2.5">IP</th>
                      <th className="px-4 py-2.5">Verdict</th>
                      <th className="px-4 py-2.5">Risk</th>
                      <th className="px-4 py-2.5">ASN / Country</th>
                      <th className="px-4 py-2.5">AbuseIPDB</th>
                      <th className="px-4 py-2.5">Open Ports</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {bulkReports.map((r) => (
                      <tr
                        key={r.ip}
                        onClick={() => {
                          setIpInput(r.ip);
                          setReport(r);
                          setBulkReports([]);
                        }}
                        className="cursor-pointer hover:bg-slate-800/40"
                      >
                        <td className="px-4 py-2.5 font-mono text-sky-300">{r.ip}</td>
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
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>

        {/* History Sidebar */}
        <div className="rounded-xl border border-slate-800 bg-[#080e1c] p-4 space-y-3 h-fit">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Recent Lookups
          </h2>
          {history.length === 0 ? (
            <p className="text-xs text-slate-300">No history yet.</p>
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
                  className="flex w-full items-center justify-between rounded-lg border border-slate-800/90 bg-[#04070f] px-3 py-2 text-left hover:border-slate-700"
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
        </div>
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
