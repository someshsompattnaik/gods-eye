"use client";

import { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { useSession } from "next-auth/react";
import { Download, ExternalLink, FileText, Filter, RefreshCw, Search, X } from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { KevBadge, PriorityPill, SeverityBadge } from "@/components/Badges";

interface AdvisoryPayload {
  cveId: string;
  title: string;
  overview: string;
  targetAudience: string;
  vulnerabilityInfo: {
    cve: string;
    name: string;
    component: string;
    cweSummary: string;
    attackSurface: string;
    notes: string;
  };
  impactedAreas: string[];
  risksInvolved: string[];
  affectedVersions: Array<{
    productName: string;
    affectedVersion: string;
    securityUpdate: string;
  }>;
  patchedSummary: string;
  threatDescription: {
    summary: string;
    reconAndHarvesting: string;
    payloadAndPersistence: string;
  };
  remediationSteps: Array<{ title: string; detail: string }>;
  references: Array<{ url: string; source?: string; tags?: string[] }>;
  enrichmentSources: string[];
}

interface CveRow {
  cveId: string;
  publishedAt: string;
  lastModifiedAt: string;
  severity: string;
  cvssV3Score: number | null;
  cvssV4Score: number | null;
  cvssVector: string | null;
  description: string;
  cwes: string[];
  vendors: string[];
  products: string[];
  cpes: Array<{ criteria: string; vendor: string; product: string; version?: string }>;
  references: Array<{ url: string; source?: string; tags?: string[] }>;
  isKev: boolean;
  kevDateAdded: string | null;
  kevDueDate: string | null;
  kevRansomware: boolean;
  kevNotes: string | null;
  epssScore: number | null;
  epssPercentile: number | null;
  priorityScore: number;
  triageStatus: string;
  triageNotes: string | null;
}

function CvesContent() {
  const searchParams = useSearchParams();
  const initialQ = searchParams.get("q") || "";
  const initialKevOnly = searchParams.get("kev") === "true";
  const rawSev = (searchParams.get("severity") || "ALL").toUpperCase();
  const initialSeverity = ["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(rawSev) ? rawSev : "ALL";
  const { data: session } = useSession();
  const isGuest =
    (session?.user as { role?: string } | undefined)?.role === "guest" ||
    session?.user?.id === "guest-demo";

  const [q, setQ] = useState(initialQ);
  const [severity, setSeverity] = useState(initialSeverity);
  const [kevOnly, setKevOnly] = useState(initialKevOnly);
  const [minEpss, setMinEpss] = useState("0");
  const [sort, setSort] = useState("priority");
  const [items, setItems] = useState<CveRow[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<CveRow | null>(null);
  const [advisory, setAdvisory] = useState<AdvisoryPayload | null>(null);
  const [advisoryLoading, setAdvisoryLoading] = useState(false);
  const [triageStatus, setTriageStatus] = useState("new");
  const [triageNotes, setTriageNotes] = useState("");
  const [savingTriage, setSavingTriage] = useState(false);

  const loadAdvisory = useCallback(async (cveId: string) => {
    setAdvisory(null);
    setAdvisoryLoading(true);
    try {
      const res = await fetch(`/api/cves/advisory?cveId=${encodeURIComponent(cveId)}`, {
        cache: "no-store",
      });
      if (res.ok) {
        const json = await res.json();
        setAdvisory(json.advisory ?? null);
      }
    } finally {
      setAdvisoryLoading(false);
    }
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({
        q,
        severity,
        kevOnly: String(kevOnly),
        minEpss,
        sort,
        page: String(page),
      });
      const res = await fetch(`/api/cves?${params.toString()}`, { cache: "no-store" });
      if (res.ok) {
        const json = await res.json();
        setItems(json.items ?? []);
        setTotal(json.total ?? 0);
        if (initialQ && json.items?.length === 1) {
          const hit = json.items[0] as CveRow;
          setSelected(hit);
          setTriageStatus(hit.triageStatus);
          setTriageNotes(hit.triageNotes || "");
          void loadAdvisory(hit.cveId);
        }
      }
    } finally {
      setLoading(false);
    }
  }, [q, severity, kevOnly, minEpss, sort, page, initialQ, loadAdvisory]);

  useEffect(() => {
    const id = setTimeout(() => {
      void load();
    }, 0);
    return () => clearTimeout(id);
  }, [load]);

  function openDrawer(row: CveRow) {
    setSelected(row);
    setTriageStatus(row.triageStatus);
    setTriageNotes(row.triageNotes || "");
    void loadAdvisory(row.cveId);
  }

  async function saveTriage(e: React.FormEvent) {
    e.preventDefault();
    if (!selected) return;
    setSavingTriage(true);
    try {
      const res = await fetch("/api/cves", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          cveId: selected.cveId,
          triageStatus,
          triageNotes,
        }),
      });
      if (res.ok) {
        const { item } = await res.json();
        setSelected(item);
        setItems((prev) => prev.map((r) => (r.cveId === item.cveId ? item : r)));
      }
    } finally {
      setSavingTriage(false);
    }
  }

  return (
    <SocShell
      title="CVE & CISA KEV Monitor"
      subtitle="NVD 2.0 + CISA Known Exploited Vulnerabilities + FIRST EPSS Composite Prioritization"
    >
      {/* Filters */}
      <div className="grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-2.5 sm:gap-3 rounded-xl border border-slate-800 bg-[#0b1120] p-3.5 sm:p-4">
        <div className="relative col-span-2 sm:flex-1 sm:min-w-[220px]">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-300" />
          <input
            type="text"
            value={q}
            onChange={(e) => {
              setPage(1);
              setQ(e.target.value);
            }}
            placeholder="Search CVE ID, vendor, product, or description..."
            className="w-full rounded-lg border border-slate-700 bg-[#070b14] pl-9 pr-3 py-2 text-sm text-white placeholder-slate-400 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div className="flex items-center gap-2">
          <Filter className="hidden sm:block h-4 w-4 text-slate-300 shrink-0" />
          <select
            value={severity}
            onChange={(e) => {
              setPage(1);
              setSeverity(e.target.value);
            }}
            className="w-full sm:w-auto rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-slate-200"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
        </div>

        <select
          value={minEpss}
          onChange={(e) => {
            setPage(1);
            setMinEpss(e.target.value);
          }}
          className="w-full sm:w-auto rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-slate-200"
        >
          <option value="0">Any EPSS</option>
          <option value="0.1">EPSS &ge; 10%</option>
          <option value="0.5">EPSS &ge; 50%</option>
          <option value="0.8">EPSS &ge; 80%</option>
        </select>

        <select
          value={sort}
          onChange={(e) => setSort(e.target.value)}
          className="w-full sm:w-auto rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-slate-200"
        >
          <option value="priority">Sort: Priority</option>
          <option value="published">Sort: Newest</option>
          <option value="cvss">Sort: CVSS</option>
        </select>

        <label className="inline-flex items-center justify-center sm:justify-start gap-2 rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-slate-200 cursor-pointer">
          <input
            type="checkbox"
            checked={kevOnly}
            onChange={(e) => {
              setPage(1);
              setKevOnly(e.target.checked);
            }}
            className="accent-red-500"
          />
          CISA KEV Only
        </label>
      </div>

      {/* Table */}
      <div className="rounded-xl border border-slate-800 bg-[#0b1120] overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3 text-xs text-slate-300">
          <span>
            Showing <strong className="text-white">{items.length}</strong> of{" "}
            <strong className="text-white">{total}</strong> CVEs
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => p - 1)}
              className="rounded border border-slate-700 px-2.5 py-1 disabled:opacity-40"
            >
              Prev
            </button>
            <span className="font-mono">Page {page}</span>
            <button
              type="button"
              disabled={page * 25 >= total}
              onClick={() => setPage((p) => p + 1)}
              className="rounded border border-slate-700 px-2.5 py-1 disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>

        <div className="md:hidden divide-y divide-slate-800/80">
          {loading ? (
            <div className="px-4 py-10 text-center text-xs text-slate-300">Loading CVEs...</div>
          ) : items.length === 0 ? (
            <div className="px-4 py-10 text-center text-xs text-slate-300">
              No matching CVEs found.
            </div>
          ) : (
            items.map((row) => {
              const cvss = row.cvssV4Score ?? row.cvssV3Score;
              return (
                <button
                  key={row.cveId}
                  type="button"
                  onClick={() => openDrawer(row)}
                  className="w-full text-left p-4 space-y-2 hover:bg-slate-800/45 active:bg-slate-800/60 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="font-mono text-sm font-semibold text-sky-300">
                        {row.cveId}
                      </span>
                      {row.isKev && <KevBadge ransomware={row.kevRansomware} />}
                    </div>
                    <PriorityPill score={row.priorityScore} />
                  </div>
                  <p className="text-xs text-slate-200 line-clamp-2">
                    {row.products.length > 0
                      ? `${row.products.slice(0, 3).join(", ")} — ${row.description.slice(0, 90)}`
                      : row.description.slice(0, 120)}
                  </p>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] pt-0.5">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={row.severity} />
                      <span className="text-slate-300">{row.publishedAt.slice(0, 10)}</span>
                    </div>
                    <span className="font-mono text-slate-200">
                      CVSS {cvss !== null ? cvss.toFixed(1) : "—"} · EPSS{" "}
                      {row.epssScore !== null ? `${(row.epssScore * 100).toFixed(1)}%` : "—"}
                    </span>
                  </div>
                </button>
              );
            })
          )}
        </div>

        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/70 text-slate-300 uppercase tracking-wider text-[11px]">
              <tr>
                <th className="px-4 py-3">CVE ID</th>
                <th className="px-4 py-3">Priority</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">CVSS</th>
                <th className="px-4 py-3">EPSS</th>
                <th className="px-4 py-3">Vendors / Products</th>
                <th className="px-4 py-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {loading ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-300">
                    Loading CVEs...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-300">
                    No matching CVEs found.
                  </td>
                </tr>
              ) : (
                items.map((row) => {
                  const cvss = row.cvssV4Score ?? row.cvssV3Score;
                  return (
                    <tr
                      key={row.cveId}
                      onClick={() => openDrawer(row)}
                      className="cursor-pointer hover:bg-slate-800/45 transition-colors"
                    >
                      <td className="px-4 py-3 font-mono font-semibold text-sky-300 whitespace-nowrap">
                        <div>{row.cveId}</div>
                        <div className="text-[10px] text-slate-300 font-normal">
                          {row.publishedAt.slice(0, 10)}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <PriorityPill score={row.priorityScore} />
                      </td>
                      <td className="px-4 py-3 space-y-1">
                        <div>
                          <SeverityBadge severity={row.severity} />
                        </div>
                        {row.isKev && (
                          <div>
                            <KevBadge ransomware={row.kevRansomware} />
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-200">
                        {cvss !== null ? cvss.toFixed(1) : "—"}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-300">
                        {row.epssScore !== null ? `${(row.epssScore * 100).toFixed(2)}%` : "—"}
                      </td>
                      <td className="px-4 py-3 max-w-[260px] truncate text-slate-300">
                        {row.products.length > 0
                          ? row.products.slice(0, 3).join(", ")
                          : row.description.slice(0, 80)}
                      </td>
                      <td className="px-4 py-3">
                        <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                          {row.triageStatus}
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Slide-over CVE Advisory Drawer / Mobile Bottom Sheet */}
      {selected && (
        <div
          className="fixed inset-0 z-50 flex items-end sm:items-stretch sm:justify-end bg-black/75 backdrop-blur-xs"
          onClick={() => {
            setSelected(null);
            setAdvisory(null);
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full sm:max-w-3xl bg-[#0a101d] border-t sm:border-t-0 sm:border-l border-slate-800 rounded-t-2xl sm:rounded-none max-h-[92dvh] sm:max-h-full sm:h-full overflow-y-auto p-4 sm:p-6 pb-8 space-y-4 sm:space-y-5"
          >
            <div className="sm:hidden mx-auto h-1.5 w-12 rounded-full bg-slate-700" />
            <div className="flex flex-wrap items-start justify-between gap-3 sm:gap-4 border-b border-slate-800 pb-4">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2 flex-wrap">
                  <h2 className="text-xl font-bold font-mono text-white">{selected.cveId}</h2>
                  <SeverityBadge severity={selected.severity} />
                  {selected.isKev && <KevBadge ransomware={selected.kevRansomware} />}
                  <PriorityPill score={selected.priorityScore} />
                </div>
                {advisory?.title && (
                  <p className="mt-1 text-sm font-medium text-sky-200">{advisory.title}</p>
                )}
                <p className="mt-1 text-xs text-slate-300">
                  Published {selected.publishedAt.slice(0, 10)} · Modified{" "}
                  {selected.lastModifiedAt.slice(0, 10)}
                  {advisory?.enrichmentSources?.length
                    ? ` · Sources: ${advisory.enrichmentSources.join(", ")}`
                    : ""}
                </p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <a
                  href={`/api/cves/report?cveId=${encodeURIComponent(selected.cveId)}`}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 transition-colors"
                >
                  <Download className="h-3.5 w-3.5" />
                  Word Report (.docx)
                </a>
                <button
                  type="button"
                  onClick={() => {
                    setSelected(null);
                    setAdvisory(null);
                  }}
                  aria-label="Close CVE details"
                  className="rounded-lg border border-slate-700 p-1.5 text-slate-300 hover:text-white"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            {selected.isKev && (
              <div className="rounded-xl border border-red-500/40 bg-red-500/10 p-4 text-xs text-red-200 space-y-1">
                <div className="font-semibold text-red-300">
                  CISA Known Exploited Vulnerability (Active Exploitation)
                </div>
                <div>
                  Added: {selected.kevDateAdded || "—"} · Remediation Due:{" "}
                  {selected.kevDueDate || "—"} · Ransomware:{" "}
                  {selected.kevRansomware ? "Known" : "Unknown"}
                </div>
                {selected.kevNotes && <p className="text-red-200/90">{selected.kevNotes}</p>}
              </div>
            )}

            <div className="grid grid-cols-3 gap-3">
              <div className="rounded-lg border border-slate-800 bg-[#070b14] p-3">
                <div className="text-[11px] text-slate-300">CVSS Score</div>
                <div className="text-lg font-bold font-mono text-white">
                  {(selected.cvssV4Score ?? selected.cvssV3Score)?.toFixed(1) ?? "—"}
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#070b14] p-3">
                <div className="text-[11px] text-slate-300">EPSS Probability</div>
                <div className="text-lg font-bold font-mono text-sky-300">
                  {selected.epssScore !== null ? `${(selected.epssScore * 100).toFixed(2)}%` : "—"}
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#070b14] p-3">
                <div className="text-[11px] text-slate-300">EPSS Percentile</div>
                <div className="text-lg font-bold font-mono text-slate-200">
                  {selected.epssPercentile !== null
                    ? `${(selected.epssPercentile * 100).toFixed(1)}th`
                    : "—"}
                </div>
              </div>
            </div>

            {advisoryLoading && (
              <div className="flex items-center gap-2 rounded-xl border border-sky-500/30 bg-sky-500/10 px-4 py-3 text-xs text-sky-200">
                <RefreshCw className="h-3.5 w-3.5 animate-spin shrink-0" />
                <span>
                  Enriching full advisory details (Overview, Impacted Areas, Risk, Affected/Patched Versions &amp; Remediation)...
                </span>
              </div>
            )}

            {advisory ? (
              <div className="space-y-4">
                {/* Overview & Target Audience */}
                <div className="rounded-xl border border-slate-800 bg-[#070b14] p-4 space-y-2.5">
                  <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-sky-300">
                    <FileText className="h-3.5 w-3.5" />
                    Overview
                  </div>
                  <p className="text-xs sm:text-sm text-slate-200 leading-relaxed">
                    {advisory.overview}
                  </p>
                  <div className="border-t border-slate-800/80 pt-2 text-xs text-slate-200">
                    <strong className="text-white">Target Audience: </strong>
                    {advisory.targetAudience}
                  </div>
                </div>

                {/* Vulnerability Information Table */}
                <div className="rounded-xl border border-slate-800 bg-[#070b14] overflow-hidden">
                  <div className="border-b border-slate-800 px-4 py-2.5 text-xs font-semibold uppercase tracking-wider text-sky-300">
                    Vulnerability Information
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-900/70 text-slate-300 text-[11px] uppercase">
                        <tr>
                          <th className="px-3 py-2">CVE</th>
                          <th className="px-3 py-2">Component</th>
                          <th className="px-3 py-2">Weakness / Surface</th>
                          <th className="px-3 py-2">Notes</th>
                        </tr>
                      </thead>
                      <tbody>
                        <tr className="border-t border-slate-800/80 text-slate-200">
                          <td className="px-3 py-2.5 font-mono font-semibold text-sky-300 whitespace-nowrap align-top">
                            {advisory.vulnerabilityInfo.cve}
                          </td>
                          <td className="px-3 py-2.5 align-top">
                            {advisory.vulnerabilityInfo.component}
                          </td>
                          <td className="px-3 py-2.5 align-top">
                            <div>{advisory.vulnerabilityInfo.cweSummary}</div>
                            <div className="mt-0.5 text-[11px] text-slate-300">
                              {advisory.vulnerabilityInfo.attackSurface}
                            </div>
                          </td>
                          <td className="px-3 py-2.5 align-top">
                            {advisory.vulnerabilityInfo.notes}
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* Impacted Areas & Risk Involved */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div className="rounded-xl border border-slate-800 bg-[#070b14] p-4 space-y-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-sky-300">
                      Impacted Areas
                    </h3>
                    <ul className="list-disc pl-4 space-y-1.5 text-xs text-slate-200">
                      {advisory.impactedAreas.map((area, idx) => (
                        <li key={idx}>{area}</li>
                      ))}
                    </ul>
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-[#070b14] p-4 space-y-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-rose-300">
                      Risk Involved
                    </h3>
                    <ul className="list-disc pl-4 space-y-1.5 text-xs text-slate-200">
                      {advisory.risksInvolved.map((risk, idx) => (
                        <li key={idx}>{risk}</li>
                      ))}
                    </ul>
                  </div>
                </div>

                {/* Affected and Patched Versions */}
                <div className="rounded-xl border border-slate-800 bg-[#070b14] overflow-hidden">
                  <div className="border-b border-slate-800 px-4 py-2.5 text-xs font-semibold uppercase tracking-wider text-sky-300">
                    Affected and Patched Versions
                  </div>
                  {advisory.affectedVersions.length > 0 && (
                    <div className="max-h-60 overflow-y-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="sticky top-0 bg-slate-900 text-slate-300 text-[11px] uppercase">
                          <tr>
                            <th className="px-3 py-2">Product Name</th>
                            <th className="px-3 py-2">Affected Version</th>
                            <th className="px-3 py-2">Security Update / Patched</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/80 text-slate-200">
                          {advisory.affectedVersions.map((ver, idx) => (
                            <tr key={idx}>
                              <td className="px-3 py-2 font-medium text-white align-top">
                                {ver.productName}
                              </td>
                              <td className="px-3 py-2 font-mono text-[11px] align-top">
                                {ver.affectedVersion}
                              </td>
                              <td className="px-3 py-2 font-mono text-[11px] text-emerald-300 align-top">
                                {ver.securityUpdate}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                  <div className="border-t border-slate-800 px-4 py-3 text-xs text-slate-200">
                    <strong className="text-emerald-300">Patched Versions: </strong>
                    {advisory.patchedSummary}
                  </div>
                </div>

                {/* Threat Description */}
                <div className="rounded-xl border border-slate-800 bg-[#070b14] p-4 space-y-3">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-sky-300">
                    Threat Description
                  </h3>
                  <p className="text-xs text-slate-200 leading-relaxed">
                    {advisory.threatDescription.summary}
                  </p>
                  {selected.cvssVector && (
                    <div className="font-mono text-[11px] text-slate-300 break-all">
                      CVSS Vector: {selected.cvssVector}
                    </div>
                  )}
                  <div className="space-y-1">
                    <div className="text-xs font-semibold text-white">
                      Reconnaissance &amp; Credential Harvesting
                    </div>
                    <p className="text-xs text-slate-200 leading-relaxed">
                      {advisory.threatDescription.reconAndHarvesting}
                    </p>
                  </div>
                  <div className="space-y-1">
                    <div className="text-xs font-semibold text-white">
                      Malicious Payload Deployment &amp; Persistence
                    </div>
                    <p className="text-xs text-slate-200 leading-relaxed">
                      {advisory.threatDescription.payloadAndPersistence}
                    </p>
                  </div>
                </div>

                {/* Remediation Steps */}
                <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-4 space-y-2.5">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-emerald-300">
                    Remediation Steps
                  </h3>
                  <ul className="list-disc pl-4 space-y-2 text-xs text-slate-200">
                    {advisory.remediationSteps.map((step, idx) => (
                      <li key={idx}>
                        <strong className="text-white">{step.title}: </strong>
                        {step.detail}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            ) : (
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5">
                  Description
                </h3>
                <p className="text-sm text-slate-200 leading-relaxed">{selected.description}</p>
                {selected.cvssVector && (
                  <div className="mt-2 font-mono text-[11px] text-slate-300 break-all">
                    Vector: {selected.cvssVector}
                  </div>
                )}
              </div>
            )}

            {selected.cpes.length > 0 && (
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5">
                  Affected CPEs ({selected.cpes.length})
                </h3>
                <div className="max-h-32 overflow-y-auto rounded-lg border border-slate-800 bg-[#070b14] p-2.5 space-y-1 font-mono text-[11px] text-slate-300">
                  {selected.cpes.map((c, idx) => (
                    <div key={idx} className="truncate">
                      {c.criteria}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* References section preserved cleanly as links */}
            {(advisory?.references ?? selected.references).length > 0 && (
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5">
                  References
                </h3>
                <div className="space-y-1.5">
                  {(advisory?.references ?? selected.references).slice(0, 12).map((ref, idx) => (
                    <a
                      key={idx}
                      href={ref.url}
                      target="_blank"
                      rel="noreferrer"
                      className="flex items-center gap-1.5 text-xs text-sky-400 hover:underline truncate"
                    >
                      <ExternalLink className="h-3 w-3 shrink-0" />
                      <span className="truncate">{ref.url}</span>
                    </a>
                  ))}
                </div>
              </div>
            )}

            <form
              onSubmit={saveTriage}
              className="rounded-xl border border-slate-800 bg-[#070b14] p-4 space-y-3"
            >
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Analyst Triage
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <select
                  value={triageStatus}
                  disabled={isGuest}
                  onChange={(e) => setTriageStatus(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-[#0b1120] px-3 py-2 text-xs text-white disabled:opacity-60"
                >
                  <option value="new">New</option>
                  <option value="investigating">Investigating</option>
                  <option value="acknowledged">Acknowledged / Patched</option>
                  <option value="false_positive">Not Applicable / FP</option>
                </select>
                <button
                  type="submit"
                  disabled={savingTriage || isGuest}
                  title={isGuest ? "Disabled in Guest Demo mode" : "Save triage status"}
                  className="rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                >
                  {savingTriage ? "Saving..." : "Update Triage Status"}
                </button>
              </div>
              <textarea
                rows={3}
                value={triageNotes}
                disabled={isGuest}
                onChange={(e) => setTriageNotes(e.target.value)}
                placeholder="Add remediation ticket ID, affected hosts, or compensating controls..."
                className="w-full rounded-lg border border-slate-700 bg-[#0b1120] p-2.5 text-xs text-white placeholder-slate-400 focus:border-sky-500 focus:outline-none disabled:opacity-60"
              />
            </form>
          </div>
        </div>
      )}
    </SocShell>
  );
}

export default function CvesPage() {
  return (
    <Suspense fallback={<div className="p-8 text-sm text-slate-300">Loading CVE Monitor...</div>}>
      <CvesContent />
    </Suspense>
  );
}
