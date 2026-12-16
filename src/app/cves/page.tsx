"use client";

import { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { ExternalLink, Filter, Search, X } from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { KevBadge, PriorityPill, SeverityBadge } from "@/components/Badges";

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

  const [q, setQ] = useState(initialQ);
  const [severity, setSeverity] = useState("ALL");
  const [kevOnly, setKevOnly] = useState(false);
  const [minEpss, setMinEpss] = useState("0");
  const [sort, setSort] = useState("priority");
  const [items, setItems] = useState<CveRow[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<CveRow | null>(null);
  const [triageStatus, setTriageStatus] = useState("new");
  const [triageNotes, setTriageNotes] = useState("");
  const [savingTriage, setSavingTriage] = useState(false);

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
        }
      }
    } finally {
      setLoading(false);
    }
  }, [q, severity, kevOnly, minEpss, sort, page, initialQ]);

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
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-[#0b1120] p-4">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
          <input
            type="text"
            value={q}
            onChange={(e) => {
              setPage(1);
              setQ(e.target.value);
            }}
            placeholder="Search CVE ID, vendor, product, or description..."
            className="w-full rounded-lg border border-slate-700 bg-[#070b14] pl-9 pr-3 py-2 text-sm text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div className="flex items-center gap-2">
          <Filter className="h-4 w-4 text-slate-400" />
          <select
            value={severity}
            onChange={(e) => {
              setPage(1);
              setSeverity(e.target.value);
            }}
            className="rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-slate-200"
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
          className="rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-slate-200"
        >
          <option value="0">Any EPSS</option>
          <option value="0.1">EPSS &ge; 10%</option>
          <option value="0.5">EPSS &ge; 50%</option>
          <option value="0.8">EPSS &ge; 80%</option>
        </select>

        <select
          value={sort}
          onChange={(e) => setSort(e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-slate-200"
        >
          <option value="priority">Sort: Composite Priority</option>
          <option value="published">Sort: Newest Published</option>
          <option value="cvss">Sort: Highest CVSS</option>
        </select>

        <label className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-slate-200 cursor-pointer">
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
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3 text-xs text-slate-400">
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

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/70 text-slate-400 uppercase tracking-wider text-[11px]">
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
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-500">
                    Loading CVEs...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-500">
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
                        <div className="text-[10px] text-slate-500 font-normal">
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

      {/* Slide-over CVE Drawer */}
      {selected && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/70">
          <div className="w-full max-w-2xl bg-[#0a101d] border-l border-slate-800 h-full overflow-y-auto p-6 space-y-5">
            <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
              <div>
                <div className="flex items-center gap-2 flex-wrap">
                  <h2 className="text-xl font-bold font-mono text-white">{selected.cveId}</h2>
                  <SeverityBadge severity={selected.severity} />
                  {selected.isKev && <KevBadge ransomware={selected.kevRansomware} />}
                  <PriorityPill score={selected.priorityScore} />
                </div>
                <p className="mt-1 text-xs text-slate-400">
                  Published {selected.publishedAt.slice(0, 10)} · Modified{" "}
                  {selected.lastModifiedAt.slice(0, 10)}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="rounded-lg border border-slate-700 p-1.5 text-slate-400 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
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
                {selected.kevNotes && <p className="text-red-200/80">{selected.kevNotes}</p>}
              </div>
            )}

            <div className="grid grid-cols-3 gap-3">
              <div className="rounded-lg border border-slate-800 bg-[#070b14] p-3">
                <div className="text-[11px] text-slate-400">CVSS Score</div>
                <div className="text-lg font-bold font-mono text-white">
                  {(selected.cvssV4Score ?? selected.cvssV3Score)?.toFixed(1) ?? "—"}
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#070b14] p-3">
                <div className="text-[11px] text-slate-400">EPSS Probability</div>
                <div className="text-lg font-bold font-mono text-sky-300">
                  {selected.epssScore !== null ? `${(selected.epssScore * 100).toFixed(2)}%` : "—"}
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#070b14] p-3">
                <div className="text-[11px] text-slate-400">EPSS Percentile</div>
                <div className="text-lg font-bold font-mono text-slate-200">
                  {selected.epssPercentile !== null
                    ? `${(selected.epssPercentile * 100).toFixed(1)}th`
                    : "—"}
                </div>
              </div>
            </div>

            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                Description
              </h3>
              <p className="text-sm text-slate-200 leading-relaxed">{selected.description}</p>
              {selected.cvssVector && (
                <div className="mt-2 font-mono text-[11px] text-slate-400 break-all">
                  Vector: {selected.cvssVector}
                </div>
              )}
            </div>

            {selected.cpes.length > 0 && (
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                  Affected CPEs ({selected.cpes.length})
                </h3>
                <div className="max-h-36 overflow-y-auto rounded-lg border border-slate-800 bg-[#070b14] p-2.5 space-y-1 font-mono text-[11px] text-slate-300">
                  {selected.cpes.map((c, idx) => (
                    <div key={idx} className="truncate">
                      {c.criteria}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {selected.references.length > 0 && (
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                  References
                </h3>
                <div className="space-y-1.5">
                  {selected.references.slice(0, 6).map((ref, idx) => (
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
                  onChange={(e) => setTriageStatus(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-[#0b1120] px-3 py-2 text-xs text-white"
                >
                  <option value="new">New</option>
                  <option value="investigating">Investigating</option>
                  <option value="acknowledged">Acknowledged / Patched</option>
                  <option value="false_positive">Not Applicable / FP</option>
                </select>
                <button
                  type="submit"
                  disabled={savingTriage}
                  className="rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                >
                  {savingTriage ? "Saving..." : "Update Triage Status"}
                </button>
              </div>
              <textarea
                rows={3}
                value={triageNotes}
                onChange={(e) => setTriageNotes(e.target.value)}
                placeholder="Add remediation ticket ID, affected hosts, or compensating controls..."
                className="w-full rounded-lg border border-slate-700 bg-[#0b1120] p-2.5 text-xs text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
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
    <Suspense fallback={<div className="p-8 text-sm text-slate-400">Loading CVE Monitor...</div>}>
      <CvesContent />
    </Suspense>
  );
}
