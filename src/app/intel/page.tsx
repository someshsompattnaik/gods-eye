"use client";

import { useCallback, useEffect, useState } from "react";
import { Download, Plus, Search } from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { formatRelativeDate } from "@/lib/utils";

interface IocRow {
  id: string;
  iocType: string;
  value: string;
  port: number | null;
  source: string;
  threatType: string;
  malwareFamily: string | null;
  confidence: number;
  tags: string[];
  firstSeen: string;
}

export default function ThreatIntelPage() {
  const [q, setQ] = useState("");
  const [type, setType] = useState("all");
  const [source, setSource] = useState("all");
  const [items, setItems] = useState<IocRow[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);

  const [newType, setNewType] = useState<"ip" | "cidr" | "domain" | "url" | "sha256">("ip");
  const [newValue, setNewValue] = useState("");
  const [newFamily, setNewFamily] = useState("");
  const [adding, setAdding] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({
        q,
        type,
        source,
        page: String(page),
      });
      const res = await fetch(`/api/intel?${params.toString()}`, { cache: "no-store" });
      if (res.ok) {
        const json = await res.json();
        setItems(json.items ?? []);
        setTotal(json.total ?? 0);
      }
    } finally {
      setLoading(false);
    }
  }, [q, type, source, page]);

  useEffect(() => {
    const id = setTimeout(() => {
      void load();
    }, 0);
    return () => clearTimeout(id);
  }, [load]);

  async function addManualIoc(e: React.FormEvent) {
    e.preventDefault();
    setAdding(true);
    try {
      const res = await fetch("/api/intel", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          iocType: newType,
          value: newValue,
          malwareFamily: newFamily || undefined,
          confidence: 95,
        }),
      });
      if (res.ok) {
        setNewValue("");
        setNewFamily("");
        await load();
      }
    } finally {
      setAdding(false);
    }
  }

  return (
    <SocShell
      title="Threat Intelligence Aggregator"
      subtitle="Unified IOC feeds from abuse.ch ThreatFox, URLhaus, Feodo Tracker, and Spamhaus DROP"
      actions={
        <div className="flex items-center gap-2">
          <a
            href="/api/feeds/export?type=ip&format=txt"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
          >
            <Download className="h-3.5 w-3.5" />
            IP Blocklist (.txt)
          </a>
          <a
            href="/api/feeds/export?type=all&format=csv"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
          >
            <Download className="h-3.5 w-3.5" />
            All IOCs (.csv)
          </a>
        </div>
      }
    >
      {/* Add Manual IOC */}
      <form
        onSubmit={addManualIoc}
        className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-[#0b1120] p-4"
      >
        <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300">
          <Plus className="h-4 w-4 text-sky-400" />
          Add IOC:
        </div>
        <select
          value={newType}
          onChange={(e) =>
            setNewType(e.target.value as "ip" | "cidr" | "domain" | "url" | "sha256")
          }
          className="rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-white"
        >
          <option value="ip">IP</option>
          <option value="cidr">CIDR</option>
          <option value="domain">Domain</option>
          <option value="url">URL</option>
          <option value="sha256">SHA256</option>
        </select>
        <input
          required
          value={newValue}
          onChange={(e) => setNewValue(e.target.value)}
          placeholder="Value (e.g. 45.155.205.1 or 192.0.2.0/24)"
          className="flex-1 min-w-[200px] rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs font-mono text-white"
        />
        <input
          value={newFamily}
          onChange={(e) => setNewFamily(e.target.value)}
          placeholder="Tag / Malware (optional)"
          className="w-44 rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-white"
        />
        <button
          type="submit"
          disabled={adding}
          className="rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
        >
          {adding ? "Saving..." : "Save IOC"}
        </button>
      </form>

      {/* Search & Filter */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-[#0b1120] p-4">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
          <input
            value={q}
            onChange={(e) => {
              setPage(1);
              setQ(e.target.value);
            }}
            placeholder="Filter by IP, domain, URL, malware family, or tag..."
            className="w-full rounded-lg border border-slate-700 bg-[#070b14] pl-9 pr-3 py-2 text-xs text-white"
          />
        </div>
        <select
          value={type}
          onChange={(e) => {
            setPage(1);
            setType(e.target.value);
          }}
          className="rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-slate-200"
        >
          <option value="all">All Types</option>
          <option value="ip">IP</option>
          <option value="cidr">CIDR</option>
          <option value="domain">Domain</option>
          <option value="url">URL</option>
          <option value="sha256">SHA256</option>
        </select>
        <select
          value={source}
          onChange={(e) => {
            setPage(1);
            setSource(e.target.value);
          }}
          className="rounded-lg border border-slate-700 bg-[#070b14] px-3 py-2 text-xs text-slate-200"
        >
          <option value="all">All Sources</option>
          <option value="threatfox">ThreatFox</option>
          <option value="urlhaus">URLhaus</option>
          <option value="feodo">Feodo Tracker</option>
          <option value="spamhaus_drop">Spamhaus DROP</option>
          <option value="manual">Manual</option>
        </select>
      </div>

      {/* IOC Table */}
      <div className="rounded-xl border border-slate-800 bg-[#0b1120] overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3 text-xs text-slate-400">
          <span>
            Active IOCs: <strong className="text-white">{total}</strong>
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
              disabled={page * 30 >= total}
              onClick={() => setPage((p) => p + 1)}
              className="rounded border border-slate-700 px-2.5 py-1 disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/70 text-slate-400 uppercase text-[11px]">
              <tr>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Indicator</th>
                <th className="px-4 py-3">Source</th>
                <th className="px-4 py-3">Malware / Threat</th>
                <th className="px-4 py-3">Confidence</th>
                <th className="px-4 py-3">First Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {loading ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-slate-500">
                    Loading Threat Intel...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-slate-500">
                    No active IOCs stored yet. Run &ldquo;Sync Feeds&rdquo; from the Briefing page.
                  </td>
                </tr>
              ) : (
                items.map((row) => (
                  <tr key={row.id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-2.5 font-mono uppercase text-slate-400">
                      {row.iocType}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-sky-300 max-w-[320px] truncate">
                      {row.value}
                      {row.port ? `:${row.port}` : ""}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">{row.source}</td>
                    <td className="px-4 py-2.5 text-slate-200">
                      {row.malwareFamily || row.threatType}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-200">{row.confidence}%</td>
                    <td className="px-4 py-2.5 text-slate-400">
                      {formatRelativeDate(row.firstSeen)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </SocShell>
  );
}
