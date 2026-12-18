"use client";

import { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { useSession } from "next-auth/react";
import { Download, FileSpreadsheet, Plus, RefreshCw, Search } from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { CopyButton } from "@/components/CopyButton";
import { IocDetailDrawer, type DrawerIocItem } from "@/components/IocDetailDrawer";
import { defangIndicator, formatRelativeDate, resolveHashPresentation } from "@/lib/utils";

interface IocRow extends DrawerIocItem {
  id: string;
}

function ThreatIntelContent() {
  const searchParams = useSearchParams();
  const { data: session } = useSession();
  const isGuest =
    (session?.user as { role?: string } | undefined)?.role === "guest" ||
    session?.user?.id === "guest-demo";
  const [q, setQ] = useState(searchParams.get("q") || "");
  const [type, setType] = useState(searchParams.get("type") || "all");
  const [source, setSource] = useState(searchParams.get("source") || "all");
  const [items, setItems] = useState<IocRow[]>([]);
  const [total, setTotal] = useState(0);
  const [sectionCounts, setSectionCounts] = useState({
    ip: 0,
    domain: 0,
    hostname: 0,
    hashes: 0,
    url: 0,
    cidr: 0,
    totalActive: 0,
  });
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [syncMessage, setSyncMessage] = useState<string | null>(null);
  const [defang, setDefang] = useState(true);
  const [selectedRow, setSelectedRow] = useState<IocRow | null>(null);

  const [newType, setNewType] = useState<
    "ip" | "cidr" | "domain" | "hostname" | "url" | "sha256" | "md5"
  >("ip");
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
        if (json.sectionCounts) setSectionCounts(json.sectionCounts);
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

  async function syncFeedsNow() {
    setSyncing(true);
    setSyncMessage(null);
    try {
      const res = await fetch("/api/cron/sync-feeds", { method: "POST" });
      const json = await res.json();
      if (!res.ok) {
        setSyncMessage(`Sync failed: ${json.error || res.statusText}`);
      } else {
        setSyncMessage(
          `Synced ${json.result.upserted.toLocaleString()} IOCs across ThreatFox, URLhaus, MalwareBazaar, Feodo, Spamhaus DROP, Blocklist.de, CINSscore, OpenPhish & Phishing Army.`
        );
        await load();
      }
    } finally {
      setSyncing(false);
    }
  }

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

  const excelHref = (section: "all" | "ipv4" | "domain" | "hostname" | "hashes") =>
    `/api/feeds/export-excel?section=${section}&limit=500&defang=${String(defang)}`;

  return (
    <SocShell
      title="Threat Intelligence Aggregator"
      subtitle="500-Entry Excel Workbooks (.xlsx) & Multi-Feed IOCs (IPv4, Domain, Hostname, Hashes)"
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={syncing || isGuest}
            title={isGuest ? "Disabled in Guest Demo mode" : "Sync threat feeds"}
            onClick={syncFeedsNow}
            className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-medium text-sky-300 hover:bg-sky-500/25 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${syncing ? "animate-spin" : ""}`} />
            {syncing ? "Syncing Feeds..." : "Sync Feeds Now"}
          </button>
          <a
            href={excelHref("all")}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
          >
            <FileSpreadsheet className="h-3.5 w-3.5" />
            Download All 4 Sheets (.xlsx)
          </a>
        </div>
      }
    >
      {syncMessage && (
        <div className="rounded-xl border border-sky-500/40 bg-sky-500/10 px-4 py-2.5 text-xs text-sky-200">
          {syncMessage}
        </div>
      )}

      {/* Excel Export Center (500 per Section) */}
      <div className="rounded-xl border border-slate-800 bg-[#080e1c] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">
              Excel IOC Export (Up to 500 Entries per Section)
            </h2>
            <p className="text-xs text-slate-300">
              Download up to 500 entries per core SOC category (IPv4, Domains, Hostnames, Hashes). Malicious URLs &amp; CIDR netblocks are tracked in the table below.
            </p>
          </div>
          <label className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#04070f] px-3 py-1.5 text-xs text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={defang}
              onChange={(e) => setDefang(e.target.checked)}
              className="accent-sky-500"
            />
            Defang Indicators in Table &amp; Exports (`195[.]178[.]110[.]218`)
          </label>
        </div>

        <div className="flex items-center gap-2 overflow-x-auto no-scrollbar pb-1 sm:flex-wrap text-[11px] text-slate-300">
          <span className="shrink-0 text-slate-300">
            Active ({sectionCounts.totalActive.toLocaleString()}):
          </span>
          {[
            { label: "All", key: "all", count: sectionCounts.totalActive },
            { label: "IPv4", key: "ip", count: sectionCounts.ip },
            { label: "Domains", key: "domain", count: sectionCounts.domain },
            { label: "Hostnames", key: "hostname", count: sectionCounts.hostname },
            { label: "Hashes", key: "hashes", count: sectionCounts.hashes },
            { label: "URLs", key: "url", count: sectionCounts.url },
            { label: "CIDRs", key: "cidr", count: sectionCounts.cidr },
          ].map((pill) => (
            <button
              key={pill.key}
              type="button"
              onClick={() => {
                setPage(1);
                setType(pill.key);
              }}
              className={`shrink-0 rounded-md border px-2.5 py-1 font-mono transition-colors ${
                type === pill.key
                  ? "border-sky-500/60 bg-sky-500/20 text-sky-300"
                  : "border-slate-800 bg-[#04070f] text-slate-300 hover:border-slate-700"
              }`}
            >
              {pill.label}: {pill.count.toLocaleString()}
            </button>
          ))}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          {[
            {
              key: "all" as const,
              title: "All 4 Sections",
              sub: "4 Sheets · 500 each",
              count: sectionCounts.ip + sectionCounts.domain + sectionCounts.hostname + sectionCounts.hashes,
              accent: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
            },
            {
              key: "ipv4" as const,
              title: "IPv4 Sheet",
              sub: "Type, Indicator, Desc, Source",
              count: sectionCounts.ip,
              accent: "border-slate-700 bg-[#04070f] text-sky-300",
            },
            {
              key: "domain" as const,
              title: "Domain Sheet",
              sub: "Type, Indicator, Desc, Source",
              count: sectionCounts.domain,
              accent: "border-slate-700 bg-[#04070f] text-sky-300",
            },
            {
              key: "hostname" as const,
              title: "Hostname Sheet",
              sub: "Type, Indicator, Desc, Source",
              count: sectionCounts.hostname,
              accent: "border-slate-700 bg-[#04070f] text-sky-300",
            },
            {
              key: "hashes" as const,
              title: "Hashes Sheet",
              sub: "MD5, SHA1, SHA256, File, Ref",
              count: sectionCounts.hashes,
              accent: "border-slate-700 bg-[#04070f] text-sky-300",
            },
          ].map((card) => (
            <a
              key={card.key}
              href={excelHref(card.key)}
              className={`flex items-center justify-between rounded-xl border p-3.5 hover:border-sky-500/60 transition-colors ${card.accent}`}
            >
              <div className="min-w-0">
                <div className="text-xs font-semibold text-white">{card.title}</div>
                <div className="text-[11px] text-slate-300 truncate">{card.sub}</div>
                <div className="mt-1 font-mono text-[11px] text-slate-300">
                  {Math.min(500, card.count)} / 500 ready ({card.count.toLocaleString()} stored)
                </div>
              </div>
              <Download className="h-4 w-4 shrink-0" />
            </a>
          ))}
        </div>
      </div>

      {/* Add Manual IOC */}
      <form
        onSubmit={addManualIoc}
        className="grid grid-cols-1 sm:flex sm:flex-wrap items-center gap-2.5 sm:gap-3 rounded-xl border border-slate-800 bg-[#080e1c] p-3.5 sm:p-4"
      >
        <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300">
          <Plus className="h-4 w-4 text-sky-400" />
          Add IOC:
        </div>
        <select
          value={newType}
          onChange={(e) =>
            setNewType(
              e.target.value as "ip" | "cidr" | "domain" | "hostname" | "url" | "sha256" | "md5"
            )
          }
          className="w-full sm:w-auto rounded-lg border border-slate-700 bg-[#04070f] px-3 py-2 text-xs text-white"
        >
          <option value="ip">IPv4 / IPv6</option>
          <option value="domain">Domain</option>
          <option value="hostname">Hostname</option>
          <option value="sha256">SHA256</option>
          <option value="md5">MD5</option>
          <option value="cidr">CIDR</option>
          <option value="url">URL</option>
        </select>
        <input
          required
          value={newValue}
          onChange={(e) => setNewValue(e.target.value)}
          placeholder="Value (e.g. 45.155.205.1, login.evil.com, or SHA256)"
          className="w-full sm:flex-1 sm:min-w-[200px] rounded-lg border border-slate-700 bg-[#04070f] px-3 py-2 text-xs font-mono text-white"
        />
        <input
          value={newFamily}
          onChange={(e) => setNewFamily(e.target.value)}
          placeholder="Description / Malware (optional)"
          className="w-full sm:w-48 rounded-lg border border-slate-700 bg-[#04070f] px-3 py-2 text-xs text-white"
        />
        <button
          type="submit"
          disabled={adding || isGuest}
          title={isGuest ? "Disabled in Guest Demo mode" : "Save IOC"}
          className="w-full sm:w-auto rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
        >
          {adding ? "Saving..." : "Save IOC"}
        </button>
      </form>

      {/* Search & Filter */}
      <div className="grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-2.5 sm:gap-3 rounded-xl border border-slate-800 bg-[#080e1c] p-3.5 sm:p-4">
        <div className="relative col-span-2 sm:flex-1 sm:min-w-[200px]">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-300" />
          <input
            value={q}
            onChange={(e) => {
              setPage(1);
              setQ(e.target.value);
            }}
            placeholder="Filter by IP, domain, hostname, hash, malware family, or tag..."
            className="w-full rounded-lg border border-slate-700 bg-[#04070f] pl-9 pr-3 py-2 text-xs text-white"
          />
        </div>
        <select
          value={type}
          onChange={(e) => {
            setPage(1);
            setType(e.target.value);
          }}
          className="rounded-lg border border-slate-700 bg-[#04070f] px-3 py-2 text-xs text-slate-200"
        >
          <option value="all">All Types</option>
          <option value="ip">IPv4</option>
          <option value="domain">Domain</option>
          <option value="hostname">Hostname</option>
          <option value="hashes">Hashes (MD5 / SHA1 / SHA256)</option>
          <option value="cidr">CIDR</option>
          <option value="url">URL</option>
        </select>
        <select
          value={source}
          onChange={(e) => {
            setPage(1);
            setSource(e.target.value);
          }}
          className="rounded-lg border border-slate-700 bg-[#04070f] px-3 py-2 text-xs text-slate-200"
        >
          <option value="all">All Sources</option>
          <option value="threatfox">ThreatFox</option>
          <option value="urlhaus">URLhaus</option>
          <option value="malwarebazaar">MalwareBazaar</option>
          <option value="feodo">Feodo Tracker</option>
          <option value="spamhaus_drop">Spamhaus DROP</option>
          <option value="blocklist_de">Blocklist.de SSH</option>
          <option value="cinsscore">CINSscore</option>
          <option value="openphish">OpenPhish</option>
          <option value="phishing_army">Phishing Army</option>
          <option value="manual">Manual</option>
        </select>
      </div>

      {/* IOC Table */}
      <div className="rounded-xl border border-slate-800 bg-[#080e1c] overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3 text-xs text-slate-300">
          <span>
            Active IOCs matching filter: <strong className="text-white">{total.toLocaleString()}</strong>
            <span className="ml-2 text-slate-300/90">(Click any row for details)</span>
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
        {/* Mobile Card View */}
        <div className="md:hidden divide-y divide-slate-800/80">
          {loading ? (
            <div className="px-4 py-10 text-center text-xs text-slate-300">
              Loading Threat Intel...
            </div>
          ) : items.length === 0 ? (
            <div className="px-4 py-10 text-center text-xs text-slate-300">
              No active IOCs stored yet. Tap Sync Feeds Now above to pull indicators.
            </div>
          ) : (
            items.map((row) => {
              const isHash =
                row.iocType === "sha256" || row.iocType === "sha1" || row.iocType === "md5";
              const fullIndicator = `${row.value}${row.port ? `:${row.port}` : ""}`;
              const displayIndicator =
                defang && !isHash ? defangIndicator(fullIndicator) : fullIndicator;
              const hashPres = isHash
                ? resolveHashPresentation({
                    malwareFamily: row.malwareFamily,
                    threatType: row.threatType,
                    metadata: row.metadata,
                  })
                : null;
              return (
                <div
                  key={row.id}
                  onClick={() => setSelectedRow(row)}
                  className="p-4 space-y-2 hover:bg-slate-800/40 active:bg-slate-800/60 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <span className="rounded border border-sky-500/40 bg-sky-500/15 px-1.5 py-0.5 font-mono text-[10px] uppercase text-sky-300">
                        {row.iocType}
                      </span>
                      <span className="font-mono text-[11px] text-slate-200">{row.source}</span>
                    </div>
                    <div className="flex items-center gap-2 text-[11px] text-slate-300">
                      <span className="font-mono text-slate-100">{row.confidence}%</span>
                      <span>{formatRelativeDate(row.firstSeen)}</span>
                    </div>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs text-sky-300 break-all">
                      {displayIndicator}
                    </span>
                    <CopyButton value={displayIndicator} title="Copy indicator" />
                  </div>
                  <p className="text-xs text-slate-200 truncate">
                    {hashPres
                      ? `${hashPres.malwareLabel}${
                          hashPres.fileType !== "—" ? ` [${hashPres.fileType}]` : ""
                        }`
                      : row.metadata?.description || row.malwareFamily || row.threatType}
                  </p>
                </div>
              );
            })
          )}
        </div>

        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/70 text-slate-300 uppercase text-[11px]">
              <tr>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Indicator</th>
                <th className="px-4 py-3">Description / Malware</th>
                <th className="px-4 py-3">Source</th>
                <th className="px-4 py-3">Confidence</th>
                <th className="px-4 py-3">First Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {loading ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-slate-300">
                    Loading Threat Intel...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-slate-300">
                    No active IOCs stored yet. Click &ldquo;Sync Feeds Now&rdquo; above to pull 500+ IPv4, Domain, Hostname &amp; Hash IOCs.
                  </td>
                </tr>
              ) : (
                items.map((row) => {
                  const isHash =
                    row.iocType === "sha256" || row.iocType === "sha1" || row.iocType === "md5";
                  const fullIndicator = `${row.value}${row.port ? `:${row.port}` : ""}`;
                  const displayIndicator =
                    defang && !isHash ? defangIndicator(fullIndicator) : fullIndicator;
                  const hashPres = isHash
                    ? resolveHashPresentation({
                        malwareFamily: row.malwareFamily,
                        threatType: row.threatType,
                        metadata: row.metadata,
                      })
                    : null;
                  return (
                    <tr
                      key={row.id}
                      onClick={() => setSelectedRow(row)}
                      className="cursor-pointer hover:bg-slate-800/50 transition-colors"
                    >
                      <td className="px-4 py-2.5 font-mono uppercase text-slate-300">
                        {row.iocType}
                      </td>
                      <td
                        title={displayIndicator}
                        className="px-4 py-2.5 font-mono text-sky-300 max-w-[340px]"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="truncate">{displayIndicator}</span>
                          <CopyButton value={displayIndicator} title="Copy indicator" />
                        </div>
                      </td>
                      <td className="px-4 py-2.5 text-slate-100 max-w-[260px] truncate">
                        {hashPres
                          ? `${hashPres.malwareLabel}${
                              hashPres.fileType !== "—" ? ` [${hashPres.fileType}]` : ""
                            }`
                          : row.metadata?.description || row.malwareFamily || row.threatType}
                        {row.metadata?.fileName ? ` · ${row.metadata.fileName}` : ""}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-200">{row.source}</td>
                      <td className="px-4 py-2.5 font-mono text-slate-100">{row.confidence}%</td>
                      <td className="px-4 py-2.5 text-slate-300">
                        {formatRelativeDate(row.firstSeen)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      <IocDetailDrawer
        item={selectedRow}
        defang={defang}
        onClose={() => setSelectedRow(null)}
      />
    </SocShell>
  );
}

export default function ThreatIntelPage() {
  return (
    <Suspense
      fallback={
        <SocShell title="Threat Feeds">
          <div className="h-64 animate-pulse rounded-xl border border-slate-800 bg-slate-900/60" />
        </SocShell>
      }
    >
      <ThreatIntelContent />
    </Suspense>
  );
}
