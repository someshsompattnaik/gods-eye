"use client";

import { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { motion } from "motion/react";
import { useSession } from "next-auth/react";
import { Download, FileSpreadsheet, Plus, RefreshCw, Search } from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { CopyButton } from "@/components/CopyButton";
import { IocDetailDrawer, type DrawerIocItem } from "@/components/IocDetailDrawer";
import { GlassCard, GodsEye, HudTable, NeonButton, NeonLink } from "@/components/ui";
import { defangIndicator, formatRelativeDate, resolveHashPresentation } from "@/lib/utils";
import { useAutoRefresh } from "@/lib/hooks/use-auto-refresh";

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

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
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
      if (!silent) setLoading(false);
    }
  }, [q, type, source, page]);

  useEffect(() => {
    const id = setTimeout(() => {
      void load();
    }, 0);
    return () => clearTimeout(id);
  }, [load]);

  useAutoRefresh(() => load(true), 60_000);

  async function syncFeedsNow() {
    setSyncing(true);
    setSyncMessage(null);
    try {
      const res = await fetch("/api/cron/sync-feeds", { method: "POST" });
      const json = await res.json();
      if (!res.ok) {
        setSyncMessage(`Sync failed: ${json.error || res.statusText}`);
      } else {
        const abuseNotice = json.result?.skippedAbuseCh
          ? " (Add your abuse.ch Auth-Key in Settings to also sync ThreatFox, URLhaus & MalwareBazaar.)"
          : "";
        setSyncMessage(
          `Synced ${json.result.upserted.toLocaleString()} IOCs.${abuseNotice}`
        );
        await load(true);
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
          <NeonButton
            type="button"
            variant="outline"
            disabled={syncing || isGuest}
            title={isGuest ? "Disabled in Guest Demo mode" : "Sync threat feeds"}
            onClick={syncFeedsNow}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${syncing ? "animate-spin" : ""}`} />
            {syncing ? "Syncing Feeds..." : "Sync Feeds Now"}
          </NeonButton>
          <NeonLink href={excelHref("all")}>
            <FileSpreadsheet className="h-3.5 w-3.5" />
            Export 500 IOCs (.xlsx)
          </NeonLink>
        </div>
      }
    >
      {syncMessage && (
        <div className="hud-glass border-l-2 border-l-cyan-400 px-4 py-2.5 text-xs font-mono text-cyan-200">
          &gt; {syncMessage}
        </div>
      )}

      {/* Feed Status Wall */}
      <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2.5">
        {[
          { key: "threatfox", label: "ThreatFox" },
          { key: "urlhaus", label: "URLhaus" },
          { key: "malwarebazaar", label: "MalwareBazaar" },
          { key: "feodo", label: "Feodo Tracker" },
          { key: "spamhaus_drop", label: "Spamhaus DROP" },
          { key: "openphish", label: "OpenPhish" },
          { key: "phishing_army", label: "Phishing Army" },
        ].map((feed) => {
          const active = source === feed.key;
          return (
            <button
              key={feed.key}
              type="button"
              onClick={() => {
                setPage(1);
                setSource(active ? "all" : feed.key);
              }}
              className={`hud-glass hud-chamfer-sm p-2.5 text-left transition ${
                active
                  ? "border-cyan-400/60 bg-sky-500/20 shadow-[0_0_16px_rgba(30,144,255,0.28)]"
                  : "hover:border-sky-400/45"
              }`}
            >
              <div className="flex items-center justify-between gap-1.5">
                <span className="font-mono text-[11px] font-semibold text-white truncate">
                  {feed.label}
                </span>
                <span className="h-2 w-2 rounded-full bg-[#3DDC97] shadow-[0_0_8px_#3DDC97] shrink-0" />
              </div>
              <div className="mt-1 font-hud text-[10px] uppercase tracking-wider text-cyan-300">
                {active ? "Filtered" : "Feed Online"}
              </div>
            </button>
          );
        })}
      </div>

      {/* Excel Export Center (500 per Section) */}
      <GlassCard className="p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-sm uppercase tracking-wider text-white">
              Excel IOC Export (Up to 500 Entries per Section)
            </h2>
            <p className="text-xs text-slate-300 mt-0.5">
              Download up to 500 entries per core SOC category (IPv4, Domains, Hostnames, Hashes). Malicious URLs &amp; CIDR netblocks are tracked in the table below.
            </p>
          </div>
          <label className="inline-flex items-center gap-2 rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-1.5 text-xs text-slate-200 cursor-pointer hover:border-cyan-400/50">
            <input
              type="checkbox"
              checked={defang}
              onChange={(e) => setDefang(e.target.checked)}
              className="accent-cyan-400"
            />
            Defang Indicators in Table &amp; Exports (`195[.]178[.]110[.]218`)
          </label>
        </div>

        <div className="flex items-center gap-2 overflow-x-auto no-scrollbar pb-1 sm:flex-wrap text-[11px] text-slate-300">
          <span className="shrink-0 font-mono text-cyan-300">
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
              className={`relative shrink-0 hud-chamfer-sm border px-2.5 py-1 font-mono transition-colors ${
                type === pill.key
                  ? "border-cyan-400/60 text-cyan-200"
                  : "border-sky-400/20 bg-[#020611]/75 text-slate-300 hover:border-sky-400/45"
              }`}
            >
              {type === pill.key && (
                <motion.span
                  layoutId="intel-filter-pill"
                  transition={{ type: "spring", stiffness: 360, damping: 30 }}
                  className="absolute inset-0 bg-sky-500/20"
                />
              )}
              <span className="relative z-10">
                {pill.label}: {pill.count.toLocaleString()}
              </span>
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
              accent: "border-emerald-400/40 bg-emerald-500/10 text-emerald-300",
            },
            {
              key: "ipv4" as const,
              title: "IPv4 Sheet",
              sub: "Type, Indicator, Desc, Source",
              count: sectionCounts.ip,
              accent: "border-sky-400/25 bg-[#020611]/80 text-cyan-300",
            },
            {
              key: "domain" as const,
              title: "Domain Sheet",
              sub: "Type, Indicator, Desc, Source",
              count: sectionCounts.domain,
              accent: "border-sky-400/25 bg-[#020611]/80 text-cyan-300",
            },
            {
              key: "hostname" as const,
              title: "Hostname Sheet",
              sub: "Type, Indicator, Desc, Source",
              count: sectionCounts.hostname,
              accent: "border-sky-400/25 bg-[#020611]/80 text-cyan-300",
            },
            {
              key: "hashes" as const,
              title: "Hashes Sheet",
              sub: "MD5, SHA1, SHA256, File, Ref",
              count: sectionCounts.hashes,
              accent: "border-sky-400/25 bg-[#020611]/80 text-cyan-300",
            },
          ].map((card) => (
            <a
              key={card.key}
              href={excelHref(card.key)}
              className={`hud-chamfer-sm flex items-center justify-between border p-3.5 hover:border-cyan-400/60 transition-colors ${card.accent}`}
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
      </GlassCard>

      {/* Add Manual IOC */}
      <GlassCard className="p-3.5 sm:p-4" brackets={false}>
        <form
          onSubmit={addManualIoc}
          className="grid grid-cols-1 sm:flex sm:flex-wrap items-center gap-2.5 sm:gap-3"
        >
          <div className="flex items-center gap-1.5 text-xs font-hud uppercase tracking-wider text-cyan-300">
            <Plus className="h-4 w-4" />
            Add IOC:
          </div>
          <select
            value={newType}
            onChange={(e) =>
              setNewType(
                e.target.value as "ip" | "cidr" | "domain" | "hostname" | "url" | "sha256" | "md5"
              )
            }
            className="w-full sm:w-auto rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-xs text-white focus:border-cyan-400 focus:outline-none"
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
            className="w-full sm:flex-1 sm:min-w-[200px] rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-xs font-mono text-white placeholder-slate-400 focus:border-cyan-400 focus:outline-none"
          />
          <input
            value={newFamily}
            onChange={(e) => setNewFamily(e.target.value)}
            placeholder="Description / Malware (optional)"
            className="w-full sm:w-48 rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-xs text-white placeholder-slate-400 focus:border-cyan-400 focus:outline-none"
          />
          <NeonButton
            type="submit"
            disabled={adding || isGuest}
            title={isGuest ? "Disabled in Guest Demo mode" : "Save IOC"}
          >
            {adding ? "Saving..." : "Save IOC"}
          </NeonButton>
        </form>
      </GlassCard>

      {/* Search & Filter */}
      <GlassCard className="p-3.5 sm:p-4" brackets={false}>
        <div className="grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-2.5 sm:gap-3">
          <div className="relative col-span-2 sm:flex-1 sm:min-w-[200px]">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-cyan-300" />
            <input
              value={q}
              onChange={(e) => {
                setPage(1);
                setQ(e.target.value);
              }}
              placeholder="Filter by IP, domain, hostname, hash, malware family, or tag..."
              className="w-full rounded border border-sky-400/25 bg-[#020611]/85 pl-9 pr-3 py-2 text-xs font-mono text-white placeholder-slate-400 focus:border-cyan-400 focus:outline-none"
            />
          </div>
          <select
            value={type}
            onChange={(e) => {
              setPage(1);
              setType(e.target.value);
            }}
            className="rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-xs text-slate-200 focus:border-cyan-400 focus:outline-none"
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
            className="rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-xs text-slate-200 focus:border-cyan-400 focus:outline-none"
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
      </GlassCard>

      {/* IOC Table */}
      <GlassCard className="overflow-hidden" brackets={false}>
        <div className="flex items-center justify-between border-b border-sky-400/20 px-5 py-3 text-xs text-slate-300">
          <span className="font-mono">
            Active IOCs matching filter: <strong className="text-white">{total.toLocaleString()}</strong>
            <span className="ml-2 text-slate-300/90">(Click any row for details)</span>
          </span>
          <div className="flex items-center gap-2">
            <NeonButton
              type="button"
              variant="ghost"
              disabled={page <= 1}
              onClick={() => setPage((p) => p - 1)}
              className="!px-2.5 !py-1 !text-xs"
            >
              Prev
            </NeonButton>
            <span className="font-mono text-cyan-300">Page {page}</span>
            <NeonButton
              type="button"
              variant="ghost"
              disabled={page * 30 >= total}
              onClick={() => setPage((p) => p + 1)}
              className="!px-2.5 !py-1 !text-xs"
            >
              Next
            </NeonButton>
          </div>
        </div>
        {/* Mobile Card View */}
        <div className="md:hidden divide-y divide-sky-400/15">
          {loading ? (
            <div className="px-4 py-10 flex flex-col items-center gap-3 text-xs font-mono text-cyan-300">
              <GodsEye variant="loader" size={44} />
              <span>INGESTING THREAT FEEDS...</span>
            </div>
          ) : items.length === 0 ? (
            <div className="px-4 py-10 flex flex-col items-center gap-2 text-xs text-slate-300">
              <GodsEye variant="closed" size={48} />
              <span>No active IOCs stored yet. Tap Sync Feeds Now above to pull indicators.</span>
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
                  className="p-4 space-y-2 hover:bg-sky-500/10 active:bg-sky-500/15 cursor-pointer transition"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <span className="rounded border border-sky-400/40 bg-sky-500/15 px-1.5 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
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
                    <span className="font-mono text-xs text-cyan-300 break-all">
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

        <div className="hidden md:block">
          <HudTable
            headers={[
              "Type",
              "Indicator",
              "Description / Malware",
              "Source",
              "Confidence",
              "First Seen",
            ]}
          >
            {loading ? (
              <tr>
                <td colSpan={6} className="px-4 py-12 text-center">
                  <div className="flex flex-col items-center gap-3 text-xs font-mono text-cyan-300">
                    <GodsEye variant="loader" size={44} />
                    <span>INGESTING THREAT FEEDS...</span>
                  </div>
                </td>
              </tr>
            ) : items.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-12 text-center">
                  <div className="flex flex-col items-center gap-2 text-xs text-slate-300">
                    <GodsEye variant="closed" size={48} />
                    <span>No active IOCs stored yet. Click &ldquo;Sync Feeds Now&rdquo; above to pull 500+ IPv4, Domain, Hostname &amp; Hash IOCs.</span>
                  </div>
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
                    className="cursor-pointer"
                  >
                    <td className="px-4 py-2.5 font-mono uppercase text-slate-300">
                      {row.iocType}
                    </td>
                    <td
                      title={displayIndicator}
                      className="px-4 py-2.5 font-mono text-cyan-300 max-w-[340px]"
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
          </HudTable>
        </div>
      </GlassCard>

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
