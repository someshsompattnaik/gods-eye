"use client";

import { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { useSession } from "next-auth/react";
import { Download, ExternalLink, RefreshCw, Search } from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { CopyButton } from "@/components/CopyButton";
import { IocDetailDrawer, type DrawerIocItem } from "@/components/IocDetailDrawer";
import { defangIndicator, formatRelativeDate, resolveHashPresentation } from "@/lib/utils";

export type IocSectionKind = "domain" | "hostname" | "hashes";

type IocRow = DrawerIocItem;

const SECTION_META: Record<
  IocSectionKind,
  {
    title: string;
    subtitle: string;
    apiType: string;
    excelSection: "domain" | "hostname" | "hashes";
    lookupPlaceholder: string;
    lookupLabel: string;
  }
> = {
  domain: {
    title: "Domains",
    subtitle: "Malicious root domains, live DNS/VirusTotal lookup & 500-entry Excel export",
    apiType: "domain",
    excelSection: "domain",
    lookupPlaceholder: "Inspect any domain (e.g. evil-domain.com or ndzeywcp[.]info)",
    lookupLabel: "Inspect Domain",
  },
  hostname: {
    title: "Hostnames",
    subtitle: "Malicious subdomains & FQDNs, live DNS resolution & 500-entry Excel export",
    apiType: "hostname",
    excelSection: "hostname",
    lookupPlaceholder: "Inspect any hostname (e.g. login.example.com)",
    lookupLabel: "Inspect Hostname",
  },
  hashes: {
    title: "File Hashes",
    subtitle: "Malware MD5, SHA1 & SHA256 hashes, MalwareBazaar/VirusTotal lookup & 500-entry Excel export",
    apiType: "hashes",
    excelSection: "hashes",
    lookupPlaceholder: "Inspect MD5 (32), SHA1 (40), or SHA256 (64) hash",
    lookupLabel: "Inspect Hash",
  },
};

function IocSectionInner({ section }: { section: IocSectionKind }) {
  const searchParams = useSearchParams();
  const meta = SECTION_META[section];
  const { data: session } = useSession();
  const isGuest =
    (session?.user as { role?: string } | undefined)?.role === "guest" ||
    session?.user?.id === "guest-demo";

  const [q, setQ] = useState(searchParams.get("q") || "");
  const [source, setSource] = useState(searchParams.get("source") || "all");
  const [items, setItems] = useState<IocRow[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [defang, setDefang] = useState(true);
  const [selectedRow, setSelectedRow] = useState<IocRow | null>(null);

  const [lookupInput, setLookupInput] = useState("");
  const [lookupLoading, setLookupLoading] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [lookupResult, setLookupResult] = useState<Record<string, unknown> | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({
        q,
        type: meta.apiType,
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
  }, [q, meta.apiType, source, page]);

  useEffect(() => {
    const id = setTimeout(() => {
      void load();
    }, 0);
    return () => clearTimeout(id);
  }, [load]);

  async function syncNow() {
    setSyncing(true);
    try {
      await fetch("/api/cron/sync-feeds", { method: "POST" });
      await load();
    } finally {
      setSyncing(false);
    }
  }

  async function runLookupForValue(val: string) {
    if (!val.trim()) return;
    setLookupInput(val);
    setLookupError(null);
    setLookupResult(null);
    setLookupLoading(true);
    try {
      const res = await fetch("/api/triage/ioc", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind: section, value: val.trim() }),
      });
      const json = await res.json();
      if (!res.ok) {
        setLookupError(json.error || "Lookup failed");
      } else {
        setLookupResult(json);
      }
    } finally {
      setLookupLoading(false);
    }
  }

  async function onLookup(e: React.FormEvent) {
    e.preventDefault();
    await runLookupForValue(lookupInput);
  }

  const excelHref = `/api/feeds/export-excel?section=${meta.excelSection}&limit=500&defang=${String(
    defang
  )}`;

  const vtData = lookupResult?.virusTotal as
    | { stats?: Record<string, number>; meaningfulName?: string; error?: string }
    | null
    | undefined;
  const dnsData = lookupResult?.dns as
    | { a?: string[]; aaaa?: string[]; mx?: string[]; ns?: string[]; txt?: string[] }
    | undefined;
  const mbData = lookupResult?.malwareBazaar as Record<string, unknown> | null | undefined;
  const localHits = (lookupResult?.localHits as IocRow[] | undefined) ?? [];
  const pslData = lookupResult?.psl as
    | {
        classification?: string | null;
        rootDomain?: string | null;
        isSharedHostingRoot?: boolean;
        isSharedHostingSubdomain?: boolean;
      }
    | undefined;

  return (
    <SocShell
      title={meta.title}
      subtitle={meta.subtitle}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          {section !== "hashes" && (
            <label className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#080e1c] px-2.5 py-1.5 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={defang}
                onChange={(e) => setDefang(e.target.checked)}
                className="accent-sky-500"
              />
              Defang
            </label>
          )}
          <button
            type="button"
            disabled={syncing || isGuest}
            title={isGuest ? "Disabled in Guest Demo mode" : "Sync threat feeds"}
            onClick={syncNow}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${syncing ? "animate-spin" : ""}`} />
            Sync Feeds
          </button>
          <a
            href={excelHref}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400"
          >
            <Download className="h-3.5 w-3.5" />
            Download 500 (.xlsx)
          </a>
        </div>
      }
    >
      {/* Live Lookup */}
      <div className="rounded-xl border border-slate-800 bg-[#080e1c] p-4 space-y-3">
        <form onSubmit={onLookup} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-300" />
            <input
              value={lookupInput}
              onChange={(e) => setLookupInput(e.target.value)}
              placeholder={meta.lookupPlaceholder}
              className="w-full rounded-lg border border-slate-700 bg-[#04070f] pl-9 pr-3 py-2 text-xs font-mono text-white placeholder-slate-400 focus:border-sky-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={lookupLoading}
            className="rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
          >
            {lookupLoading ? "Checking..." : meta.lookupLabel}
          </button>
        </form>

        {lookupError && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {lookupError}
          </div>
        )}

        {lookupResult && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1 text-xs">
            <div className="rounded-lg border border-slate-800 bg-[#04070f] p-3 space-y-1.5">
              <div className="font-semibold text-sky-300 font-mono">
                {String(lookupResult.value)}
              </div>
              {pslData?.rootDomain && (
                <div className="text-[11px] text-slate-300">
                  Root Domain: <span className="font-mono text-white">{pslData.rootDomain}</span>
                  {pslData.classification ? ` · Classified as ${pslData.classification}` : ""}
                  {(pslData.isSharedHostingSubdomain || pslData.isSharedHostingRoot) && (
                    <span className="ml-2 inline-block rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-300">
                      Shared hosting — block FQDN/URL only, never root domain
                    </span>
                  )}
                </div>
              )}
              <div>
                Local Threat DB Matches:{" "}
                <strong className={localHits.length > 0 ? "text-rose-400" : "text-emerald-400"}>
                  {localHits.length}
                </strong>
              </div>
              {dnsData && (
                <div className="space-y-1 font-mono text-[11px] text-slate-300">
                  <div>A: {dnsData.a?.join(", ") || "—"}</div>
                  <div>AAAA: {dnsData.aaaa?.join(", ") || "—"}</div>
                  <div>MX: {dnsData.mx?.slice(0, 3).join(", ") || "—"}</div>
                  <div>NS: {dnsData.ns?.slice(0, 3).join(", ") || "—"}</div>
                </div>
              )}
              {mbData && (
                <div className="space-y-1 font-mono text-[11px] text-slate-300">
                  <div>MalwareBazaar: {String(mbData.signature || mbData.file_type || "Matched")}</div>
                  <div>File: {String(mbData.file_name || "—")}</div>
                </div>
              )}
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#04070f] p-3 space-y-1.5">
              <div className="font-semibold text-slate-200">VirusTotal v3</div>
              {!vtData ? (
                <div className="text-slate-300">
                  Add your VirusTotal key in API Keys &amp; Settings to enrich live lookups.
                </div>
              ) : vtData.error ? (
                <div className="text-slate-300">{vtData.error}</div>
              ) : vtData.stats ? (
                <div className="font-mono text-slate-300">
                  Malicious: <strong className="text-rose-400">{vtData.stats.malicious ?? 0}</strong> ·
                  Suspicious: <strong className="text-amber-300">{vtData.stats.suspicious ?? 0}</strong> ·
                  Harmless: {vtData.stats.harmless ?? 0}
                </div>
              ) : (
                <div className="text-slate-300">No analysis data returned.</div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Filter Bar */}
      <div className="grid grid-cols-1 sm:flex sm:flex-wrap items-center gap-2.5 sm:gap-3 rounded-xl border border-slate-800 bg-[#080e1c] p-3.5 sm:p-4">
        <div className="relative flex-1 sm:min-w-[200px]">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-300" />
          <input
            value={q}
            onChange={(e) => {
              setPage(1);
              setQ(e.target.value);
            }}
            placeholder={`Search stored ${meta.title.toLowerCase()}...`}
            className="w-full rounded-lg border border-slate-700 bg-[#04070f] pl-9 pr-3 py-2 text-xs text-white"
          />
        </div>
        <select
          value={source}
          onChange={(e) => {
            setPage(1);
            setSource(e.target.value);
          }}
          className="w-full sm:w-auto rounded-lg border border-slate-700 bg-[#04070f] px-3 py-2 text-xs text-slate-200"
        >
          <option value="all">All Sources</option>
          <option value="threatfox">ThreatFox</option>
          <option value="urlhaus">URLhaus</option>
          <option value="malwarebazaar">MalwareBazaar</option>
          <option value="openphish">OpenPhish</option>
          <option value="phishing_army">Phishing Army</option>
          <option value="manual">Manual</option>
        </select>
      </div>

      {/* Data Table */}
      <div className="rounded-xl border border-slate-800 bg-[#080e1c] overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3 text-xs text-slate-300">
          <span>
            Stored {meta.title}: <strong className="text-white">{total.toLocaleString()}</strong>{" "}
            <span className="text-slate-300">(Excel exports up to 500 rows · Click row for details)</span>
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
              Loading {meta.title.toLowerCase()}...
            </div>
          ) : items.length === 0 ? (
            <div className="px-4 py-10 text-center text-xs text-slate-300">
              No {meta.title.toLowerCase()} stored yet. Tap Sync Feeds above.
            </div>
          ) : section === "hashes" ? (
            items.map((r) => {
              const md5 = r.metadata?.md5 || (r.iocType === "md5" ? r.value : null);
              const sha256 = r.metadata?.sha256 || (r.iocType === "sha256" ? r.value : null);
              const primaryHash = sha256 || md5 || r.value;
              const { malwareLabel, fileType } = resolveHashPresentation({
                malwareFamily: r.malwareFamily,
                threatType: r.threatType,
                metadata: r.metadata,
              });
              return (
                <div
                  key={r.id}
                  onClick={() => setSelectedRow(r)}
                  className="p-4 space-y-2 hover:bg-slate-800/40 active:bg-slate-800/60 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-white truncate">
                      {malwareLabel}
                    </span>
                    <span className="rounded border border-slate-700 bg-[#04070f] px-1.5 py-0.5 font-mono text-[10px] uppercase text-amber-300 shrink-0">
                      {fileType}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] text-sky-300 truncate">
                      {primaryHash}
                    </span>
                    <CopyButton value={primaryHash} title="Copy hash" />
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-slate-300">
                    <span className="truncate max-w-[190px]">{r.metadata?.fileName || r.source}</span>
                    <span>{formatRelativeDate(r.firstSeen)}</span>
                  </div>
                </div>
              );
            })
          ) : (
            items.map((r) => {
              const displayVal = defang ? defangIndicator(r.value) : r.value;
              return (
                <div
                  key={r.id}
                  onClick={() => setSelectedRow(r)}
                  className="p-4 space-y-2 hover:bg-slate-800/40 active:bg-slate-800/60 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <span className="font-mono text-slate-300">
                      {section === "domain" ? "Domain" : "Hostname"} · {r.source}
                    </span>
                    <span className="text-slate-300">{formatRelativeDate(r.firstSeen)}</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs text-sky-300 break-all">{displayVal}</span>
                    <CopyButton value={displayVal} title="Copy indicator" />
                  </div>
                  <p className="text-xs text-slate-200 truncate">
                    {r.metadata?.description || r.malwareFamily || r.threatType}
                  </p>
                </div>
              );
            })
          )}
        </div>

        <div className="hidden md:block overflow-x-auto">
          {section === "hashes" ? (
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-900/70 text-slate-300 uppercase text-[11px]">
                <tr>
                  <th className="px-4 py-3">Malware / Description</th>
                  <th className="px-4 py-3">File Type</th>
                  <th className="px-4 py-3">MD5</th>
                  <th className="px-4 py-3">SHA1</th>
                  <th className="px-4 py-3">SHA256</th>
                  <th className="px-4 py-3">File Name</th>
                  <th className="px-4 py-3">Ref</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {loading ? (
                  <tr>
                    <td colSpan={7} className="px-4 py-10 text-center text-slate-300">
                      Loading hashes...
                    </td>
                  </tr>
                ) : items.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-4 py-10 text-center text-slate-300">
                      No hashes stored yet. Click &ldquo;Sync Feeds&rdquo; above (requires your abuse.ch Auth-Key in Settings for MalwareBazaar).
                    </td>
                  </tr>
                ) : (
                  items.map((r) => {
                    const md5 = r.metadata?.md5 || (r.iocType === "md5" ? r.value : null);
                    const sha1 = r.metadata?.sha1 || (r.iocType === "sha1" ? r.value : null);
                    const sha256 = r.metadata?.sha256 || (r.iocType === "sha256" ? r.value : null);
                    const { malwareLabel, fileType } = resolveHashPresentation({
                      malwareFamily: r.malwareFamily,
                      threatType: r.threatType,
                      metadata: r.metadata,
                    });
                    return (
                      <tr
                        key={r.id}
                        onClick={() => setSelectedRow(r)}
                        className="cursor-pointer hover:bg-slate-800/50 transition-colors"
                      >
                        <td className="px-4 py-2.5 text-slate-100 font-medium max-w-[200px] truncate">
                          {malwareLabel}
                        </td>
                        <td className="px-4 py-2.5">
                          <span className="rounded border border-slate-700 bg-[#04070f] px-1.5 py-0.5 font-mono text-[11px] uppercase text-amber-300">
                            {fileType}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-slate-200 max-w-[150px]">
                          {md5 ? (
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span className="truncate">{md5}</span>
                              <CopyButton value={md5} title="Copy MD5" />
                            </div>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-slate-200 max-w-[160px]">
                          {sha1 ? (
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span className="truncate">{sha1}</span>
                              <CopyButton value={sha1} title="Copy SHA1" />
                            </div>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-sky-300 max-w-[230px]">
                          {sha256 ? (
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span className="truncate">{sha256}</span>
                              <CopyButton value={sha256} title="Copy SHA256" />
                            </div>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-slate-200 max-w-[150px] truncate">
                          {r.metadata?.fileName || "—"}
                        </td>
                        <td className="px-4 py-2.5" onClick={(e) => e.stopPropagation()}>
                          {r.referenceUrl ? (
                            <a
                              href={r.referenceUrl}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 text-sky-400 hover:underline"
                            >
                              Link <ExternalLink className="h-3 w-3" />
                            </a>
                          ) : (
                            "—"
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-900/70 text-slate-300 uppercase text-[11px]">
                <tr>
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Indicator</th>
                  <th className="px-4 py-3">Description</th>
                  <th className="px-4 py-3">Source</th>
                  <th className="px-4 py-3">First Seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {loading ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-10 text-center text-slate-300">
                      Loading {meta.title.toLowerCase()}...
                    </td>
                  </tr>
                ) : items.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-10 text-center text-slate-300">
                      No {meta.title.toLowerCase()} stored yet. Click &ldquo;Sync Feeds&rdquo; above.
                    </td>
                  </tr>
                ) : (
                  items.map((r) => {
                    const displayVal = defang ? defangIndicator(r.value) : r.value;
                    return (
                      <tr
                        key={r.id}
                        onClick={() => setSelectedRow(r)}
                        className="cursor-pointer hover:bg-slate-800/50 transition-colors"
                      >
                        <td className="px-4 py-2.5 font-mono text-slate-300">
                          {section === "domain" ? "Domain" : "Hostname"}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-sky-300 max-w-[360px]">
                          <div className="flex items-center gap-2 min-w-0">
                            <span className="truncate">{displayVal}</span>
                            <CopyButton value={displayVal} title="Copy indicator" />
                          </div>
                        </td>
                        <td className="px-4 py-2.5 text-slate-100 max-w-[260px] truncate">
                          {r.metadata?.description || r.malwareFamily || r.threatType}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-200">{r.source}</td>
                        <td className="px-4 py-2.5 text-slate-300">
                          {formatRelativeDate(r.firstSeen)}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <IocDetailDrawer
        item={selectedRow}
        defang={defang}
        onClose={() => setSelectedRow(null)}
        onInspect={runLookupForValue}
      />
    </SocShell>
  );
}

export function IocSectionView({ section }: { section: IocSectionKind }) {
  return (
    <Suspense
      fallback={
        <SocShell title={SECTION_META[section].title}>
          <div className="h-64 animate-pulse rounded-xl border border-slate-800 bg-slate-900/60" />
        </SocShell>
      }
    >
      <IocSectionInner section={section} />
    </Suspense>
  );
}
