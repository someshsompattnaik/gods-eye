"use client";

import Link from "next/link";
import { ExternalLink, Search, X } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { defangIndicator, formatRelativeDate, resolveHashPresentation } from "@/lib/utils";

export interface DrawerIocItem {
  id: string;
  iocType: string;
  value: string;
  rawValue?: string | null;
  port?: number | null;
  source: string;
  threatType: string;
  malwareFamily: string | null;
  confidence?: number;
  tags?: string[];
  referenceUrl?: string | null;
  metadata?: {
    md5?: string | null;
    sha1?: string | null;
    sha256?: string | null;
    fileName?: string | null;
    fileType?: string | null;
    description?: string | null;
  };
  firstSeen: string;
  lastSeen?: string | null;
}

export function IocDetailDrawer({
  item,
  defang = true,
  onClose,
  onInspect,
}: {
  item: DrawerIocItem | null;
  defang?: boolean;
  onClose: () => void;
  onInspect?: (value: string) => void;
}) {
  if (!item) return null;

  const isHash =
    item.iocType === "sha256" || item.iocType === "sha1" || item.iocType === "md5";
  const fullIndicator = `${item.value}${item.port ? `:${item.port}` : ""}`;
  const defanged = isHash ? fullIndicator : defangIndicator(fullIndicator);
  const { malwareLabel, fileType } = resolveHashPresentation({
    malwareFamily: item.malwareFamily,
    threatType: item.threatType,
    metadata: item.metadata,
  });

  const md5 = item.metadata?.md5 || (item.iocType === "md5" ? item.value : null);
  const sha1 = item.metadata?.sha1 || (item.iocType === "sha1" ? item.value : null);
  const sha256 = item.metadata?.sha256 || (item.iocType === "sha256" ? item.value : null);

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-stretch sm:justify-end bg-black/75 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full sm:max-w-xl bg-[#070d1c] border-t sm:border-t-0 sm:border-l border-slate-800 rounded-t-2xl sm:rounded-none max-h-[90dvh] sm:max-h-full sm:h-full overflow-y-auto p-4 sm:p-6 pb-8 space-y-4 sm:space-y-5"
      >
        <div className="sm:hidden mx-auto h-1.5 w-12 rounded-full bg-slate-700" />
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="min-w-0 space-y-1">
            <div className="flex items-center gap-2">
              <span className="rounded border border-sky-500/40 bg-sky-500/15 px-2 py-0.5 font-mono text-[11px] uppercase text-sky-300">
                {item.iocType}
              </span>
              <span className="rounded border border-slate-700 bg-[#04070f] px-2 py-0.5 font-mono text-[11px] text-slate-200">
                {item.source}
              </span>
              {typeof item.confidence === "number" && (
                <span className="rounded border border-slate-700 bg-[#04070f] px-2 py-0.5 font-mono text-[11px] text-slate-200">
                  {item.confidence}% confidence
                </span>
              )}
            </div>
            <h2 className="text-base font-bold font-mono text-white break-all">
              {defang ? defanged : fullIndicator}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close detail panel"
            className="rounded-lg border border-slate-800 p-1.5 text-slate-300 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Indicator / Hash Copy Block */}
        <div className="rounded-xl border border-slate-800 bg-[#04070f] p-4 space-y-3 text-xs">
          {!isHash ? (
            <>
              <div className="space-y-1">
                <div className="text-[11px] uppercase tracking-wider text-slate-300">
                  Defanged Indicator
                </div>
                <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#070d1c] px-3 py-2 font-mono text-sky-300 break-all">
                  <span>{defanged}</span>
                  <CopyButton value={defanged} label="Copy" />
                </div>
              </div>
              <div className="space-y-1">
                <div className="text-[11px] uppercase tracking-wider text-slate-300">
                  Live / Raw Indicator
                </div>
                <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#070d1c] px-3 py-2 font-mono text-slate-200 break-all">
                  <span>{fullIndicator}</span>
                  <CopyButton value={fullIndicator} label="Copy" />
                </div>
              </div>
              {item.rawValue && item.rawValue !== fullIndicator && (
                <div className="space-y-1">
                  <div className="text-[11px] uppercase tracking-wider text-slate-300">
                    Original Feed Context
                  </div>
                  <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#070d1c] px-3 py-2 font-mono text-slate-300 break-all">
                    <span>{defang ? defangIndicator(item.rawValue) : item.rawValue}</span>
                    <CopyButton value={item.rawValue} label="Copy Raw" />
                  </div>
                </div>
              )}
            </>
          ) : (
            <div className="space-y-2.5">
              {[
                { label: "SHA256", val: sha256 },
                { label: "SHA1", val: sha1 },
                { label: "MD5", val: md5 },
              ].map((h) =>
                h.val ? (
                  <div key={h.label} className="space-y-1">
                    <div className="text-[11px] uppercase tracking-wider text-slate-300">
                      {h.label}
                    </div>
                    <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#070d1c] px-3 py-2 font-mono text-[11px] text-sky-300 break-all">
                      <span>{h.val}</span>
                      <CopyButton value={h.val} label="Copy" />
                    </div>
                  </div>
                ) : null
              )}
            </div>
          )}
        </div>

        {/* Metadata Grid */}
        <div className="rounded-xl border border-slate-800 bg-[#04070f] p-4 space-y-2 text-xs">
          <div className="flex justify-between gap-4 border-b border-slate-800/80 pb-2">
            <span className="text-slate-300">
              {isHash ? "Malware Family / Description" : "Description / Malware"}
            </span>
            <span className="font-medium text-white text-right">
              {isHash
                ? malwareLabel
                : item.metadata?.description || item.malwareFamily || item.threatType}
            </span>
          </div>
          {isHash && (
            <>
              <div className="flex justify-between gap-4 border-b border-slate-800/80 pb-2">
                <span className="text-slate-300">File Type</span>
                <span className="font-mono uppercase text-amber-300">{fileType}</span>
              </div>
              <div className="flex justify-between gap-4 border-b border-slate-800/80 pb-2">
                <span className="text-slate-300">File Name</span>
                <span className="font-mono text-slate-200 text-right break-all">
                  {item.metadata?.fileName || "—"}
                </span>
              </div>
            </>
          )}
          <div className="flex justify-between gap-4 border-b border-slate-800/80 pb-2">
            <span className="text-slate-300">Threat Type</span>
            <span className="font-mono text-slate-200">{item.threatType}</span>
          </div>
          <div className="flex justify-between gap-4 border-b border-slate-800/80 pb-2">
            <span className="text-slate-300">First Seen</span>
            <span className="font-mono text-slate-200">
              {formatRelativeDate(item.firstSeen)} ({item.firstSeen.slice(0, 10)})
            </span>
          </div>
          {item.lastSeen && (
            <div className="flex justify-between gap-4 border-b border-slate-800/80 pb-2">
              <span className="text-slate-300">Last Seen</span>
              <span className="font-mono text-slate-200">
                {formatRelativeDate(item.lastSeen)} ({item.lastSeen.slice(0, 10)})
              </span>
            </div>
          )}
          {item.tags && item.tags.length > 0 && (
            <div className="pt-1 flex flex-wrap gap-1.5">
              {item.tags.map((tag) => (
                <span
                  key={tag}
                  className="rounded border border-slate-700 bg-[#070d1c] px-2 py-0.5 font-mono text-[11px] text-slate-200"
                >
                  #{tag}
                </span>
              ))}
            </div>
          )}
        </div>

        {/* Actions */}
        <div className="flex flex-wrap items-center gap-2.5">
          {item.iocType === "ip" && (
            <Link
              href={`/triage?ip=${encodeURIComponent(item.value)}`}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400"
            >
              <Search className="h-3.5 w-3.5" />
              Inspect in IP Triage
            </Link>
          )}
          {onInspect &&
            (item.iocType === "domain" || item.iocType === "hostname" || isHash) && (
              <button
                type="button"
                onClick={() => {
                  onInspect(item.value);
                  onClose();
                }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400"
              >
                <Search className="h-3.5 w-3.5" />
                Run Live Lookup
              </button>
            )}
          {item.referenceUrl && (
            <a
              href={item.referenceUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#04070f] px-3.5 py-2 text-xs font-medium text-sky-300 hover:border-sky-500"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              Open Source Reference
            </a>
          )}
        </div>
      </div>
    </div>
  );
}
