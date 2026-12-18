"use client";

import Link from "next/link";
import { ExternalLink, Search } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { Drawer, NeonButton } from "@/components/ui";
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
  const isHash = item
    ? item.iocType === "sha256" || item.iocType === "sha1" || item.iocType === "md5"
    : false;
  const fullIndicator = item ? `${item.value}${item.port ? `:${item.port}` : ""}` : "";
  const defanged = isHash ? fullIndicator : defangIndicator(fullIndicator);
  const { malwareLabel, fileType } = resolveHashPresentation({
    malwareFamily: item?.malwareFamily,
    threatType: item?.threatType,
    metadata: item?.metadata,
  });

  const md5 = item?.metadata?.md5 || (item?.iocType === "md5" ? item.value : null);
  const sha1 = item?.metadata?.sha1 || (item?.iocType === "sha1" ? item.value : null);
  const sha256 = item?.metadata?.sha256 || (item?.iocType === "sha256" ? item.value : null);

  return (
    <Drawer
      open={Boolean(item)}
      onClose={onClose}
      maxWidthClass="max-w-xl"
      title={
        <span className="font-mono text-base font-bold text-white break-all">
          {defang ? defanged : fullIndicator}
        </span>
      }
      subtitle={
        item ? (
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded border border-sky-400/40 bg-sky-500/15 px-2 py-0.5 font-mono text-[11px] uppercase text-cyan-300">
              {item.iocType}
            </span>
            <span className="rounded border border-sky-400/25 bg-[#020611]/75 px-2 py-0.5 font-mono text-[11px] text-slate-200">
              {item.source}
            </span>
            {typeof item.confidence === "number" && (
              <span className="rounded border border-sky-400/25 bg-[#020611]/75 px-2 py-0.5 font-mono text-[11px] text-slate-200">
                {item.confidence}% confidence
              </span>
            )}
          </div>
        ) : undefined
      }
    >
      {item && (
        <div className="space-y-4">
          {/* Indicator / Hash Copy Block */}
          <div className="hud-glass p-4 space-y-3 text-xs">
            {!isHash ? (
              <>
                <div className="space-y-1">
                  <div className="text-[11px] uppercase tracking-wider text-cyan-300">
                    Defanged Indicator
                  </div>
                  <div className="flex items-center justify-between gap-2 rounded border border-sky-400/25 bg-[#020611]/80 px-3 py-2 font-mono text-cyan-300 break-all">
                    <span>{defanged}</span>
                    <CopyButton value={defanged} label="Copy" />
                  </div>
                </div>
                <div className="space-y-1">
                  <div className="text-[11px] uppercase tracking-wider text-slate-300">
                    Live / Raw Indicator
                  </div>
                  <div className="flex items-center justify-between gap-2 rounded border border-sky-400/20 bg-[#020611]/80 px-3 py-2 font-mono text-slate-200 break-all">
                    <span>{fullIndicator}</span>
                    <CopyButton value={fullIndicator} label="Copy" />
                  </div>
                </div>
                {item.rawValue && item.rawValue !== fullIndicator && (
                  <div className="space-y-1">
                    <div className="text-[11px] uppercase tracking-wider text-slate-300">
                      Original Feed Context
                    </div>
                    <div className="flex items-center justify-between gap-2 rounded border border-sky-400/20 bg-[#020611]/80 px-3 py-2 font-mono text-slate-300 break-all">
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
                      <div className="text-[11px] uppercase tracking-wider text-cyan-300">
                        {h.label}
                      </div>
                      <div className="flex items-center justify-between gap-2 rounded border border-sky-400/25 bg-[#020611]/80 px-3 py-2 font-mono text-[11px] text-cyan-300 break-all">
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
          <div className="hud-glass p-4 space-y-2 text-xs">
            <div className="flex justify-between gap-4 border-b border-sky-400/15 pb-2">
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
                <div className="flex justify-between gap-4 border-b border-sky-400/15 pb-2">
                  <span className="text-slate-300">File Type</span>
                  <span className="font-mono uppercase text-amber-300">{fileType}</span>
                </div>
                <div className="flex justify-between gap-4 border-b border-sky-400/15 pb-2">
                  <span className="text-slate-300">File Name</span>
                  <span className="font-mono text-slate-200 text-right break-all">
                    {item.metadata?.fileName || "—"}
                  </span>
                </div>
              </>
            )}
            <div className="flex justify-between gap-4 border-b border-sky-400/15 pb-2">
              <span className="text-slate-300">Threat Type</span>
              <span className="font-mono text-slate-200">{item.threatType}</span>
            </div>
            <div className="flex justify-between gap-4 border-b border-sky-400/15 pb-2">
              <span className="text-slate-300">First Seen</span>
              <span className="font-mono text-slate-200">
                {formatRelativeDate(item.firstSeen)} ({item.firstSeen.slice(0, 10)})
              </span>
            </div>
            {item.lastSeen && (
              <div className="flex justify-between gap-4 border-b border-sky-400/15 pb-2">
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
                    className="rounded border border-sky-400/25 bg-[#020611]/75 px-2 py-0.5 font-mono text-[11px] text-slate-200"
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
                onClick={onClose}
                className="hud-chamfer-sm inline-flex items-center gap-1.5 bg-gradient-to-r from-[#1E90FF] to-[#0B3A8F] px-3.5 py-2 text-xs font-semibold text-white shadow-[0_0_20px_rgba(30,144,255,0.4)] hover:brightness-110"
              >
                <Search className="h-3.5 w-3.5" />
                Inspect in IP Triage
              </Link>
            )}
            {onInspect &&
              (item.iocType === "domain" || item.iocType === "hostname" || isHash) && (
                <NeonButton
                  type="button"
                  onClick={() => {
                    onInspect(item.value);
                    onClose();
                  }}
                >
                  <Search className="h-3.5 w-3.5" />
                  Run Live Lookup
                </NeonButton>
              )}
            {item.referenceUrl && (
              <a
                href={item.referenceUrl}
                target="_blank"
                rel="noreferrer"
                className="hud-chamfer-sm inline-flex items-center gap-1.5 border border-sky-400/35 bg-[#020611]/75 px-3.5 py-2 text-xs font-medium text-cyan-300 hover:border-cyan-300"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                Open Source Reference
              </a>
            )}
          </div>
        </div>
      )}
    </Drawer>
  );
}
