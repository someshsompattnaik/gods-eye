"use client";

import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Database, HardDrive, RefreshCw, XCircle } from "lucide-react";
import { SocShell } from "@/components/SocShell";

interface DbStatusResponse {
  ok: boolean;
  mode: "neon_postgres" | "local_dev_fallback";
  connected: boolean;
  error?: string;
  tables: Array<{
    name: string;
    purpose: string;
    scope: string;
    rows: number | null;
  }>;
}

export default function DatabasePage() {
  const [status, setStatus] = useState<DbStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/database/status", { cache: "no-store" });
      if (res.ok || res.status === 500) {
        setStatus(await res.json());
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const id = setTimeout(() => {
      void load();
    }, 0);
    return () => clearTimeout(id);
  }, [load]);

  return (
    <SocShell
      title="Database & Data Storage"
      subtitle="PostgreSQL schema inspector, live row counts, and storage architecture"
      actions={
        <button
          type="button"
          onClick={load}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Test Connection
        </button>
      }
    >
      {/* Connection Card */}
      <div className="rounded-xl border border-slate-800 bg-[#080e1c] p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <HardDrive className="h-5 w-5 text-sky-400 mt-0.5 shrink-0" />
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-semibold text-white">
                {status?.connected
                  ? "Connected to Neon Serverless PostgreSQL"
                  : "Local Dev Fallback Active (.godseye-dev.json)"}
              </h2>
              {status?.connected ? (
                <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 border border-emerald-500/30 px-2.5 py-0.5 text-[11px] text-emerald-300">
                  <CheckCircle2 className="h-3 w-3" /> Online
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/15 border border-amber-500/30 px-2.5 py-0.5 text-[11px] text-amber-300">
                  <XCircle className="h-3 w-3" /> Postgres Not Connected
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400 max-w-2xl leading-relaxed">
              {status?.connected
                ? "All user accounts, encrypted API keys, password reset tokens, CVEs, watchlists, IOC feeds, and IP triage logs are stored persistently in PostgreSQL."
                : "Accounts, password resets, and encrypted API keys currently save in .godseye-dev.json locally. Add your Neon PostgreSQL DATABASE_URL in .env.local (or Vercel) and push the schema to store all CVE, IOC, and account tables in Postgres."}
            </p>
            {status?.error && (
              <p className="text-xs text-rose-300 font-mono">{status.error}</p>
            )}
          </div>
        </div>
      </div>

      {/* Tables Breakdown */}
      <div className="rounded-xl border border-slate-800 bg-[#080e1c] overflow-hidden">
        <div className="flex items-center gap-2 border-b border-slate-800 px-5 py-3.5">
          <Database className="h-4 w-4 text-sky-400" />
          <h2 className="text-sm font-semibold text-white">
            PostgreSQL Tables &amp; Live Row Counts
          </h2>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/70 text-slate-400 uppercase tracking-wider text-[11px]">
              <tr>
                <th className="px-4 py-3">Table</th>
                <th className="px-4 py-3">Scope</th>
                <th className="px-4 py-3">Stored Data</th>
                <th className="px-4 py-3 text-right">Rows</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {(status?.tables ?? []).map((t) => (
                <tr key={t.name} className="hover:bg-slate-800/35">
                  <td className="px-4 py-3 font-mono font-semibold text-sky-300">{t.name}</td>
                  <td className="px-4 py-3">
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                      {t.scope}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-slate-300">{t.purpose}</td>
                  <td className="px-4 py-3 text-right font-mono text-white">
                    {t.rows !== null ? t.rows.toLocaleString() : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Neon Setup Instructions */}
      <div className="rounded-xl border border-slate-800 bg-[#080e1c] p-5 space-y-3">
        <h3 className="text-sm font-semibold text-white">
          Connect Neon PostgreSQL (Free Tier — Works Locally &amp; on Vercel)
        </h3>
        <ol className="list-decimal list-inside space-y-1.5 text-xs text-slate-300 leading-relaxed">
          <li>
            Create a free PostgreSQL database at <span className="font-mono text-sky-300">neon.tech</span> and copy the pooled connection string.
          </li>
          <li>
            Paste it into <code className="font-mono bg-black/40 px-1.5 py-0.5 rounded">DATABASE_URL</code> in <code className="font-mono bg-black/40 px-1.5 py-0.5 rounded">.env.local</code> (and in Vercel Environment Variables).
          </li>
          <li>
            Create all 10 tables in one command:
            <pre className="mt-1.5 rounded-lg border border-slate-800 bg-[#04070f] p-3 font-mono text-[11px] text-sky-300 overflow-x-auto">
npx drizzle-kit push{"\n"}npx tsx scripts/seed-cves.ts --days=14
            </pre>
          </li>
        </ol>
      </div>
    </SocShell>
  );
}
