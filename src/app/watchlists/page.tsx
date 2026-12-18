"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Bell, Plus, Trash2 } from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { GlassCard, GodsEye, NeonButton } from "@/components/ui";
import { KevBadge, PriorityPill, SeverityBadge } from "@/components/Badges";
import { useAutoRefresh } from "@/lib/hooks/use-auto-refresh";

interface WatchlistRule {
  id: string;
  name: string;
  matchType: string;
  pattern: string;
  minCvss: number;
  kevOnly: boolean;
  notifyEmail: boolean;
  enabled: boolean;
}

interface WatchlistAlert {
  id: string;
  cveId: string;
  status: string;
  severity: string;
  priorityScore: number;
  isKev: boolean;
  description: string;
  createdAt: string;
}

export default function WatchlistsPage() {
  const [rules, setRules] = useState<WatchlistRule[]>([]);
  const [alerts, setAlerts] = useState<WatchlistAlert[]>([]);
  const [name, setName] = useState("");
  const [matchType, setMatchType] = useState<"vendor" | "product" | "cpe" | "keyword">("keyword");
  const [pattern, setPattern] = useState("");
  const [minCvss, setMinCvss] = useState("7.0");
  const [kevOnly, setKevOnly] = useState(false);
  const [notifyEmail, setNotifyEmail] = useState(true);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    const res = await fetch("/api/watchlists", { cache: "no-store" });
    if (res.ok) {
      const json = await res.json();
      setRules(json.rules ?? []);
      setAlerts(json.alerts ?? []);
    }
  }, []);

  useEffect(() => {
    const id = setTimeout(() => {
      void load();
    }, 0);
    return () => clearTimeout(id);
  }, [load]);

  useAutoRefresh(load, 60_000);

  async function createRule(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    try {
      const res = await fetch("/api/watchlists", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name,
          matchType,
          pattern,
          minCvss: Number.parseFloat(minCvss) || 7.0,
          kevOnly,
          notifyEmail,
        }),
      });
      if (res.ok) {
        setName("");
        setPattern("");
        await load();
      }
    } finally {
      setSaving(false);
    }
  }

  async function toggleRule(rule: WatchlistRule) {
    await fetch("/api/watchlists", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: rule.id, enabled: !rule.enabled }),
    });
    await load();
  }

  async function deleteRule(id: string) {
    await fetch(`/api/watchlists?id=${encodeURIComponent(id)}`, { method: "DELETE" });
    await load();
  }

  async function updateAlertStatus(alertId: string, alertStatus: string) {
    await fetch("/api/watchlists", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: alertId, alertId, alertStatus }),
    });
    await load();
  }

  return (
    <SocShell
      title="Asset & Vendor Watchlists"
      subtitle="Automatically match daily NVD CVEs against your stack and email alerts via Resend"
    >
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Rule Builder */}
        <GlassCard className="p-5 h-fit">
          <form onSubmit={createRule} className="space-y-4">
            <div className="flex items-center gap-2 font-display text-xs uppercase tracking-[0.14em] text-white">
              <Plus className="h-4 w-4 text-cyan-300" />
              New Watchlist Rule
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">Rule Name</label>
              <input
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Edge VPNs & Firewalls"
                className="w-full rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-sm text-white focus:border-cyan-400 focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-300 mb-1">Match Type</label>
                <select
                  value={matchType}
                  onChange={(e) =>
                    setMatchType(e.target.value as "vendor" | "product" | "cpe" | "keyword")
                  }
                  className="w-full rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-xs text-white focus:border-cyan-400 focus:outline-none"
                >
                  <option value="keyword">Keyword</option>
                  <option value="vendor">Vendor</option>
                  <option value="product">Product</option>
                  <option value="cpe">CPE String</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Min CVSS</label>
                <input
                  type="number"
                  step="0.1"
                  min="0"
                  max="10"
                  value={minCvss}
                  onChange={(e) => setMinCvss(e.target.value)}
                  className="w-full rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-xs text-white font-mono focus:border-cyan-400 focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">Pattern</label>
              <input
                required
                value={pattern}
                onChange={(e) => setPattern(e.target.value)}
                placeholder="e.g. fortinet, ivanti, nginx, openssl"
                className="w-full rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-sm text-white font-mono focus:border-cyan-400 focus:outline-none"
              />
            </div>

            <div className="flex items-center gap-4 text-xs text-slate-300">
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={kevOnly}
                  onChange={(e) => setKevOnly(e.target.checked)}
                  className="accent-red-500"
                />
                KEV Only
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={notifyEmail}
                  onChange={(e) => setNotifyEmail(e.target.checked)}
                  className="accent-cyan-400"
                />
                Email Alert
              </label>
            </div>

            <NeonButton type="submit" disabled={saving} className="w-full justify-center">
              {saving ? "Adding..." : "Create Watchlist Rule"}
            </NeonButton>
          </form>
        </GlassCard>

        {/* Active Rules + Alerts */}
        <div className="lg:col-span-2 space-y-6">
          <GlassCard className="p-5 space-y-3">
            <h2 className="font-display text-xs uppercase tracking-[0.14em] text-white">
              Active Rules ({rules.length})
            </h2>
            {rules.length === 0 ? (
              <div className="flex flex-col items-center gap-2 py-4 text-xs text-slate-300 text-center">
                <GodsEye variant="closed" size={40} />
                <span>
                  No watchlist rules configured yet. Add vendors or products you run (e.g. &ldquo;paloalto&rdquo;, &ldquo;nextjs&rdquo;, &ldquo;postgresql&rdquo;).
                </span>
              </div>
            ) : (
              <div className="space-y-2">
                {rules.map((r) => (
                  <div
                    key={r.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded border border-sky-400/20 bg-[#020611]/80 px-4 py-3"
                  >
                    <div>
                      <div className="text-sm font-medium text-white">{r.name}</div>
                      <div className="text-xs font-mono text-slate-300">
                        {r.matchType}: &ldquo;{r.pattern}&rdquo; · CVSS &ge; {r.minCvss}
                        {r.kevOnly ? " · KEV only" : ""}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => toggleRule(r)}
                        className={`rounded px-2.5 py-1 text-xs font-medium ${
                          r.enabled
                            ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/35"
                            : "bg-[#020611] text-slate-300 border border-sky-400/20"
                        }`}
                      >
                        {r.enabled ? "Enabled" : "Paused"}
                      </button>
                      <button
                        type="button"
                        onClick={() => deleteRule(r.id)}
                        className="rounded border border-sky-400/20 p-1.5 text-slate-300 hover:border-rose-500/60 hover:text-rose-400 transition"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </GlassCard>

          <GlassCard className="p-5 space-y-3">
            <div className="flex items-center gap-2 font-display text-xs uppercase tracking-[0.14em] text-white">
              <Bell className="h-4 w-4 text-amber-400" />
              Triggered Watchlist Alerts ({alerts.length})
            </div>
            {alerts.length === 0 ? (
              <div className="flex flex-col items-center gap-2 py-4 text-xs text-slate-300">
                <GodsEye variant="closed" size={40} />
                <span>No watchlist alerts triggered yet.</span>
              </div>
            ) : (
              <div className="space-y-2">
                {alerts.map((a) => (
                  <div
                    key={a.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded border border-sky-400/20 bg-[#020611]/80 p-3"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <Link
                          href={`/cves?q=${encodeURIComponent(a.cveId)}`}
                          className="font-mono text-xs font-bold text-cyan-300 hover:underline"
                        >
                          {a.cveId}
                        </Link>
                        <SeverityBadge severity={a.severity} />
                        {a.isKev && <KevBadge />}
                        <PriorityPill score={a.priorityScore} />
                      </div>
                      <p className="mt-1 text-xs text-slate-300 truncate">{a.description}</p>
                    </div>
                    <select
                      value={a.status}
                      onChange={(e) => updateAlertStatus(a.id, e.target.value)}
                      className="rounded border border-sky-400/25 bg-[#020611]/85 px-2.5 py-1 text-xs text-slate-200 focus:border-cyan-400 focus:outline-none"
                    >
                      <option value="new">New</option>
                      <option value="triaged">Triaged</option>
                      <option value="acknowledged">Acknowledged</option>
                      <option value="false_positive">False Positive</option>
                    </select>
                  </div>
                ))}
              </div>
            )}
          </GlassCard>
        </div>
      </div>
    </SocShell>
  );
}
