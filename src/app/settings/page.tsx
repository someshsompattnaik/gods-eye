"use client";

import { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  Database,
  KeyRound,
  Lock,
  Mail,
  RefreshCw,
  Save,
  Trash2,
  XCircle,
} from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { GlassCard, NeonButton } from "@/components/ui";
import { formatRelativeDate } from "@/lib/utils";

type ProviderId =
  | "nvd"
  | "abuseipdb"
  | "abusech"
  | "virustotal"
  | "greynoise"
  | "shodan"
  | "otx"
  | "ipinfo"
  | "resend";

interface KeySummary {
  provider: ProviderId;
  configured: boolean;
  source: "user" | "env" | "none";
  hint: string | null;
  updatedAt: string | null;
}

interface SettingsData {
  dbConfigured: boolean;
  services: Record<string, boolean>;
  quotas: Array<{
    provider: string;
    label: string;
    window: string;
    used: number;
    limit: number;
    remaining: number;
  }>;
  recentRuns: Array<{
    id: string;
    jobName: string;
    status: string;
    recordsUpserted: number;
    startedAt: string;
    errorSummary: string | null;
  }>;
}

const PROVIDER_META: Array<{
  id: ProviderId;
  name: string;
  tier: string;
  portalUrl: string;
  placeholder: string;
}> = [
  {
    id: "nvd",
    name: "NVD API 2.0",
    tier: "Core · CVE Sync (50 req/30s)",
    portalUrl: "https://nvd.nist.gov/developers/request-an-api-key",
    placeholder: "Paste your NVD API UUID key",
  },
  {
    id: "abuseipdb",
    name: "AbuseIPDB",
    tier: "Core · IP Triage (1,000/day)",
    portalUrl: "https://www.abuseipdb.com/account/api",
    placeholder: "Paste your AbuseIPDB v2 key",
  },
  {
    id: "abusech",
    name: "abuse.ch Auth-Key",
    tier: "Core · ThreatFox & URLhaus",
    portalUrl: "https://auth.abuse.ch/",
    placeholder: "Paste your abuse.ch Auth-Key",
  },
  {
    id: "virustotal",
    name: "VirusTotal v3",
    tier: "Core · IP / Domain / File (500/day)",
    portalUrl: "https://www.virustotal.com/gui/my-apikey",
    placeholder: "Paste your VirusTotal API key",
  },
  {
    id: "greynoise",
    name: "GreyNoise Community",
    tier: "Optional · Scanner Noise & RIOT (50/week)",
    portalUrl: "https://viz.greynoise.io/account/api-key",
    placeholder: "Optional GreyNoise Community key",
  },
  {
    id: "shodan",
    name: "Shodan API",
    tier: "Optional · Service Banners, OS & SSL",
    portalUrl: "https://account.shodan.io/",
    placeholder: "Optional Shodan API key",
  },
  {
    id: "otx",
    name: "AlienVault OTX",
    tier: "Optional · Threat Pulses",
    portalUrl: "https://otx.alienvault.com/api",
    placeholder: "Optional OTX API key",
  },
  {
    id: "ipinfo",
    name: "IPinfo Lite",
    tier: "Optional · Unlimited Country/ASN",
    portalUrl: "https://ipinfo.io/account/token",
    placeholder: "Optional IPinfo token",
  },
  {
    id: "resend",
    name: "Resend Email",
    tier: "Optional · Daily CVE Digest",
    portalUrl: "https://resend.com/api-keys",
    placeholder: "Optional re_... Resend API key",
  },
];

export default function SettingsPage() {
  const [data, setData] = useState<SettingsData | null>(null);
  const [keys, setKeys] = useState<KeySummary[]>([]);
  const [inputs, setInputs] = useState<Record<string, string>>({});
  const [savingProvider, setSavingProvider] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [busyEmail, setBusyEmail] = useState(false);

  const load = useCallback(async () => {
    const [dashRes, keysRes] = await Promise.all([
      fetch("/api/dashboard", { cache: "no-store" }),
      fetch("/api/settings/keys", { cache: "no-store" }),
    ]);
    if (dashRes.ok) setData(await dashRes.json());
    if (keysRes.ok) {
      const json = await keysRes.json();
      setKeys(json.keys ?? []);
    }
  }, []);

  useEffect(() => {
    const id = setTimeout(() => {
      void load();
    }, 0);
    return () => clearTimeout(id);
  }, [load]);

  async function saveKey(provider: ProviderId) {
    const apiKey = inputs[provider]?.trim();
    if (!apiKey) return;
    setSavingProvider(provider);
    setStatusMsg(null);
    try {
      const res = await fetch("/api/settings/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ provider, apiKey }),
      });
      const json = await res.json();
      if (!res.ok) {
        setStatusMsg(`Error saving ${provider}: ${json.error || "Failed"}`);
      } else {
        setInputs((prev) => ({ ...prev, [provider]: "" }));
        setStatusMsg(`Encrypted & saved ${provider.toUpperCase()} key (${json.key.hint}).`);
        await load();
      }
    } finally {
      setSavingProvider(null);
    }
  }

  async function removeKey(provider: ProviderId) {
    setSavingProvider(provider);
    setStatusMsg(null);
    try {
      const res = await fetch(`/api/settings/keys?provider=${encodeURIComponent(provider)}`, {
        method: "DELETE",
      });
      if (res.ok) {
        setStatusMsg(`Removed ${provider.toUpperCase()} key from your vault.`);
        await load();
      }
    } finally {
      setSavingProvider(null);
    }
  }

  async function sendTestEmail() {
    setBusyEmail(true);
    setStatusMsg(null);
    try {
      const res = await fetch("/api/settings/test-email", { method: "POST" });
      const json = await res.json();
      setStatusMsg(
        res.ok
          ? "Test alert email dispatched via Resend!"
          : `Resend check: ${json.error || "Failed to send"}`
      );
    } finally {
      setBusyEmail(false);
    }
  }

  const keyByProvider = new Map(keys.map((k) => [k.provider, k]));

  return (
    <SocShell
      title="API Key Vault & Quota Telemetry"
      subtitle="Manually add and manage your own encrypted threat intelligence API keys per account"
    >
      {statusMsg && (
        <div className="rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-3 text-xs text-cyan-200">
          {statusMsg}
        </div>
      )}

      {/* Encrypted BYOK Vault Banner */}
      <GlassCard className="p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="hud-chamfer-sm flex h-10 w-10 items-center justify-center border border-cyan-400/40 bg-sky-500/15 shadow-[0_0_20px_rgba(30,144,255,0.3)] shrink-0">
              <Lock className="h-5 w-5 text-cyan-300" />
            </div>
            <div className="text-xs text-slate-300 space-y-1">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="font-display text-xs uppercase tracking-wider text-white">
                  Encrypted BYOK Vault
                </span>
                <span className="inline-flex items-center gap-1 rounded border border-cyan-400/40 bg-sky-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-cyan-300">
                  <Database className="h-3 w-3" />
                  AES-256-GCM encrypted
                </span>
              </div>
              <p className="text-slate-300 leading-relaxed">
                Your API keys are encrypted server-side with AES-256-GCM before storage and are never
                sent back to the browser in plaintext.
              </p>
            </div>
          </div>
        </div>
      </GlassCard>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Manual API Key Vault */}
        <GlassCard className="xl:col-span-2 p-5 space-y-4">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-cyan-300" />
            <h2 className="font-display text-xs uppercase tracking-[0.14em] text-white">
              Manual API Key Configuration (Per-Operator Vault)
            </h2>
          </div>

          <div className="space-y-3">
            {PROVIDER_META.map((meta) => {
              const summary = keyByProvider.get(meta.id);
              const configured = Boolean(summary?.configured);
              return (
                <div
                  key={meta.id}
                  className="rounded border border-sky-400/20 bg-[#020611]/80 p-4 space-y-2.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span
                          className={`h-2 w-2 rounded-full shrink-0 ${
                            configured
                              ? "bg-[#3DDC97] shadow-[0_0_8px_#3DDC97]"
                              : "bg-slate-600"
                          }`}
                        />
                        <span className="text-sm font-semibold text-white">{meta.name}</span>
                        <span className="text-[11px] text-slate-300 font-mono">{meta.tier}</span>
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      {configured ? (
                        <span className="inline-flex items-center gap-1 rounded border border-emerald-400/40 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-mono text-emerald-300">
                          <CheckCircle2 className="h-3 w-3" />
                          Connected ({summary?.source === "user" ? "Vault" : "Env"} {summary?.hint})
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded border border-sky-400/20 bg-[#020611] px-2.5 py-0.5 text-[11px] font-mono text-slate-300">
                          <XCircle className="h-3 w-3" />
                          Not Set
                        </span>
                      )}
                      <a
                        href={meta.portalUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="text-[11px] text-cyan-300 hover:underline"
                      >
                        Get Key &rarr;
                      </a>
                    </div>
                  </div>

                  <div className="flex flex-col sm:flex-row gap-2">
                    <input
                      type="password"
                      value={inputs[meta.id] ?? ""}
                      onChange={(e) =>
                        setInputs((prev) => ({ ...prev, [meta.id]: e.target.value }))
                      }
                      placeholder={
                        configured
                          ? `Enter new key to replace (${summary?.hint})`
                          : meta.placeholder
                      }
                      className="flex-1 rounded border border-sky-400/25 bg-[#020611]/90 px-3 py-2 text-xs font-mono text-white placeholder-slate-400 focus:border-cyan-400 focus:outline-none"
                    />
                    <div className="flex items-center gap-2">
                      <NeonButton
                        type="button"
                        disabled={
                          savingProvider === meta.id || !(inputs[meta.id] ?? "").trim()
                        }
                        onClick={() => saveKey(meta.id)}
                        className="!px-3.5 !py-2 !text-xs"
                      >
                        <Save className="h-3.5 w-3.5" />
                        {savingProvider === meta.id ? "Saving..." : "Save"}
                      </NeonButton>
                      {summary?.source === "user" && (
                        <button
                          type="button"
                          disabled={savingProvider === meta.id}
                          onClick={() => removeKey(meta.id)}
                          title="Remove from your vault"
                          className="rounded border border-sky-400/25 p-2 text-slate-300 hover:border-rose-500/60 hover:text-rose-400 transition"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </GlassCard>

        {/* Right Column: Quotas, Email Test, Sync Logs */}
        <div className="space-y-6">
          <GlassCard className="p-5 space-y-4">
            <h2 className="font-display text-xs uppercase tracking-[0.14em] text-white">
              Live API Quota Meters
            </h2>
            <div className="space-y-3">
              {(data?.quotas ?? []).map((q) => {
                const pct = Math.min(100, Math.round((q.used / q.limit) * 100));
                return (
                  <div key={q.provider}>
                    <div className="flex justify-between text-xs mb-1">
                      <span className="text-slate-200">{q.label}</span>
                      <span className="font-mono text-cyan-300">
                        {q.used} / {q.limit} ({q.remaining} left)
                      </span>
                    </div>
                    <div className="h-2 w-full rounded-full bg-[#020611] border border-sky-400/20 overflow-hidden">
                      <div
                        className={`h-full rounded-full transition-all duration-500 ${
                          pct > 85 ? "bg-rose-500" : pct > 60 ? "bg-amber-400" : "bg-cyan-400 shadow-[0_0_8px_#22D3EE]"
                        }`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="pt-2 flex flex-wrap gap-2">
              <NeonButton
                type="button"
                disabled={busyEmail}
                onClick={sendTestEmail}
                className="!px-3.5 !py-2 !text-xs"
              >
                <Mail className="h-3.5 w-3.5" />
                Test Resend Email
              </NeonButton>
              <NeonButton
                type="button"
                variant="outline"
                onClick={load}
                className="!px-3.5 !py-2 !text-xs"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Refresh
              </NeonButton>
            </div>
          </GlassCard>

          <GlassCard className="p-5 space-y-3">
            <h2 className="font-display text-xs uppercase tracking-[0.14em] text-white">
              Recent Cron &amp; Sync Runs
            </h2>
            {(data?.recentRuns ?? []).length === 0 ? (
              <p className="text-xs text-slate-300">No sync runs logged yet.</p>
            ) : (
              <div className="space-y-2">
                {data!.recentRuns.map((run) => (
                  <div
                    key={run.id}
                    className="rounded border border-sky-400/20 bg-[#020611]/80 px-3 py-2 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-semibold text-slate-200">{run.jobName}</span>
                      <span
                        className={`font-mono ${
                          run.status === "success"
                            ? "text-emerald-400"
                            : run.status === "failed"
                            ? "text-rose-400"
                            : "text-amber-300"
                        }`}
                      >
                        {run.status} · {run.recordsUpserted} upserted
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-300">
                      {formatRelativeDate(run.startedAt)}
                      {run.errorSummary ? ` — ${run.errorSummary}` : ""}
                    </div>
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
