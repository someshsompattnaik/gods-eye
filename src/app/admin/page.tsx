"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  Activity,
  CheckCircle2,
  Database,
  FileSearch,
  KeyRound,
  Mail,
  RefreshCw,
  RotateCcw,
  Search,
  Shield,
  ShieldAlert,
  Trash2,
  UserCheck,
  UserCog,
  Users,
  XCircle,
} from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { CountUpStat } from "@/components/motion/CountUpStat";
import { GlassCard, GodsEye, HudTable, NeonButton } from "@/components/ui";
import { formatRelativeDate } from "@/lib/utils";
import { useAutoRefresh } from "@/lib/hooks/use-auto-refresh";

type AdminTab = "users" | "system" | "audit" | "iocs";

interface AdminOverview {
  dbConfigured: boolean;
  counts: {
    users: number;
    admins: number;
    apiKeys: number;
    cves: number;
    kevCves: number;
    iocsActive: number;
    iocsInactive: number;
    watchlists: number;
    cveAlerts: number;
    ipEnrichments: number;
    auditLogs: number;
  };
  sourceBreakdown: Array<{ source: string; active: number; inactive: number }>;
  recentRuns: Array<{
    id: string;
    jobName: string;
    status: string;
    recordsFetched: number;
    recordsUpserted: number;
    errorSummary: string | null;
    startedAt: string;
    finishedAt: string | null;
  }>;
  quotas: Array<{
    provider: string;
    label: string;
    window: string;
    used: number;
    limit: number;
    remaining: number;
  }>;
  envStatus: Record<string, boolean>;
}

interface AdminUserRow {
  id: string;
  name: string;
  email: string;
  contact: string | null;
  jobTitle?: string | null;
  role: string;
  createdAt: string;
  apiKeys: Array<{ provider: string; hint: string }>;
  watchlistCount: number;
  triageCount: number;
}

interface AuditRow {
  id: string;
  actor: string;
  action: string;
  target: string | null;
  details: Record<string, unknown>;
  createdAt: string;
}

interface ModerationIocRow {
  id: string;
  iocType: string;
  value: string;
  source: string;
  threatType: string;
  malwareFamily: string | null;
  confidence: number;
  isActive: boolean;
  updatedAt: string;
}

const ENV_LABELS: Record<string, string> = {
  database: "Neon PostgreSQL",
  redis: "Upstash Redis Cache",
  authSecret: "AUTH_SECRET",
  keyEncryption: "AES-256-GCM Key Vault",
  cronSecret: "CRON_SECRET",
  feedExportToken: "FEED_EXPORT_TOKEN",
  gmailSmtp: "Gmail SMTP Transport",
  resendKey: "Resend API Fallback",
  adminAlertEmail: "ADMIN_ALERT_EMAIL",
  nvdFallback: "System NVD Key",
  shodanFallback: "System Shodan Key",
  vtFallback: "System VirusTotal Key",
};

export default function AdminPage() {
  const [tab, setTab] = useState<AdminTab>("users");
  const [loading, setLoading] = useState(true);
  const [denied, setDenied] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [resetPreviewUrl, setResetPreviewUrl] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const [overview, setOverview] = useState<AdminOverview | null>(null);
  const [usersList, setUsersList] = useState<AdminUserRow[]>([]);
  const [currentUserId, setCurrentUserId] = useState<string | null>(null);
  const [canManageAdminRoles, setCanManageAdminRoles] = useState(false);
  const [primaryAdminEmail, setPrimaryAdminEmail] = useState("someshsompattnaik@gmail.com");
  const [userSearch, setUserSearch] = useState("");

  const [auditItems, setAuditItems] = useState<AuditRow[]>([]);
  const [auditActions, setAuditActions] = useState<string[]>([]);
  const [auditQ, setAuditQ] = useState("");
  const [auditFilterAction, setAuditFilterAction] = useState("all");

  const [iocItems, setIocItems] = useState<ModerationIocRow[]>([]);
  const [iocQ, setIocQ] = useState("");
  const [iocStatus, setIocStatus] = useState<"all" | "active" | "inactive">("all");
  const [iocSource, setIocSource] = useState("all");

  const loadAll = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    setErrorMsg(null);
    try {
      const [ovRes, usrRes] = await Promise.all([
        fetch("/api/admin/overview", { cache: "no-store" }),
        fetch("/api/admin/users", { cache: "no-store" }),
      ]);

      if (ovRes.status === 403 || usrRes.status === 403 || ovRes.status === 401) {
        setDenied(true);
        return;
      }

      if (ovRes.ok) {
        const ovJson = await ovRes.json();
        setOverview(ovJson);
      }
      if (usrRes.ok) {
        const usrJson = await usrRes.json();
        setUsersList(usrJson.users ?? []);
        setCurrentUserId(usrJson.currentUserId ?? null);
        setCanManageAdminRoles(Boolean(usrJson.canManageAdminRoles));
        if (usrJson.primaryAdminEmail) {
          setPrimaryAdminEmail(usrJson.primaryAdminEmail);
        }
      }
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  const loadAudit = useCallback(async () => {
    const params = new URLSearchParams();
    if (auditQ.trim()) params.set("q", auditQ.trim());
    if (auditFilterAction !== "all") params.set("action", auditFilterAction);
    const res = await fetch(`/api/admin/audit?${params.toString()}`, { cache: "no-store" });
    if (res.ok) {
      const json = await res.json();
      setAuditItems(json.items ?? []);
      setAuditActions(json.actions ?? []);
    }
  }, [auditQ, auditFilterAction]);

  const loadIocs = useCallback(async () => {
    const params = new URLSearchParams({
      status: iocStatus,
      source: iocSource,
    });
    if (iocQ.trim()) params.set("q", iocQ.trim());
    const res = await fetch(`/api/admin/iocs?${params.toString()}`, { cache: "no-store" });
    if (res.ok) {
      const json = await res.json();
      setIocItems(json.items ?? []);
    }
  }, [iocQ, iocStatus, iocSource]);

  useEffect(() => {
    const id = setTimeout(() => {
      void loadAll();
    }, 0);
    return () => clearTimeout(id);
  }, [loadAll]);

  useEffect(() => {
    if (!denied && tab === "audit") {
      const id = setTimeout(() => {
        void loadAudit();
      }, 0);
      return () => clearTimeout(id);
    }
  }, [denied, tab, loadAudit]);

  useEffect(() => {
    if (!denied && tab === "iocs") {
      const id = setTimeout(() => {
        void loadIocs();
      }, 0);
      return () => clearTimeout(id);
    }
  }, [denied, tab, loadIocs]);

  useAutoRefresh(async () => {
    if (denied) return;
    await loadAll(true);
    if (tab === "audit") await loadAudit();
    if (tab === "iocs") await loadIocs();
  }, 60_000, !denied);

  const filteredUsers = useMemo(() => {
    const needle = userSearch.trim().toLowerCase();
    if (!needle) return usersList;
    return usersList.filter(
      (u) =>
        u.name.toLowerCase().includes(needle) ||
        u.email.toLowerCase().includes(needle) ||
        (u.contact || "").toLowerCase().includes(needle) ||
        (u.jobTitle || "").toLowerCase().includes(needle) ||
        u.role.toLowerCase().includes(needle)
    );
  }, [usersList, userSearch]);

  async function toggleRole(user: AdminUserRow) {
    const nextRole = user.role === "admin" ? "analyst" : "admin";
    setBusyAction(`role:${user.id}`);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await fetch("/api/admin/users", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ userId: user.id, role: nextRole }),
      });
      const json = await res.json();
      if (!res.ok) {
        setErrorMsg(json.error || "Failed to update role");
      } else {
        setStatusMsg(`Updated ${user.email} role to ${nextRole}.`);
        await loadAll();
      }
    } finally {
      setBusyAction(null);
    }
  }

  async function deleteUser(user: AdminUserRow) {
    if (!window.confirm(`Delete operator account ${user.email}? This deletes all their keys, watchlists, and triage history.`)) {
      return;
    }
    setBusyAction(`delete:${user.id}`);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await fetch(`/api/admin/users?userId=${encodeURIComponent(user.id)}`, {
        method: "DELETE",
      });
      const json = await res.json();
      if (!res.ok) {
        setErrorMsg(json.error || "Failed to delete user");
      } else {
        setStatusMsg(`Deleted account ${user.email}.`);
        await loadAll();
      }
    } finally {
      setBusyAction(null);
    }
  }

  async function sendReset(user: AdminUserRow) {
    setBusyAction(`reset:${user.id}`);
    setErrorMsg(null);
    setStatusMsg(null);
    setResetPreviewUrl(null);
    try {
      const res = await fetch("/api/admin/users", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "send_reset", userId: user.id }),
      });
      const json = await res.json();
      if (!res.ok) {
        setErrorMsg(json.error || "Failed to trigger password reset");
      } else if (json.sent) {
        setStatusMsg(`Password reset email sent to ${user.email}.`);
      } else {
        setStatusMsg(`Reset token created for ${user.email} (${json.reason || "SMTP not configured"}).`);
        if (json.resetUrl) setResetPreviewUrl(json.resetUrl);
      }
    } finally {
      setBusyAction(null);
    }
  }

  async function runSystemAction(
    action: "sync_cves" | "sync_feeds" | "reset_quota" | "test_email",
    extra?: Record<string, unknown>
  ) {
    const key = extra?.provider ? `${action}:${String(extra.provider)}` : action;
    setBusyAction(key);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await fetch("/api/admin/overview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action, ...extra }),
      });
      const json = await res.json();
      if (!res.ok) {
        setErrorMsg(json.error || "Admin operation failed");
      } else {
        if (action === "sync_cves") {
          setStatusMsg(
            `CVE sync completed: ${json.result?.upserted ?? 0} CVEs upserted (${json.result?.alertsTriggered ?? 0} watchlist alerts).`
          );
        } else if (action === "sync_feeds") {
          setStatusMsg(`Threat feed sync completed: ${json.result?.upserted ?? 0} IOCs upserted.`);
        } else if (action === "reset_quota") {
          setStatusMsg(`Reset quota window for ${String(extra?.provider)}.`);
        } else if (action === "test_email") {
          setStatusMsg(`Diagnostic email sent to ${json.sentTo}.`);
        }
        await loadAll();
      }
    } finally {
      setBusyAction(null);
    }
  }

  async function toggleIoc(item: ModerationIocRow) {
    setBusyAction(`ioc:${item.id}`);
    try {
      const res = await fetch("/api/admin/iocs", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: item.id, isActive: !item.isActive }),
      });
      if (res.ok) {
        await Promise.all([loadIocs(), loadAll()]);
      }
    } finally {
      setBusyAction(null);
    }
  }

  async function deleteIoc(item: ModerationIocRow) {
    setBusyAction(`ioc-del:${item.id}`);
    try {
      const res = await fetch(`/api/admin/iocs?id=${encodeURIComponent(item.id)}`, {
        method: "DELETE",
      });
      if (res.ok) {
        setStatusMsg(`Removed IOC ${item.value} (${item.source}).`);
        await Promise.all([loadIocs(), loadAll()]);
      }
    } finally {
      setBusyAction(null);
    }
  }

  async function purgeInactiveIocs() {
    if (!window.confirm("Permanently delete all inactive/expired IOCs from PostgreSQL?")) {
      return;
    }
    setBusyAction("purge-inactive");
    try {
      const res = await fetch("/api/admin/iocs?mode=inactive", { method: "DELETE" });
      const json = await res.json();
      if (res.ok) {
        setStatusMsg(`Purged ${json.deletedCount ?? 0} inactive IOC(s).`);
        await Promise.all([loadIocs(), loadAll()]);
      }
    } finally {
      setBusyAction(null);
    }
  }

  if (denied) {
    return (
      <SocShell
        title="Admin Command Center"
        subtitle="Restricted platform administration, user management, and system operations"
      >
        <GlassCard className="p-8 sm:p-12 text-center space-y-4">
          <div className="flex justify-center">
            <GodsEye variant="glitch" size={140} />
          </div>
          <div className="font-display text-lg uppercase tracking-widest text-[#FF3B5C]">
            403 // Administrator Clearance Required
          </div>
          <p className="text-xs sm:text-sm text-slate-300 max-w-md mx-auto">
            Your current session does not hold admin privileges. Sign in with an administrator account to access platform controls.
          </p>
          <div className="pt-2">
            <Link
              href="/console"
              className="hud-chamfer-sm inline-flex items-center gap-2 border border-cyan-400/50 bg-sky-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-sky-500/25"
            >
              Return to Console
            </Link>
          </div>
        </GlassCard>
      </SocShell>
    );
  }

  return (
    <SocShell
      title="Admin Command Center"
      subtitle="Manage operator accounts, role access, sync pipelines, API quotas, audit trails, and IOC moderation"
      actions={
        <NeonButton type="button" variant="outline" onClick={() => void loadAll()} disabled={loading}>
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh Telemetry
        </NeonButton>
      }
    >
      {statusMsg && (
        <div className="hud-glass border-l-2 border-l-cyan-400 px-4 py-3 text-xs font-mono text-cyan-200 space-y-1">
          <div>&gt; {statusMsg}</div>
          {resetPreviewUrl && (
            <div>
              <Link href={resetPreviewUrl} className="underline text-cyan-300 break-all">
                Open generated reset link →
              </Link>
            </div>
          )}
        </div>
      )}

      {errorMsg && (
        <div className="hud-glass border-l-2 border-l-rose-500 px-4 py-3 text-xs text-rose-300">
          {errorMsg}
        </div>
      )}

      {/* Top Platform KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 sm:gap-4">
        {[
          {
            label: "Operators (Admins)",
            value: overview?.counts.users ?? 0,
            sub: `${overview?.counts.admins ?? 0} admin`,
            icon: Users,
            accent: "text-cyan-300",
          },
          {
            label: "Vaulted API Keys",
            value: overview?.counts.apiKeys ?? 0,
            sub: "AES-256-GCM",
            icon: KeyRound,
            accent: "text-emerald-300",
          },
          {
            label: "CVEs Tracked",
            value: overview?.counts.cves ?? 0,
            sub: `${overview?.counts.kevCves ?? 0} CISA KEV`,
            icon: ShieldAlert,
            accent: "text-rose-300",
          },
          {
            label: "Active IOCs",
            value: overview?.counts.iocsActive ?? 0,
            sub: `${overview?.counts.iocsInactive ?? 0} inactive`,
            icon: Database,
            accent: "text-sky-300",
          },
          {
            label: "Audit Events",
            value: overview?.counts.auditLogs ?? 0,
            sub: `${overview?.counts.ipEnrichments ?? 0} IP triages`,
            icon: Activity,
            accent: "text-amber-300",
          },
        ].map((kpi) => {
          const Icon = kpi.icon;
          return (
            <GlassCard key={kpi.label} chamfer className="p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="font-hud text-[10px] uppercase tracking-widest text-slate-300">
                  {kpi.label}
                </span>
                <Icon className={`h-4 w-4 ${kpi.accent} shrink-0`} />
              </div>
              <div className="mt-2 font-display text-2xl font-bold text-white">
                <CountUpStat to={kpi.value} />
              </div>
              <div className="mt-0.5 font-mono text-[11px] text-slate-300">{kpi.sub}</div>
            </GlassCard>
          );
        })}
      </div>

      {/* Section Tabs */}
      <div className="flex flex-wrap items-center gap-2">
        {(
          [
            { key: "users", label: "Users & Vault Keys", icon: UserCog },
            { key: "system", label: "System, Sync & Quotas", icon: Shield },
            { key: "audit", label: "Audit Logs", icon: FileSearch },
            { key: "iocs", label: "IOC Moderation", icon: Database },
          ] as const
        ).map((item) => {
          const Icon = item.icon;
          const active = tab === item.key;
          return (
            <button
              key={item.key}
              type="button"
              onClick={() => setTab(item.key)}
              className={`hud-chamfer-sm inline-flex items-center gap-2 border px-3.5 py-2 font-hud text-xs uppercase tracking-wider transition ${
                active
                  ? "border-cyan-400/70 bg-sky-500/20 text-white shadow-[0_0_20px_rgba(30,144,255,0.28)]"
                  : "border-sky-400/25 bg-[#020611]/75 text-slate-300 hover:border-cyan-400/45 hover:text-white"
              }`}
            >
              <Icon className="h-3.5 w-3.5 text-cyan-300" />
              {item.label}
            </button>
          );
        })}
      </div>

      {/* TAB 1: USERS & VAULT KEYS */}
      {tab === "users" && (
        <GlassCard className="overflow-hidden" brackets={false}>
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-sky-400/20 px-4 py-3.5">
            <div>
              <div className="font-display text-xs uppercase tracking-wider text-white">
                Registered Operators ({filteredUsers.length})
              </div>
              <p className="mt-0.5 text-[11px] font-mono text-slate-400">
                {canManageAdminRoles ? (
                  <>
                    Root Admin Authority:{" "}
                    <span className="text-cyan-300">{primaryAdminEmail}</span> — you can assign or revoke admin roles.
                  </>
                ) : (
                  <>
                    Role assignment locked — only{" "}
                    <span className="text-cyan-300">{primaryAdminEmail}</span> can grant or revoke admin privileges.
                  </>
                )}
              </p>
            </div>
            <div className="relative w-full sm:w-72">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-cyan-300" />
              <input
                value={userSearch}
                onChange={(e) => setUserSearch(e.target.value)}
                placeholder="Search name, email, role..."
                className="w-full rounded border border-sky-400/25 bg-[#020611]/85 pl-8 pr-3 py-1.5 text-xs font-mono text-white placeholder-slate-400 focus:border-cyan-400 focus:outline-none"
              />
            </div>
          </div>

          {loading ? (
            <div className="py-12 flex flex-col items-center gap-3 text-xs font-mono text-cyan-300">
              <GodsEye variant="loader" size={44} />
              <span>LOADING OPERATOR DIRECTORY...</span>
            </div>
          ) : filteredUsers.length === 0 ? (
            <div className="py-12 flex flex-col items-center gap-2 text-xs text-slate-300">
              <GodsEye variant="closed" size={48} />
              <span>No matching operator accounts found.</span>
            </div>
          ) : (
            <>
              {/* Mobile Cards */}
              <div className="md:hidden divide-y divide-sky-400/15">
                {filteredUsers.map((u) => {
                  const isSelf = u.id === currentUserId;
                  const isPrimaryAdmin =
                    u.email.toLowerCase() === primaryAdminEmail.toLowerCase();
                  const deleteBlocked =
                    isSelf || isPrimaryAdmin || (!canManageAdminRoles && u.role === "admin");
                  return (
                    <div key={u.id} className="p-4 space-y-2.5 text-xs">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5 font-semibold text-white">
                            <span className="truncate">{u.name}</span>
                            {isPrimaryAdmin && (
                              <span className="rounded border border-amber-400/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[9px] text-amber-300">
                                ROOT ADMIN
                              </span>
                            )}
                          </div>
                          <div className="font-mono text-cyan-300 truncate">{u.email}</div>
                          {u.jobTitle && (
                            <div className="text-[11px] font-mono text-slate-200">{u.jobTitle}</div>
                          )}
                          {u.contact && (
                            <div className="text-[11px] text-slate-300">{u.contact}</div>
                          )}
                        </div>
                        <span
                          className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase shrink-0 ${
                            u.role === "admin"
                              ? "border-cyan-400/50 bg-sky-500/20 text-cyan-200"
                              : "border-sky-400/20 bg-[#020611] text-slate-300"
                          }`}
                        >
                          {u.role}
                        </span>
                      </div>

                      <div className="flex flex-wrap gap-1">
                        {u.apiKeys.length === 0 ? (
                          <span className="text-[11px] text-slate-400">No vaulted keys</span>
                        ) : (
                          u.apiKeys.map((k) => (
                            <span
                              key={k.provider}
                              className="rounded border border-emerald-400/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300"
                            >
                              {k.provider} ({k.hint})
                            </span>
                          ))
                        )}
                      </div>

                      <div className="flex items-center justify-between text-[11px] text-slate-300">
                        <span>
                          {u.watchlistCount} watchlists · {u.triageCount} IP triages
                        </span>
                        <span>Joined {formatRelativeDate(u.createdAt)}</span>
                      </div>

                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        {canManageAdminRoles && !isPrimaryAdmin && (
                          <NeonButton
                            type="button"
                            variant="ghost"
                            disabled={isSelf || busyAction === `role:${u.id}`}
                            onClick={() => toggleRole(u)}
                            className="!px-2.5 !py-1 !text-[11px]"
                          >
                            <UserCheck className="h-3 w-3" />
                            {u.role === "admin" ? "Demote" : "Make Admin"}
                          </NeonButton>
                        )}
                        <NeonButton
                          type="button"
                          variant="ghost"
                          disabled={busyAction === `reset:${u.id}`}
                          onClick={() => sendReset(u)}
                          className="!px-2.5 !py-1 !text-[11px]"
                        >
                          <Mail className="h-3 w-3" />
                          Reset Link
                        </NeonButton>
                        <button
                          type="button"
                          disabled={deleteBlocked || busyAction === `delete:${u.id}`}
                          onClick={() => deleteUser(u)}
                          className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-[11px] text-rose-300 disabled:opacity-40"
                        >
                          <Trash2 className="h-3 w-3" />
                          Delete
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>

              {/* Desktop Table */}
              <div className="hidden md:block">
                <HudTable
                  headers={[
                    "Operator",
                    "Role",
                    "Vaulted Keys",
                    "Activity",
                    "Joined",
                    "Admin Actions",
                  ]}
                >
                  {filteredUsers.map((u) => {
                    const isSelf = u.id === currentUserId;
                    const isPrimaryAdmin =
                      u.email.toLowerCase() === primaryAdminEmail.toLowerCase();
                    const deleteBlocked =
                      isSelf || isPrimaryAdmin || (!canManageAdminRoles && u.role === "admin");
                    return (
                      <tr key={u.id}>
                        <td className="px-4 py-3">
                          <div className="flex flex-wrap items-center gap-1.5 font-semibold text-white">
                            <span>{u.name}</span>
                            {isPrimaryAdmin && (
                              <span className="rounded border border-amber-400/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                                ROOT ADMIN
                              </span>
                            )}
                            {isSelf && (
                              <span className="rounded bg-cyan-500/20 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                                YOU
                              </span>
                            )}
                          </div>
                          <div className="font-mono text-[11px] text-cyan-300">{u.email}</div>
                          {u.jobTitle && (
                            <div className="text-[11px] font-mono text-slate-200">{u.jobTitle}</div>
                          )}
                          {u.contact && (
                            <div className="text-[11px] text-slate-300">{u.contact}</div>
                          )}
                        </td>
                        <td className="px-4 py-3">
                          <span
                            className={`rounded border px-2 py-0.5 font-mono text-[11px] uppercase ${
                              u.role === "admin"
                                ? "border-cyan-400/50 bg-sky-500/20 text-cyan-200"
                                : "border-sky-400/20 bg-[#020611] text-slate-300"
                            }`}
                          >
                            {u.role}
                          </span>
                        </td>
                        <td className="px-4 py-3 max-w-[260px]">
                          {u.apiKeys.length === 0 ? (
                            <span className="text-slate-400">None</span>
                          ) : (
                            <div className="flex flex-wrap gap-1">
                              {u.apiKeys.map((k) => (
                                <span
                                  key={k.provider}
                                  className="rounded border border-emerald-400/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300"
                                >
                                  {k.provider} ({k.hint})
                                </span>
                              ))}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-3 font-mono text-slate-200 whitespace-nowrap">
                          {u.watchlistCount} rules · {u.triageCount} IPs
                        </td>
                        <td className="px-4 py-3 text-slate-300 whitespace-nowrap">
                          {formatRelativeDate(u.createdAt)}
                        </td>
                        <td className="px-4 py-3">
                          <div className="flex items-center gap-1.5">
                            {canManageAdminRoles && !isPrimaryAdmin && (
                              <NeonButton
                                type="button"
                                variant="ghost"
                                disabled={isSelf || busyAction === `role:${u.id}`}
                                onClick={() => toggleRole(u)}
                                title={isSelf ? "Cannot change your own role" : "Toggle admin role"}
                                className="!px-2.5 !py-1 !text-[11px]"
                              >
                                <UserCheck className="h-3 w-3" />
                                {u.role === "admin" ? "Set Analyst" : "Promote"}
                              </NeonButton>
                            )}
                            <NeonButton
                              type="button"
                              variant="ghost"
                              disabled={busyAction === `reset:${u.id}`}
                              onClick={() => sendReset(u)}
                              className="!px-2.5 !py-1 !text-[11px]"
                            >
                              <Mail className="h-3 w-3" />
                              Reset
                            </NeonButton>
                            <button
                              type="button"
                              disabled={deleteBlocked || busyAction === `delete:${u.id}`}
                              onClick={() => deleteUser(u)}
                              title={
                                isPrimaryAdmin
                                  ? "Root admin account cannot be deleted"
                                  : isSelf
                                  ? "Cannot delete your own active account"
                                  : !canManageAdminRoles && u.role === "admin"
                                  ? `Only ${primaryAdminEmail} can delete admin accounts`
                                  : "Delete user"
                              }
                              className="rounded border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </HudTable>
              </div>
            </>
          )}
        </GlassCard>
      )}

      {/* TAB 2: SYSTEM, SYNC & QUOTAS */}
      {tab === "system" && (
        <div className="space-y-6">
          {/* Manual Admin Actions */}
          <GlassCard className="p-5 flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-xs uppercase tracking-[0.14em] text-white">
                Platform Operations &amp; Manual Triggers
              </h2>
              <p className="text-xs text-slate-300 mt-0.5">
                Execute on-demand NVD/KEV/EPSS syncs, ingest threat feeds, or test outbound alert mail.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <NeonButton
                type="button"
                disabled={busyAction === "sync_cves"}
                onClick={() => runSystemAction("sync_cves", { lookbackHours: 48 })}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${busyAction === "sync_cves" ? "animate-spin" : ""}`} />
                {busyAction === "sync_cves" ? "Syncing CVEs..." : "Sync CVEs (48h)"}
              </NeonButton>
              <NeonButton
                type="button"
                variant="outline"
                disabled={busyAction === "sync_feeds"}
                onClick={() => runSystemAction("sync_feeds")}
              >
                <Database className={`h-3.5 w-3.5 ${busyAction === "sync_feeds" ? "animate-spin" : ""}`} />
                {busyAction === "sync_feeds" ? "Syncing Feeds..." : "Sync Threat Feeds"}
              </NeonButton>
              <NeonButton
                type="button"
                variant="ghost"
                disabled={busyAction === "test_email"}
                onClick={() => runSystemAction("test_email")}
              >
                <Mail className="h-3.5 w-3.5" />
                {busyAction === "test_email" ? "Sending..." : "Test Admin Email"}
              </NeonButton>
            </div>
          </GlassCard>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Environment & Security Status */}
            <GlassCard className="p-5 space-y-3">
              <h3 className="font-display text-xs uppercase tracking-[0.14em] text-white">
                Environment &amp; Service Readiness
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {Object.entries(overview?.envStatus ?? {}).map(([k, ok]) => (
                  <div
                    key={k}
                    className="flex items-center justify-between rounded border border-sky-400/20 bg-[#020611]/80 px-3 py-2 text-xs"
                  >
                    <span className="text-slate-200">{ENV_LABELS[k] || k}</span>
                    {ok ? (
                      <span className="inline-flex items-center gap-1 font-mono text-[11px] text-emerald-300">
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Ready
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-400">
                        <XCircle className="h-3.5 w-3.5" />
                        Missing
                      </span>
                    )}
                  </div>
                ))}
              </div>
            </GlassCard>

            {/* Live Quotas with Admin Reset */}
            <GlassCard className="p-5 space-y-3">
              <h3 className="font-display text-xs uppercase tracking-[0.14em] text-white">
                API Quota Windows &amp; Reset Control
              </h3>
              <div className="space-y-2.5">
                {(overview?.quotas ?? []).map((q) => {
                  const pct = Math.min(100, Math.round((q.used / q.limit) * 100));
                  return (
                    <div
                      key={q.provider}
                      className="rounded border border-sky-400/20 bg-[#020611]/80 p-3 space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-medium text-white">{q.label}</span>
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-cyan-300">
                            {q.used} / {q.limit}
                          </span>
                          <button
                            type="button"
                            disabled={busyAction === `reset_quota:${q.provider}`}
                            onClick={() => runSystemAction("reset_quota", { provider: q.provider })}
                            title="Reset quota counter"
                            className="inline-flex items-center gap-1 rounded border border-sky-400/30 px-2 py-0.5 font-mono text-[10px] text-slate-200 hover:border-cyan-400 hover:text-white"
                          >
                            <RotateCcw className="h-2.5 w-2.5" />
                            Reset
                          </button>
                        </div>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-900">
                        <div
                          className={`h-full rounded-full ${
                            pct > 85 ? "bg-rose-500" : pct > 60 ? "bg-amber-400" : "bg-cyan-400"
                          }`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </GlassCard>
          </div>

          {/* Source Footprint + Sync History */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <GlassCard className="p-5 space-y-3">
              <h3 className="font-display text-xs uppercase tracking-[0.14em] text-white">
                IOC Storage by Feed Source
              </h3>
              <div className="space-y-1.5 text-xs">
                {(overview?.sourceBreakdown ?? []).length === 0 ? (
                  <p className="text-slate-300">No IOCs stored yet.</p>
                ) : (
                  overview!.sourceBreakdown.map((s) => (
                    <div
                      key={s.source}
                      className="flex items-center justify-between rounded border border-sky-400/20 bg-[#020611]/80 px-3 py-2"
                    >
                      <span className="font-mono text-cyan-300">{s.source}</span>
                      <span className="font-mono text-slate-200">
                        {s.active.toLocaleString()} active
                        {s.inactive > 0 ? ` · ${s.inactive} off` : ""}
                      </span>
                    </div>
                  ))
                )}
              </div>
            </GlassCard>

            <GlassCard className="lg:col-span-2 overflow-hidden" brackets={false}>
              <div className="border-b border-sky-400/20 px-4 py-3 font-display text-xs uppercase tracking-wider text-white">
                Recent Sync Pipeline Runs ({overview?.recentRuns.length ?? 0})
              </div>
              <HudTable headers={["Job", "Status", "Fetched / Upserted", "Started", "Error"]}>
                {(overview?.recentRuns ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-slate-300">
                      No sync runs logged yet.
                    </td>
                  </tr>
                ) : (
                  overview!.recentRuns.map((run) => (
                    <tr key={run.id}>
                      <td className="px-4 py-2.5 font-mono text-white">{run.jobName}</td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`font-mono text-[11px] uppercase ${
                            run.status === "success"
                              ? "text-emerald-300"
                              : run.status === "failed"
                              ? "text-rose-400"
                              : "text-amber-300"
                          }`}
                        >
                          {run.status}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-200">
                        {run.recordsFetched} / {run.recordsUpserted}
                      </td>
                      <td className="px-4 py-2.5 text-slate-300 whitespace-nowrap">
                        {formatRelativeDate(run.startedAt)}
                      </td>
                      <td className="px-4 py-2.5 text-rose-300 max-w-[200px] truncate">
                        {run.errorSummary || "—"}
                      </td>
                    </tr>
                  ))
                )}
              </HudTable>
            </GlassCard>
          </div>
        </div>
      )}

      {/* TAB 3: AUDIT LOGS */}
      {tab === "audit" && (
        <GlassCard className="overflow-hidden" brackets={false}>
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-sky-400/20 px-4 py-3.5">
            <div className="font-display text-xs uppercase tracking-wider text-white">
              Security Audit Trail ({auditItems.length})
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                value={auditQ}
                onChange={(e) => setAuditQ(e.target.value)}
                placeholder="Search actor, target, action..."
                className="rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-1.5 text-xs font-mono text-white placeholder-slate-400 focus:border-cyan-400 focus:outline-none"
              />
              <select
                value={auditFilterAction}
                onChange={(e) => setAuditFilterAction(e.target.value)}
                className="rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-1.5 text-xs text-slate-200"
              >
                <option value="all">All Actions</option>
                {auditActions.map((act) => (
                  <option key={act} value={act}>
                    {act}
                  </option>
                ))}
              </select>
              <NeonButton type="button" variant="ghost" onClick={loadAudit} className="!py-1.5 !text-xs">
                <RefreshCw className="h-3 w-3" />
                Refresh
              </NeonButton>
            </div>
          </div>

          <HudTable headers={["When", "Actor", "Action", "Target", "Details"]}>
            {auditItems.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-10 text-center text-slate-300">
                  No audit events match your filter.
                </td>
              </tr>
            ) : (
              auditItems.map((log) => (
                <tr key={log.id}>
                  <td className="px-4 py-2.5 text-slate-300 whitespace-nowrap">
                    {formatRelativeDate(log.createdAt)}
                  </td>
                  <td className="px-4 py-2.5 font-medium text-white">{log.actor}</td>
                  <td className="px-4 py-2.5">
                    <span className="rounded border border-sky-400/30 bg-sky-500/15 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                      {log.action}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-200 max-w-[180px] truncate">
                    {log.target || "—"}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-300 max-w-[300px] truncate">
                    {JSON.stringify(log.details)}
                  </td>
                </tr>
              ))
            )}
          </HudTable>
        </GlassCard>
      )}

      {/* TAB 4: IOC MODERATION */}
      {tab === "iocs" && (
        <GlassCard className="overflow-hidden" brackets={false}>
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-sky-400/20 px-4 py-3.5">
            <div className="font-display text-xs uppercase tracking-wider text-white">
              IOC Moderation &amp; Cleanup ({iocItems.length})
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                value={iocQ}
                onChange={(e) => setIocQ(e.target.value)}
                placeholder="Search IP, domain, hash, source..."
                className="rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-1.5 text-xs font-mono text-white placeholder-slate-400 focus:border-cyan-400 focus:outline-none"
              />
              <select
                value={iocStatus}
                onChange={(e) => setIocStatus(e.target.value as "all" | "active" | "inactive")}
                className="rounded border border-sky-400/25 bg-[#020611]/85 px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="all">All States</option>
                <option value="active">Active Only</option>
                <option value="inactive">Disabled Only</option>
              </select>
              <select
                value={iocSource}
                onChange={(e) => setIocSource(e.target.value)}
                className="rounded border border-sky-400/25 bg-[#020611]/85 px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="all">All Sources</option>
                {(overview?.sourceBreakdown ?? []).map((s) => (
                  <option key={s.source} value={s.source}>
                    {s.source}
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={busyAction === "purge-inactive"}
                onClick={purgeInactiveIocs}
                className="hud-chamfer-sm inline-flex items-center gap-1.5 border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-300 hover:bg-rose-500/20 disabled:opacity-40"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Purge Disabled
              </button>
            </div>
          </div>

          <HudTable headers={["Type", "Indicator", "Source", "Malware / Threat", "State", "Actions"]}>
            {iocItems.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-10 text-center text-slate-300">
                  No matching IOCs found.
                </td>
              </tr>
            ) : (
              iocItems.map((item) => (
                <tr key={item.id}>
                  <td className="px-4 py-2.5 font-mono uppercase text-slate-300">
                    {item.iocType}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-cyan-300 max-w-[260px] truncate">
                    {item.value}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-200">{item.source}</td>
                  <td className="px-4 py-2.5 text-slate-200 max-w-[200px] truncate">
                    {item.malwareFamily || item.threatType}
                  </td>
                  <td className="px-4 py-2.5">
                    <span
                      className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                        item.isActive
                          ? "border-emerald-400/40 bg-emerald-500/15 text-emerald-300"
                          : "border-slate-600 bg-slate-800 text-slate-300"
                      }`}
                    >
                      {item.isActive ? "Active" : "Disabled"}
                    </span>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-1.5">
                      <NeonButton
                        type="button"
                        variant="ghost"
                        disabled={busyAction === `ioc:${item.id}`}
                        onClick={() => toggleIoc(item)}
                        className="!px-2.5 !py-1 !text-[11px]"
                      >
                        {item.isActive ? "Disable" : "Enable"}
                      </NeonButton>
                      <button
                        type="button"
                        disabled={busyAction === `ioc-del:${item.id}`}
                        onClick={() => deleteIoc(item)}
                        className="rounded border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-300 hover:bg-rose-500/20"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </HudTable>
        </GlassCard>
      )}
    </SocShell>
  );
}
