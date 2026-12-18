"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { CheckCircle2, KeyRound, Lock, Mail, Save, User, XCircle } from "lucide-react";
import { SocShell } from "@/components/SocShell";
import { JobRoleCombobox } from "@/components/JobRoleCombobox";
import { GlassCard, NeonButton } from "@/components/ui";
import { useAutoRefresh } from "@/lib/hooks/use-auto-refresh";

interface ProfileData {
  id: string;
  name: string;
  email: string;
  contact: string | null;
  jobTitle?: string | null;
  role: string;
  createdAt: string;
}

interface KeySummary {
  provider: string;
  configured: boolean;
  source: "user" | "env" | "none";
  hint: string | null;
}

export default function AccountPage() {
  const [profile, setProfile] = useState<ProfileData | null>(null);
  const [keys, setKeys] = useState<KeySummary[]>([]);
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [contact, setContact] = useState("");
  const [jobTitle, setJobTitle] = useState("");

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [devResetUrl, setDevResetUrl] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [savingProfile, setSavingProfile] = useState(false);
  const [savingPassword, setSavingPassword] = useState(false);
  const [sendingReset, setSendingReset] = useState(false);

  const load = useCallback(async (silent = false) => {
    const res = await fetch("/api/account", { cache: "no-store" });
    if (res.ok) {
      const json = await res.json();
      setProfile(json.profile);
      setKeys(json.keys ?? []);
      if (!silent) {
        setName(json.profile.name || "");
        setEmail(json.profile.email || "");
        setContact(json.profile.contact || "");
        setJobTitle(json.profile.jobTitle || "");
      }
    }
  }, []);

  useEffect(() => {
    const id = setTimeout(() => {
      void load();
    }, 0);
    return () => clearTimeout(id);
  }, [load]);

  useAutoRefresh(() => load(true), 60_000);

  async function onSaveProfile(e: React.FormEvent) {
    e.preventDefault();
    setStatusMsg(null);
    setErrorMsg(null);
    setSavingProfile(true);
    try {
      const res = await fetch("/api/account", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "update_profile",
          name,
          email,
          contact: contact || null,
          jobTitle: jobTitle || null,
        }),
      });
      const json = await res.json();
      if (!res.ok) {
        setErrorMsg(json.error || "Failed to update profile");
      } else {
        setProfile(json.profile);
        setStatusMsg("Profile details updated.");
      }
    } finally {
      setSavingProfile(false);
    }
  }

  async function onChangePassword(e: React.FormEvent) {
    e.preventDefault();
    setStatusMsg(null);
    setErrorMsg(null);

    if (newPassword !== confirmPassword) {
      setErrorMsg("New passwords do not match.");
      return;
    }

    setSavingPassword(true);
    try {
      const res = await fetch("/api/account", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "change_password",
          currentPassword,
          newPassword,
        }),
      });
      const json = await res.json();
      if (!res.ok) {
        setErrorMsg(json.error || "Password update failed");
      } else {
        setCurrentPassword("");
        setNewPassword("");
        setConfirmPassword("");
        setStatusMsg("Password updated successfully.");
      }
    } finally {
      setSavingPassword(false);
    }
  }

  async function onRequestResetEmail() {
    if (!profile?.email) return;
    setStatusMsg(null);
    setErrorMsg(null);
    setDevResetUrl(null);
    setSendingReset(true);
    try {
      const res = await fetch("/api/auth/forgot-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: profile.email }),
      });
      const json = await res.json();
      if (!res.ok) {
        setErrorMsg(json.error || "Could not create password reset link");
      } else {
        setStatusMsg(json.message);
        if (json.devResetUrl) {
          setDevResetUrl(json.devResetUrl);
        }
      }
    } finally {
      setSendingReset(false);
    }
  }

  return (
    <SocShell
      title="Personal Account"
      subtitle="Manage your profile, contact info, password, password reset, and API keys"
    >
      {statusMsg && (
        <div className="hud-glass border-l-2 border-l-cyan-400 px-4 py-3 text-xs text-cyan-200 space-y-1.5">
          <div>&gt; {statusMsg}</div>
          {devResetUrl && (
            <div>
              <Link href={devResetUrl} className="font-mono underline text-cyan-300 break-all">
                Open Local Password Reset Link &rarr;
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

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Profile Form */}
        <GlassCard className="p-5">
          <form onSubmit={onSaveProfile} className="space-y-4">
            <div className="flex items-center gap-2 font-display text-xs uppercase tracking-[0.14em] text-white">
              <User className="h-4 w-4 text-cyan-300" />
              Profile &amp; Contact Details
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">Username / Name</label>
              <input
                type="text"
                required
                minLength={2}
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-sm text-white focus:border-cyan-400 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">Email Address</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-sm text-white focus:border-cyan-400 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">
                Job Role / Profession
              </label>
              <JobRoleCombobox
                value={jobTitle}
                onChange={setJobTitle}
                placeholder="Search or select your job role..."
              />
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">
                Contact (Phone / Handle / Telegram)
              </label>
              <input
                type="text"
                value={contact}
                onChange={(e) => setContact(e.target.value)}
                placeholder="+91 ... or @handle"
                className="w-full rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-sm text-white placeholder-slate-400 focus:border-cyan-400 focus:outline-none"
              />
            </div>

            <NeonButton type="submit" disabled={savingProfile}>
              <Save className="h-3.5 w-3.5" />
              {savingProfile ? "Saving..." : "Save Profile"}
            </NeonButton>
          </form>
        </GlassCard>

        {/* Password & Reset Password */}
        <div className="space-y-6">
          <GlassCard className="p-5">
            <form onSubmit={onChangePassword} className="space-y-4">
              <div className="flex items-center gap-2 font-display text-xs uppercase tracking-[0.14em] text-white">
                <Lock className="h-4 w-4 text-cyan-300" />
                Change Password
              </div>

              <div>
                <label className="block text-xs text-slate-300 mb-1">Current Password</label>
                <input
                  type="password"
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="w-full rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-sm text-white focus:border-cyan-400 focus:outline-none"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-300 mb-1">New Password</label>
                  <input
                    type="password"
                    required
                    minLength={8}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    className="w-full rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-sm text-white focus:border-cyan-400 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-300 mb-1">Confirm New</label>
                  <input
                    type="password"
                    required
                    minLength={8}
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    className="w-full rounded border border-sky-400/25 bg-[#020611]/85 px-3 py-2 text-sm text-white focus:border-cyan-400 focus:outline-none"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <NeonButton type="submit" disabled={savingPassword}>
                  <KeyRound className="h-3.5 w-3.5" />
                  {savingPassword ? "Updating..." : "Update Password"}
                </NeonButton>

                <NeonButton
                  type="button"
                  variant="outline"
                  disabled={sendingReset || !profile?.email}
                  onClick={onRequestResetEmail}
                >
                  <Mail className="h-3.5 w-3.5" />
                  {sendingReset ? "Sending..." : "Send Reset Password Email"}
                </NeonButton>
              </div>
            </form>
          </GlassCard>

          {/* API Keys Quick Overview */}
          <GlassCard className="p-5 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 font-display text-xs uppercase tracking-[0.14em] text-white">
                <KeyRound className="h-4 w-4 text-cyan-300" />
                Your Configured API Keys
              </div>
              <Link
                href="/settings"
                className="text-xs font-medium text-cyan-300 hover:underline"
              >
                Configure Keys &rarr;
              </Link>
            </div>

            <div className="grid grid-cols-2 gap-2">
              {keys.map((k) => (
                <div
                  key={k.provider}
                  className="flex items-center justify-between rounded border border-sky-400/20 bg-[#020611]/80 px-3 py-2 text-xs"
                >
                  <span className="font-mono uppercase text-slate-300">{k.provider}</span>
                  {k.configured ? (
                    <span className="inline-flex items-center gap-1 text-emerald-400 font-mono">
                      <CheckCircle2 className="h-3 w-3" /> {k.hint}
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-slate-300">
                      <XCircle className="h-3 w-3" /> Not set
                    </span>
                  )}
                </div>
              ))}
            </div>
          </GlassCard>
        </div>
      </div>
    </SocShell>
  );
}
