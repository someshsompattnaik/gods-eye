"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { CheckCircle2, KeyRound, Lock, Mail, Save, User, XCircle } from "lucide-react";
import { SocShell } from "@/components/SocShell";

interface ProfileData {
  id: string;
  name: string;
  email: string;
  contact: string | null;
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

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [devResetUrl, setDevResetUrl] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [savingProfile, setSavingProfile] = useState(false);
  const [savingPassword, setSavingPassword] = useState(false);
  const [sendingReset, setSendingReset] = useState(false);

  const load = useCallback(async () => {
    const res = await fetch("/api/account", { cache: "no-store" });
    if (res.ok) {
      const json = await res.json();
      setProfile(json.profile);
      setKeys(json.keys ?? []);
      setName(json.profile.name || "");
      setEmail(json.profile.email || "");
      setContact(json.profile.contact || "");
    }
  }, []);

  useEffect(() => {
    const id = setTimeout(() => {
      void load();
    }, 0);
    return () => clearTimeout(id);
  }, [load]);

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
        <div className="rounded-xl border border-sky-500/40 bg-sky-500/10 px-4 py-3 text-xs text-sky-200 space-y-1.5">
          <div>{statusMsg}</div>
          {devResetUrl && (
            <div>
              <Link href={devResetUrl} className="font-mono underline text-sky-300 break-all">
                Open Local Password Reset Link &rarr;
              </Link>
            </div>
          )}
        </div>
      )}

      {errorMsg && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {errorMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Profile Form */}
        <form
          onSubmit={onSaveProfile}
          className="rounded-xl border border-slate-800 bg-[#080e1c] p-5 space-y-4"
        >
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <User className="h-4 w-4 text-sky-400" />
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
              className="w-full rounded-lg border border-slate-700 bg-[#04070f] px-3 py-2 text-sm text-white focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-300 mb-1">Email Address</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-[#04070f] px-3 py-2 text-sm text-white focus:border-sky-500 focus:outline-none"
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
              className="w-full rounded-lg border border-slate-700 bg-[#04070f] px-3 py-2 text-sm text-white placeholder-slate-400 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={savingProfile}
            className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
          >
            <Save className="h-3.5 w-3.5" />
            {savingProfile ? "Saving..." : "Save Profile"}
          </button>
        </form>

        {/* Password & Reset Password */}
        <div className="space-y-6">
          <form
            onSubmit={onChangePassword}
            className="rounded-xl border border-slate-800 bg-[#080e1c] p-5 space-y-4"
          >
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <Lock className="h-4 w-4 text-sky-400" />
              Change Password
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">Current Password</label>
              <input
                type="password"
                required
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-[#04070f] px-3 py-2 text-sm text-white focus:border-sky-500 focus:outline-none"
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
                  className="w-full rounded-lg border border-slate-700 bg-[#04070f] px-3 py-2 text-sm text-white focus:border-sky-500 focus:outline-none"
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
                  className="w-full rounded-lg border border-slate-700 bg-[#04070f] px-3 py-2 text-sm text-white focus:border-sky-500 focus:outline-none"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="submit"
                disabled={savingPassword}
                className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
              >
                <KeyRound className="h-3.5 w-3.5" />
                {savingPassword ? "Updating..." : "Update Password"}
              </button>

              <button
                type="button"
                disabled={sendingReset || !profile?.email}
                onClick={onRequestResetEmail}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
              >
                <Mail className="h-3.5 w-3.5" />
                {sendingReset ? "Sending..." : "Send Reset Password Email"}
              </button>
            </div>
          </form>

          {/* API Keys Quick Overview */}
          <div className="rounded-xl border border-slate-800 bg-[#080e1c] p-5 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <KeyRound className="h-4 w-4 text-sky-400" />
                Your Configured API Keys
              </div>
              <Link
                href="/settings"
                className="text-xs font-medium text-sky-400 hover:underline"
              >
                Configure Keys &rarr;
              </Link>
            </div>

            <div className="grid grid-cols-2 gap-2">
              {keys.map((k) => (
                <div
                  key={k.provider}
                  className="flex items-center justify-between rounded-lg border border-slate-800 bg-[#04070f] px-3 py-2 text-xs"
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
          </div>
        </div>
      </div>
    </SocShell>
  );
}
