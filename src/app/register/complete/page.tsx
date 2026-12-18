"use client";

import { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { signIn } from "next-auth/react";
import { useRouter, useSearchParams } from "next/navigation";
import { ArrowLeft, CheckCircle2, KeyRound, ShieldAlert, UserPlus } from "lucide-react";
import { GodsEyeLogo } from "@/components/GodsEyeLogo";

function CompleteRegistrationContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const token = searchParams.get("token") || "";

  const [verifying, setVerifying] = useState(Boolean(token));
  const [verifiedEmail, setVerifiedEmail] = useState<string | null>(null);
  const [tokenError, setTokenError] = useState<string | null>(null);

  const effectiveVerifying = Boolean(token) && verifying;
  const effectiveTokenError = !token
    ? "Missing account verification token. Please request a new signup link."
    : tokenError;

  const [name, setName] = useState("");
  const [contact, setContact] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!token) return;
    let active = true;

    fetch(`/api/auth/register/verify?token=${encodeURIComponent(token)}`, {
      cache: "no-store",
    })
      .then(async (res) => {
        const json = await res.json();
        if (!active) return;
        if (!res.ok || !json.valid) {
          setTokenError(json.error || "This account creation link is invalid or has expired.");
        } else {
          setVerifiedEmail(json.email);
        }
      })
      .catch(() => {
        if (active) setTokenError("Could not verify your signup link. Please try again.");
      })
      .finally(() => {
        if (active) setVerifying(false);
      });

    return () => {
      active = false;
    };
  }, [token]);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setLoading(true);
    try {
      const res = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token, name, contact, password }),
      });

      const json = await res.json();
      if (!res.ok) {
        setError(json.error || "Registration failed.");
        setLoading(false);
        return;
      }

      if (verifiedEmail) {
        const loginRes = await signIn("credentials", {
          email: verifiedEmail,
          password,
          redirect: false,
        });
        if (loginRes?.error) {
          router.push("/login");
          return;
        }
      }

      router.push("/account");
      router.refresh();
    } catch {
      setError("Network error while completing account creation.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#04070f] p-4">
      <div className="w-full max-w-md space-y-6">
        <div className="rounded-2xl border border-slate-800 bg-[#080e1c] p-6 sm:p-8 shadow-2xl">
          <Link
            href="/register"
            className="inline-flex items-center gap-1.5 text-xs text-slate-300 hover:text-white mb-5"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Sign Up
          </Link>

          <div className="flex items-center gap-2.5 mb-6">
            <GodsEyeLogo className="h-8 w-8" />
            <div>
              <h1 className="text-lg font-bold text-white">Complete Your Account</h1>
              <p className="text-xs text-slate-300">GOD&apos;S Eye Operator Registration</p>
            </div>
          </div>

          {effectiveVerifying ? (
            <div className="py-10 text-center text-xs text-slate-300 animate-pulse">
              Verifying your email link...
            </div>
          ) : effectiveTokenError ? (
            <div className="space-y-4">
              <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 space-y-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-rose-300">
                  <ShieldAlert className="h-4 w-4 shrink-0" />
                  Verification Link Unavailable
                </div>
                <p className="text-xs text-slate-200 leading-relaxed">{effectiveTokenError}</p>
              </div>
              <Link
                href="/register"
                className="block w-full text-center rounded-lg bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400 transition-colors"
              >
                Request New Verification Link
              </Link>
            </div>
          ) : (
            <form onSubmit={onSubmit} className="space-y-4">
              <div className="flex items-center justify-between gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2.5 text-xs">
                <div className="flex items-center gap-2 min-w-0">
                  <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                  <span className="font-mono text-white truncate">{verifiedEmail}</span>
                </div>
                <span className="text-[10px] font-semibold uppercase tracking-wide text-emerald-300 shrink-0">
                  Verified
                </span>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Full Name / Username
                </label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  required
                  minLength={2}
                  placeholder="Enter your full name"
                  className="w-full rounded-lg border border-slate-700 bg-[#04070f] px-3.5 py-2.5 text-sm text-white placeholder-slate-400 focus:border-sky-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Contact (Phone / Handle, optional)
                </label>
                <input
                  type="text"
                  value={contact}
                  onChange={(e) => setContact(e.target.value)}
                  placeholder="+91 ... or @handle"
                  className="w-full rounded-lg border border-slate-700 bg-[#04070f] px-3.5 py-2.5 text-sm text-white placeholder-slate-400 focus:border-sky-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Password (min 8 characters)
                </label>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  minLength={8}
                  placeholder="••••••••"
                  className="w-full rounded-lg border border-slate-700 bg-[#04070f] px-3.5 py-2.5 text-sm text-white placeholder-slate-400 focus:border-sky-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Confirm Password
                </label>
                <input
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                  minLength={8}
                  placeholder="••••••••"
                  className="w-full rounded-lg border border-slate-700 bg-[#04070f] px-3.5 py-2.5 text-sm text-white placeholder-slate-400 focus:border-sky-500 focus:outline-none"
                />
              </div>

              {error && (
                <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                  {error}
                </div>
              )}

              <div className="flex items-start gap-2.5 rounded-xl border border-sky-500/30 bg-sky-500/10 px-3.5 py-2.5 text-[11px] text-sky-100 leading-relaxed">
                <KeyRound className="h-4 w-4 text-sky-300 shrink-0 mt-0.5" />
                <span>
                  <strong className="text-white">Important:</strong> Once signed in, head to{" "}
                  <strong className="text-sky-300">API Keys &amp; Settings</strong> to add your own API keys (NVD, AbuseIPDB, VirusTotal, abuse.ch, etc.) in order to use the platform.
                </span>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full flex items-center justify-center gap-2 rounded-lg bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50 transition-colors"
              >
                <UserPlus className="h-4 w-4" />
                {loading ? "Creating Account..." : "Create Account"}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}

export default function CompleteRegistrationPage() {
  return (
    <Suspense
      fallback={
        <div className="min-h-screen flex items-center justify-center bg-[#04070f] text-xs text-slate-300">
          Loading registration verification...
        </div>
      }
    >
      <CompleteRegistrationContent />
    </Suspense>
  );
}
