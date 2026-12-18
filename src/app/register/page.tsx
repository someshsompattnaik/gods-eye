"use client";

import { useState } from "react";
import Link from "next/link";
import { ArrowLeft, CheckCircle2, KeyRound, Mail, RefreshCw, Send } from "lucide-react";
import { GodsEyeLogo } from "@/components/GodsEyeLogo";

export default function RegisterPage() {
  const [email, setEmail] = useState("");
  const [sentTo, setSentTo] = useState<string | null>(null);
  const [devSignupUrl, setDevSignupUrl] = useState<string | null>(null);
  const [devReason, setDevReason] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function requestSignupLink(targetEmail: string) {
    setError(null);
    setDevSignupUrl(null);
    setDevReason(null);
    setLoading(true);
    try {
      const res = await fetch("/api/auth/register/request", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: targetEmail }),
      });

      const json = await res.json();
      if (!res.ok) {
        setError(json.error || "Could not send verification link.");
        return;
      }

      setSentTo(json.email || targetEmail);
      if (json.devSignupUrl) {
        setDevSignupUrl(json.devSignupUrl);
        setDevReason(json.reason || null);
      }
    } catch {
      setError("Network error while sending verification email.");
    } finally {
      setLoading(false);
    }
  }

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    await requestSignupLink(email);
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#04070f] p-4">
      <div className="w-full max-w-md space-y-6">
        <div className="rounded-2xl border border-slate-800 bg-[#080e1c] p-6 sm:p-8 shadow-2xl">
          <Link
            href="/"
            className="inline-flex items-center gap-1.5 text-xs text-slate-300 hover:text-white mb-5"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back
          </Link>

          <div className="flex items-center gap-2.5 mb-6">
            <GodsEyeLogo className="h-8 w-8" />
            <div>
              <h1 className="text-lg font-bold text-white">GOD&apos;S Eye</h1>
              <p className="text-xs text-slate-300">Verify email to create your account</p>
            </div>
          </div>

          {!sentTo ? (
            <form onSubmit={onSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Email Address
                </label>
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                  placeholder="you@gmail.com or you@company.com"
                  className="w-full rounded-lg border border-slate-700 bg-[#04070f] px-3.5 py-2.5 text-sm text-white placeholder-slate-400 focus:border-sky-500 focus:outline-none"
                />
                <p className="mt-1.5 text-[11px] text-slate-300 leading-relaxed">
                  We&apos;ll send an account creation link to this inbox. Click the link in your email to enter your details and set a password.
                </p>
              </div>

              <div className="flex items-start gap-2.5 rounded-xl border border-sky-500/30 bg-sky-500/10 px-3.5 py-2.5 text-[11px] text-sky-100 leading-relaxed">
                <KeyRound className="h-4 w-4 text-sky-300 shrink-0 mt-0.5" />
                <span>
                  <strong className="text-white">Bring Your Own API Keys:</strong> After creating your account, you will need to add your own API keys (NVD, AbuseIPDB, VirusTotal, abuse.ch, etc.) in{" "}
                  <strong className="text-sky-300">API Keys &amp; Settings</strong> to use this platform.
                </span>
              </div>

              {error && (
                <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full flex items-center justify-center gap-2 rounded-lg bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50 transition-colors"
              >
                <Send className="h-4 w-4" />
                {loading ? "Sending Verification Link..." : "Send Account Creation Link"}
              </button>
            </form>
          ) : (
            <div className="space-y-4">
              <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-4 space-y-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
                  <CheckCircle2 className="h-4 w-4 shrink-0" />
                  Verification Link Sent
                </div>
                <p className="text-xs text-slate-200 leading-relaxed">
                  We sent an account creation link to{" "}
                  <strong className="font-mono text-white">{sentTo}</strong>. Open the email and click{" "}
                  <strong>Create My Account</strong> to continue.
                </p>
                <p className="text-[11px] text-slate-300">Link expires in 30 minutes.</p>
              </div>

              <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200 space-y-1">
                <div className="font-semibold text-amber-300">
                  Check Your SPAM / Junk Folder
                </div>
                <p className="text-[11px] text-amber-100/90 leading-relaxed">
                  If the email isn&apos;t in your main inbox within 1 minute, check your{" "}
                  <strong className="text-white">SPAM / Junk</strong> or{" "}
                  <strong className="text-white">Promotions</strong> folder and mark it{" "}
                  <strong className="text-white">&ldquo;Not spam&rdquo;</strong> so the signup link is clickable.
                </p>
              </div>

              {devSignupUrl && (
                <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-3.5 text-xs space-y-1.5">
                  <div className="font-semibold text-amber-300">Local Dev Shortcut</div>
                  {devReason && <p className="text-[11px] text-amber-200">{devReason}</p>}
                  <Link
                    href={devSignupUrl}
                    className="inline-flex items-center gap-1.5 font-mono text-sky-300 underline break-all"
                  >
                    <Mail className="h-3.5 w-3.5 shrink-0" />
                    Open Verification Signup Page →
                  </Link>
                </div>
              )}

              {error && (
                <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                  {error}
                </div>
              )}

              <div className="flex flex-col sm:flex-row gap-2">
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => requestSignupLink(sentTo)}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-[#04070f] px-3 py-2 text-xs font-medium text-slate-200 hover:border-sky-500 disabled:opacity-50"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
                  Resend Link
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setSentTo(null);
                    setDevSignupUrl(null);
                    setError(null);
                  }}
                  className="flex-1 rounded-lg border border-slate-700 bg-[#04070f] px-3 py-2 text-xs font-medium text-slate-300 hover:text-white"
                >
                  Use Different Email
                </button>
              </div>
            </div>
          )}

          <div className="mt-6 border-t border-slate-800 pt-4 flex items-center justify-between text-xs text-slate-300">
            <span>Already have an account?</span>
            <Link href="/login" className="text-sky-400 hover:text-sky-300 font-medium">
              Log In
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
