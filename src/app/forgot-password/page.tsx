"use client";

import { useState } from "react";
import Link from "next/link";
import { ArrowLeft, Mail } from "lucide-react";
import { GodsEyeLogo } from "@/components/GodsEyeLogo";

export default function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [devResetUrl, setDevResetUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setMessage(null);
    setDevResetUrl(null);
    setLoading(true);

    try {
      const res = await fetch("/api/auth/forgot-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email }),
      });
      const json = await res.json();
      if (!res.ok) {
        setError(json.error || "Failed to send reset link");
      } else {
        setMessage(json.message);
        if (json.devResetUrl) {
          setDevResetUrl(json.devResetUrl);
        }
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#04070f] p-4">
      <div className="w-full max-w-md space-y-6">
        <div className="rounded-2xl border border-slate-800 bg-[#080e1c] p-8 shadow-2xl">
          <Link
            href="/login"
            className="inline-flex items-center gap-1.5 text-xs text-slate-300 hover:text-white mb-5"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Log In
          </Link>

          <div className="flex items-center gap-2.5 mb-6">
            <GodsEyeLogo className="h-8 w-8" />
            <div>
              <h1 className="text-lg font-bold text-white">Reset Password</h1>
              <p className="text-xs text-slate-300">GOD&apos;S Eye Account Recovery</p>
            </div>
          </div>

          <form onSubmit={onSubmit} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Account Email
              </label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                placeholder="you@example.com"
                className="w-full rounded-lg border border-slate-700 bg-[#04070f] px-3.5 py-2.5 text-sm text-white placeholder-slate-400 focus:border-sky-500 focus:outline-none"
              />
            </div>

            {error && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                {error}
              </div>
            )}

            {message && (
              <div className="rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-2.5 text-xs text-sky-200 space-y-2">
                <div>{message}</div>
                <div className="text-[11px] text-amber-200">
                  Tip: Check your <strong>SPAM / Junk</strong> folder if you don&apos;t see it in your main inbox.
                </div>
                {devResetUrl && (
                  <div>
                    <Link
                      href={devResetUrl}
                      className="font-mono underline text-sky-300 break-all"
                    >
                      Open Local Reset Link &rarr;
                    </Link>
                  </div>
                )}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60 transition-colors"
            >
              <Mail className="h-4 w-4" />
              {loading ? "Sending..." : "Send Password Reset Link"}
            </button>
          </form>
        </div>

        <p className="text-center text-xs text-slate-300">
          Made With Love By Somesh Som Pattnaik
        </p>
      </div>
    </div>
  );
}
