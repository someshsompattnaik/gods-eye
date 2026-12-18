"use client";

import { useState } from "react";
import Link from "next/link";
import { Mail } from "lucide-react";
import { AuthSplitShell } from "@/components/AuthSplitShell";
import { NeonButton } from "@/components/ui/NeonButton";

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
    <AuthSplitShell
      title="Reset Password"
      subtitle="GOD'S Eye Account Recovery"
      backHref="/login"
      backLabel="Back to Log In"
      terminalLine="> DISPATCHING ENCRYPTED RECOVERY TOKEN..."
      scanning={loading}
      glitchError={Boolean(error)}
    >
      <form onSubmit={onSubmit} className="space-y-4">
        <div>
          <label className="block font-hud text-xs uppercase tracking-wider text-[#8FA9CC] mb-1.5">
            Account Email
          </label>
          <input
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
            placeholder="you@example.com"
            className="w-full rounded border border-sky-400/25 bg-[#020611]/90 px-3.5 py-2.5 font-mono text-sm text-[#E6F1FF] placeholder-[#8FA9CC]/60 focus:border-[#22D3EE] focus:outline-none"
          />
        </div>

        {error && (
          <div className="hud-chamfer-sm border border-[#FF3B5C]/55 bg-[#FF3B5C]/15 px-3 py-2 font-mono text-xs text-[#FF3B5C]">
            &gt; {error}
          </div>
        )}

        {message && (
          <div className="rounded border border-cyan-400/40 bg-[#1E90FF]/15 px-3.5 py-3 text-xs text-[#E6F1FF] space-y-2">
            <div>{message}</div>
            <div className="text-[11px] text-[#FFD24A]">
              Tip: Check your <strong>SPAM / Junk</strong> folder if you don&apos;t see it in your main inbox.
            </div>
            {devResetUrl && (
              <div>
                <Link
                  href={devResetUrl}
                  className="font-mono underline text-[#22D3EE] break-all"
                >
                  Open Local Reset Link &rarr;
                </Link>
              </div>
            )}
          </div>
        )}

        <NeonButton type="submit" variant="primary" disabled={loading} className="w-full py-2.5">
          <Mail className="h-4 w-4" />
          <span>{loading ? "Dispatching..." : "Send Password Reset Link"}</span>
        </NeonButton>
      </form>
    </AuthSplitShell>
  );
}
