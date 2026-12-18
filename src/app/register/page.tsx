"use client";

import { useState } from "react";
import Link from "next/link";
import { CheckCircle2, KeyRound, Mail, RefreshCw, Send } from "lucide-react";
import { AuthSplitShell } from "@/components/AuthSplitShell";
import { TryDemoButton } from "@/components/TryDemoButton";
import { NeonButton } from "@/components/ui/NeonButton";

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
    <AuthSplitShell
      title="Create Account"
      subtitle="Verify email to unlock operator access"
      terminalLine="> VERIFYING DOMAIN MX & ISSUING INVITE..."
      scanning={loading}
      glitchError={Boolean(error)}
    >
      {!sentTo ? (
        <form onSubmit={onSubmit} className="space-y-4">
          <div>
            <label className="block font-hud text-xs uppercase tracking-wider text-[#8FA9CC] mb-1.5">
              Email Address
            </label>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
              placeholder="you@gmail.com or you@company.com"
              className="w-full rounded border border-sky-400/25 bg-[#020611]/90 px-3.5 py-2.5 font-mono text-sm text-[#E6F1FF] placeholder-[#8FA9CC]/60 focus:border-[#22D3EE] focus:shadow-[0_2px_14px_rgba(34,211,238,0.28)] focus:outline-none"
            />
            <p className="mt-1.5 text-[11px] text-[#8FA9CC] leading-relaxed">
              We&apos;ll send an account creation link to this inbox. Click it to set your details and password.
            </p>
          </div>

          <div className="flex items-start gap-2.5 rounded border border-cyan-400/30 bg-[#1E90FF]/10 px-3.5 py-2.5 text-[11px] text-[#E6F1FF] leading-relaxed">
            <KeyRound className="h-4 w-4 text-[#22D3EE] shrink-0 mt-0.5" />
            <span>
              <strong className="text-[#7DD3FC]">Bring Your Own API Keys:</strong> After creating your account, add your own API keys (NVD, AbuseIPDB, VirusTotal, abuse.ch, etc.) in{" "}
              <strong className="text-[#22D3EE]">API Key Vault</strong> to use this platform.
            </span>
          </div>

          {error && (
            <div className="hud-chamfer-sm border border-[#FF3B5C]/55 bg-[#FF3B5C]/15 px-3 py-2 font-mono text-xs text-[#FF3B5C]">
              &gt; {error}
            </div>
          )}

          <NeonButton type="submit" variant="primary" disabled={loading} className="w-full py-2.5">
            <Send className="h-4 w-4" />
            <span>{loading ? "Dispatching Link..." : "Send Account Creation Link"}</span>
          </NeonButton>

          <TryDemoButton
            label="Continue as Guest Demo"
            variant="ghost"
            className="w-full py-2 text-xs"
          />
        </form>
      ) : (
        <div className="space-y-4">
          <div className="rounded border border-[#3DDC97]/40 bg-[#3DDC97]/10 p-4 space-y-2">
            <div className="flex items-center gap-2 font-hud text-sm font-bold uppercase tracking-wider text-[#3DDC97]">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              Verification Link Dispatched
            </div>
            <p className="text-xs text-[#E6F1FF] leading-relaxed">
              Account creation link sent to{" "}
              <strong className="font-mono text-[#7DD3FC]">{sentTo}</strong>. Open the email and click{" "}
              <strong>Create My Account</strong> to continue.
            </p>
            <p className="font-mono text-[11px] text-[#8FA9CC]">Expires in 30 minutes.</p>
          </div>

          <div className="rounded border border-[#FFD24A]/45 bg-[#FFD24A]/10 px-4 py-3 text-xs text-[#FFD24A] space-y-1">
            <div className="font-hud text-xs uppercase tracking-wider font-bold text-[#FFD24A]">
              Check Your SPAM / Junk Folder
            </div>
            <p className="text-[11px] text-[#E6F1FF]/90 leading-relaxed">
              If the email isn&apos;t in your main inbox within 1 minute, check your{" "}
              <strong className="text-white">SPAM / Junk</strong> or{" "}
              <strong className="text-white">Promotions</strong> folder and mark it{" "}
              <strong className="text-white">&ldquo;Not spam&rdquo;</strong> so the signup link is clickable.
            </p>
          </div>

          {devSignupUrl && (
            <div className="rounded border border-cyan-400/35 bg-[#1E90FF]/10 p-3.5 text-xs space-y-1.5">
              <div className="font-mono font-semibold text-[#7DD3FC]">LOCAL DEV SHORTCUT</div>
              {devReason && <p className="text-[11px] text-[#8FA9CC]">{devReason}</p>}
              <Link
                href={devSignupUrl}
                className="inline-flex items-center gap-1.5 font-mono text-[#22D3EE] underline break-all"
              >
                <Mail className="h-3.5 w-3.5 shrink-0" />
                Open Verification Signup Page →
              </Link>
            </div>
          )}

          {error && (
            <div className="hud-chamfer-sm border border-[#FF3B5C]/55 bg-[#FF3B5C]/15 px-3 py-2 font-mono text-xs text-[#FF3B5C]">
              &gt; {error}
            </div>
          )}

          <div className="flex flex-col sm:flex-row gap-2">
            <NeonButton
              type="button"
              variant="outline"
              disabled={loading}
              onClick={() => requestSignupLink(sentTo)}
              className="flex-1"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              <span>Resend Link</span>
            </NeonButton>
            <NeonButton
              type="button"
              variant="ghost"
              onClick={() => {
                setSentTo(null);
                setDevSignupUrl(null);
                setError(null);
              }}
              className="flex-1"
            >
              <span>Different Email</span>
            </NeonButton>
          </div>
        </div>
      )}

      <div className="mt-5 border-t border-sky-400/20 pt-4 flex items-center justify-between text-xs text-[#8FA9CC]">
        <span>Already registered?</span>
        <Link href="/login" className="font-hud uppercase tracking-wider text-[#22D3EE] font-semibold hover:underline">
          Log In
        </Link>
      </div>
    </AuthSplitShell>
  );
}
