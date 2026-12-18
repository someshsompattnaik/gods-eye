"use client";

import { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { signIn } from "next-auth/react";
import { useRouter, useSearchParams } from "next/navigation";
import { CheckCircle2, Eye, EyeOff, KeyRound, ShieldAlert, UserPlus } from "lucide-react";
import { AuthSplitShell } from "@/components/AuthSplitShell";
import { JobRoleCombobox } from "@/components/JobRoleCombobox";
import { NeonButton, NeonLink } from "@/components/ui/NeonButton";
import { GodsEye } from "@/components/GodsEye";

function getPasswordStrength(pw: string): { score: number; label: string; color: string } {
  if (!pw) return { score: 0, label: "EMPTY", color: "bg-slate-800" };
  let score = 0;
  if (pw.length >= 8) score += 1;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score += 1;
  if (/\d/.test(pw)) score += 1;
  if (/[^A-Za-z0-9]/.test(pw) || pw.length >= 12) score += 1;

  if (score <= 1) return { score: 1, label: "WEAK", color: "bg-[#FF3B5C]" };
  if (score === 2) return { score: 2, label: "FAIR", color: "bg-[#FF8A3D]" };
  if (score === 3) return { score: 3, label: "STRONG", color: "bg-[#FFD24A]" };
  return { score: 4, label: "ARMORED", color: "bg-[#3DDC97]" };
}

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
  const [jobTitle, setJobTitle] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const strength = getPasswordStrength(password);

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
        body: JSON.stringify({ token, name, contact, jobTitle, password }),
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
    <AuthSplitShell
      title="Complete Account"
      subtitle="GOD'S Eye Operator Initialization"
      backHref="/register"
      backLabel="Back to Sign Up"
      terminalLine="> EMAIL VERIFIED // CONFIGURING OPERATOR PROFILE..."
      scanning={loading || effectiveVerifying}
      glitchError={Boolean(error || effectiveTokenError)}
    >
      {effectiveVerifying ? (
        <div className="py-10 flex flex-col items-center gap-3 text-center">
          <GodsEye variant="loader" />
          <p className="font-mono text-xs text-[#7DD3FC]">VERIFYING ENCRYPTED INVITE TOKEN...</p>
        </div>
      ) : effectiveTokenError ? (
        <div className="space-y-4">
          <div className="rounded border border-[#FF3B5C]/45 bg-[#FF3B5C]/10 p-4 space-y-2">
            <div className="flex items-center gap-2 font-hud text-sm font-bold uppercase text-[#FF3B5C]">
              <ShieldAlert className="h-4 w-4 shrink-0" />
              Verification Link Unavailable
            </div>
            <p className="text-xs text-[#E6F1FF] leading-relaxed">{effectiveTokenError}</p>
          </div>
          <NeonLink href="/register" variant="primary" className="w-full py-2.5">
            Request New Verification Link
          </NeonLink>
        </div>
      ) : (
        <form onSubmit={onSubmit} className="space-y-4">
          <div className="flex items-center justify-between gap-2 rounded border border-[#3DDC97]/40 bg-[#3DDC97]/10 px-3.5 py-2.5 text-xs">
            <div className="flex items-center gap-2 min-w-0">
              <CheckCircle2 className="h-4 w-4 text-[#3DDC97] shrink-0" />
              <span className="font-mono text-white truncate">{verifiedEmail}</span>
            </div>
            <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#3DDC97] shrink-0">
              VERIFIED
            </span>
          </div>

          <div>
            <label className="block font-hud text-xs uppercase tracking-wider text-[#8FA9CC] mb-1.5">
              Full Name / Username
            </label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
              minLength={2}
              placeholder="Enter your full name"
              className="w-full rounded border border-sky-400/25 bg-[#020611]/90 px-3.5 py-2.5 font-mono text-sm text-[#E6F1FF] placeholder-[#8FA9CC]/60 focus:border-[#22D3EE] focus:outline-none"
            />
          </div>

          <div>
            <label className="block font-hud text-xs uppercase tracking-wider text-[#8FA9CC] mb-1.5">
              Job Role / Profession
            </label>
            <JobRoleCombobox
              value={jobTitle}
              onChange={setJobTitle}
              required
              placeholder="Search worldwide roles (SOC Analyst, IT, Pentester...)"
            />
          </div>

          <div>
            <label className="block font-hud text-xs uppercase tracking-wider text-[#8FA9CC] mb-1.5">
              Contact (Phone / Handle, optional)
            </label>
            <input
              type="text"
              value={contact}
              onChange={(e) => setContact(e.target.value)}
              placeholder="+91 ... or @handle"
              className="w-full rounded border border-sky-400/25 bg-[#020611]/90 px-3.5 py-2.5 font-mono text-sm text-[#E6F1FF] placeholder-[#8FA9CC]/60 focus:border-[#22D3EE] focus:outline-none"
            />
          </div>

          <div>
            <label className="block font-hud text-xs uppercase tracking-wider text-[#8FA9CC] mb-1.5">
              Password (min 8 characters)
            </label>
            <div className="relative">
              <input
                type={showPassword ? "text" : "password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                minLength={8}
                placeholder="••••••••"
                className="w-full rounded border border-sky-400/25 bg-[#020611]/90 pl-3.5 pr-10 py-2.5 font-mono text-sm text-[#E6F1FF] placeholder-[#8FA9CC]/60 focus:border-[#22D3EE] focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPassword((v) => !v)}
                aria-label={showPassword ? "Hide password" : "Show password"}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-[#8FA9CC] hover:text-[#22D3EE]"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
            {/* Segmented Energy Bar Password Strength Meter */}
            <div className="mt-2 space-y-1">
              <div className="grid grid-cols-4 gap-1.5">
                {[1, 2, 3, 4].map((seg) => (
                  <div
                    key={seg}
                    className={`h-1.5 rounded-full transition-colors ${
                      strength.score >= seg ? strength.color : "bg-slate-800"
                    }`}
                  />
                ))}
              </div>
              <div className="flex justify-between font-mono text-[10px] text-[#8FA9CC]">
                <span>ENERGY INTEGRITY</span>
                <span>{strength.label}</span>
              </div>
            </div>
          </div>

          <div>
            <label className="block font-hud text-xs uppercase tracking-wider text-[#8FA9CC] mb-1.5">
              Confirm Password
            </label>
            <input
              type={showPassword ? "text" : "password"}
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              required
              minLength={8}
              placeholder="••••••••"
              className="w-full rounded border border-sky-400/25 bg-[#020611]/90 px-3.5 py-2.5 font-mono text-sm text-[#E6F1FF] placeholder-[#8FA9CC]/60 focus:border-[#22D3EE] focus:outline-none"
            />
          </div>

          {error && (
            <div className="hud-chamfer-sm border border-[#FF3B5C]/55 bg-[#FF3B5C]/15 px-3 py-2 font-mono text-xs text-[#FF3B5C]">
              &gt; {error}
            </div>
          )}

          <div className="flex items-start gap-2.5 rounded border border-cyan-400/30 bg-[#1E90FF]/10 px-3.5 py-2.5 text-[11px] text-[#E6F1FF] leading-relaxed">
            <KeyRound className="h-4 w-4 text-[#22D3EE] shrink-0 mt-0.5" />
            <span>
              <strong className="text-[#7DD3FC]">Important:</strong> Once signed in, open{" "}
              <strong className="text-[#22D3EE]">API Key Vault</strong> to add your own API keys (NVD, AbuseIPDB, VirusTotal, abuse.ch, etc.) in order to use the platform.
            </span>
          </div>

          <NeonButton type="submit" variant="primary" disabled={loading} className="w-full py-2.5">
            <UserPlus className="h-4 w-4" />
            <span>{loading ? "Provisioning Account..." : "Create Account"}</span>
          </NeonButton>

          <div className="text-center pt-1">
            <Link href="/login" className="font-mono text-[11px] text-[#8FA9CC] hover:text-[#22D3EE]">
              Return to Log In
            </Link>
          </div>
        </form>
      )}
    </AuthSplitShell>
  );
}

export default function CompleteRegistrationPage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-[#020611] p-8 text-xs font-mono text-[#7DD3FC]">VERIFYING...</div>}>
      <CompleteRegistrationContent />
    </Suspense>
  );
}
