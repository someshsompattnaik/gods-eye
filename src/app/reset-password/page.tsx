"use client";

import { Suspense, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { KeyRound } from "lucide-react";
import { AuthSplitShell } from "@/components/AuthSplitShell";
import { NeonButton } from "@/components/ui/NeonButton";

function ResetForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const token = searchParams.get("token") || "";

  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [loading, setLoading] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    if (!token) {
      setError("Missing password reset token.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setLoading(true);
    try {
      const res = await fetch("/api/auth/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token, newPassword }),
      });
      const json = await res.json();
      if (!res.ok) {
        setError(json.error || "Password reset failed.");
      } else {
        setDone(true);
        setTimeout(() => {
          router.push("/login");
        }, 1200);
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <AuthSplitShell
      title="Choose New Password"
      subtitle="GOD'S Eye Credential Recovery"
      backHref="/login"
      backLabel="Back to Log In"
      terminalLine="> ROTATING SCRYPT PASSWORD HASH..."
      scanning={loading}
      glitchError={Boolean(error)}
    >
      <form onSubmit={onSubmit} className="space-y-4">
        <div>
          <label className="block font-hud text-xs uppercase tracking-wider text-[#8FA9CC] mb-1.5">
            New Password (min 8 chars)
          </label>
          <input
            type="password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            required
            minLength={8}
            className="w-full rounded border border-sky-400/25 bg-[#020611]/90 px-3.5 py-2.5 font-mono text-sm text-[#E6F1FF] focus:border-[#22D3EE] focus:outline-none"
          />
        </div>

        <div>
          <label className="block font-hud text-xs uppercase tracking-wider text-[#8FA9CC] mb-1.5">
            Confirm New Password
          </label>
          <input
            type="password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            required
            minLength={8}
            className="w-full rounded border border-sky-400/25 bg-[#020611]/90 px-3.5 py-2.5 font-mono text-sm text-[#E6F1FF] focus:border-[#22D3EE] focus:outline-none"
          />
        </div>

        {error && (
          <div className="hud-chamfer-sm border border-[#FF3B5C]/55 bg-[#FF3B5C]/15 px-3 py-2 font-mono text-xs text-[#FF3B5C]">
            &gt; {error}
          </div>
        )}

        {done && (
          <div className="hud-chamfer-sm border border-[#3DDC97]/45 bg-[#3DDC97]/15 px-3 py-2 font-mono text-xs text-[#3DDC97]">
            &gt; CREDENTIALS UPDATED. REDIRECTING TO LOG IN...
          </div>
        )}

        <NeonButton type="submit" variant="primary" disabled={loading} className="w-full py-2.5">
          <KeyRound className="h-4 w-4" />
          <span>{loading ? "Updating..." : "Update Password"}</span>
        </NeonButton>

        <div className="text-center pt-1">
          <Link href="/login" className="font-mono text-[11px] text-[#8FA9CC] hover:text-[#22D3EE]">
            Return to Log In
          </Link>
        </div>
      </form>
    </AuthSplitShell>
  );
}

export default function ResetPasswordPage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-[#020611] p-8 text-xs font-mono text-[#7DD3FC]">LOADING...</div>}>
      <ResetForm />
    </Suspense>
  );
}
