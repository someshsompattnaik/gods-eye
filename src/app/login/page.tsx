"use client";

import { Suspense, useState } from "react";
import Link from "next/link";
import { signIn } from "next-auth/react";
import { useRouter, useSearchParams } from "next/navigation";
import { Eye, EyeOff, Lock } from "lucide-react";
import { AuthSplitShell } from "@/components/AuthSplitShell";
import { TryDemoButton } from "@/components/TryDemoButton";
import { NeonButton } from "@/components/ui/NeonButton";

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const callbackUrl = searchParams.get("callbackUrl") || "/console";

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);

    const res = await signIn("credentials", {
      email,
      password,
      redirect: false,
    });

    setLoading(false);
    if (res?.error) {
      setError("Invalid email or password.");
      return;
    }

    router.push(callbackUrl);
    router.refresh();
  }

  return (
    <AuthSplitShell
      title="GOD'S Eye"
      subtitle="Authenticate operator session"
      terminalLine="> INITIALIZING SECURE SESSION..."
      scanning={loading}
      glitchError={Boolean(error)}
    >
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
            placeholder="operator@domain.com"
            className="w-full rounded border border-sky-400/25 bg-[#020611]/90 px-3.5 py-2.5 font-mono text-sm text-[#E6F1FF] placeholder-[#8FA9CC]/60 focus:border-[#22D3EE] focus:shadow-[0_2px_14px_rgba(34,211,238,0.28)] focus:outline-none"
          />
        </div>

        <div>
          <div className="flex items-center justify-between mb-1.5">
            <label className="block font-hud text-xs uppercase tracking-wider text-[#8FA9CC]">
              Password
            </label>
            <Link
              href="/forgot-password"
              className="font-mono text-[11px] text-[#7DD3FC] hover:text-[#22D3EE] hover:underline"
            >
              Forgot password?
            </Link>
          </div>
          <div className="relative">
            <input
              type={showPassword ? "text" : "password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              placeholder="Enter password"
              className="w-full rounded border border-sky-400/25 bg-[#020611]/90 pl-3.5 pr-10 py-2.5 font-mono text-sm text-[#E6F1FF] placeholder-[#8FA9CC]/60 focus:border-[#22D3EE] focus:shadow-[0_2px_14px_rgba(34,211,238,0.28)] focus:outline-none"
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
        </div>

        {error && (
          <div className="hud-chamfer-sm border border-[#FF3B5C]/55 bg-[#FF3B5C]/15 px-3 py-2 font-mono text-xs text-[#FF3B5C]">
            &gt; ACCESS DENIED: {error}
          </div>
        )}

        <NeonButton type="submit" variant="primary" disabled={loading} className="w-full py-2.5">
          <Lock className="h-4 w-4" />
          <span>{loading ? "Scanning Identity..." : "Log In"}</span>
        </NeonButton>
      </form>

      <div className="mt-3">
        <TryDemoButton
          label="Continue as Guest Demo"
          variant="ghost"
          className="w-full py-2 text-xs"
        />
      </div>

      <div className="mt-5 border-t border-sky-400/20 pt-4 flex items-center justify-between text-xs text-[#8FA9CC]">
        <span>No operator credentials?</span>
        <Link href="/register" className="font-hud uppercase tracking-wider text-[#22D3EE] font-semibold hover:underline">
          Create Account
        </Link>
      </div>
    </AuthSplitShell>
  );
}

export default function LoginPage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-[#020611] p-8 text-xs font-mono text-[#7DD3FC]">INITIALIZING...</div>}>
      <LoginForm />
    </Suspense>
  );
}
