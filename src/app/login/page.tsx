"use client";

import { Suspense, useState } from "react";
import Link from "next/link";
import { signIn } from "next-auth/react";
import { useRouter, useSearchParams } from "next/navigation";
import { ArrowLeft, Lock } from "lucide-react";
import { TryDemoButton } from "@/components/TryDemoButton";
import { GodsEyeLogo } from "@/components/GodsEyeLogo";

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const callbackUrl = searchParams.get("callbackUrl") || "/console";

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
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
    <div className="w-full max-w-md space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-[#080e1c] p-8 shadow-2xl">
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
            <p className="text-xs text-slate-300">Log in to your account</p>
          </div>
        </div>

        <form onSubmit={onSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">
              Email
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

          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label className="block text-xs font-medium text-slate-300">
                Password
              </label>
              <Link
                href="/forgot-password"
                className="text-xs text-sky-400 hover:underline"
              >
                Forgot password?
              </Link>
            </div>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              placeholder="Enter password"
              className="w-full rounded-lg border border-slate-700 bg-[#04070f] px-3.5 py-2.5 text-sm text-white placeholder-slate-400 focus:border-sky-500 focus:outline-none"
            />
          </div>

          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60 transition-colors"
          >
            <Lock className="h-4 w-4" />
            {loading ? "Logging in..." : "Log In"}
          </button>
        </form>

        <div className="mt-4">
          <TryDemoButton
            label="Try Demo as Guest (Read-Only)"
            className="w-full py-2 text-xs"
          />
        </div>

        <div className="mt-4 border-t border-slate-800 pt-4 flex items-center justify-between text-xs text-slate-300">
          <span>Don&apos;t have an account?</span>
          <Link href="/register" className="text-sky-400 font-semibold hover:underline">
            Create Account
          </Link>
        </div>
      </div>

      <p className="text-center text-xs text-slate-300">
        Made With Love By Somesh Som Pattnaik
      </p>
    </div>
  );
}

export default function LoginPage() {
  return (
    <div className="min-h-screen flex items-center justify-center bg-[#04070f] p-4">
      <Suspense fallback={<div className="text-sm text-slate-300">Loading...</div>}>
        <LoginForm />
      </Suspense>
    </div>
  );
}
