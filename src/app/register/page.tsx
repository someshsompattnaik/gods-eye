"use client";

import { useState } from "react";
import Link from "next/link";
import { signIn } from "next-auth/react";
import { useRouter } from "next/navigation";
import { ArrowLeft, UserPlus } from "lucide-react";
import { GodsEyeLogo } from "@/components/GodsEyeLogo";

export default function RegisterPage() {
  const router = useRouter();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [contact, setContact] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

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
        body: JSON.stringify({ name, email, contact, password }),
      });

      const json = await res.json();
      if (!res.ok) {
        setError(json.error || "Registration failed");
        setLoading(false);
        return;
      }

      const loginRes = await signIn("credentials", {
        email,
        password,
        redirect: false,
      });

      if (loginRes?.error) {
        router.push("/login");
        return;
      }

      router.push("/account");
      router.refresh();
    } catch {
      setError("Network error while creating account.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#04070f] p-4">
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
              <p className="text-xs text-slate-300">Create your account</p>
            </div>
          </div>

          <form onSubmit={onSubmit} className="space-y-4">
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
                Email Address
              </label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                placeholder="you@company.com"
                className="w-full rounded-lg border border-slate-700 bg-[#04070f] px-3.5 py-2.5 text-sm text-white placeholder-slate-400 focus:border-sky-500 focus:outline-none"
              />
              <p className="mt-1 text-[11px] text-slate-300">
                Real mail-enabled domain required (fake, disposable, or non-MX domains are blocked).
              </p>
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
                placeholder="Create a strong password"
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
                placeholder="Repeat password"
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
              <UserPlus className="h-4 w-4" />
              {loading ? "Creating Account..." : "Create Account"}
            </button>
          </form>

          <div className="mt-5 border-t border-slate-800 pt-4 flex items-center justify-between text-xs text-slate-300">
            <span>Already have an account?</span>
            <Link href="/login" className="text-sky-400 font-semibold hover:underline">
              Log In
            </Link>
          </div>
        </div>

        <p className="text-center text-xs text-slate-300">
          Made With Love By Somesh Som Pattnaik
        </p>
      </div>
    </div>
  );
}
