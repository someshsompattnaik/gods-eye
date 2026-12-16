import Link from "next/link";
import { Eye } from "lucide-react";
import { SciFiGlobeCanvas } from "@/components/SciFiGlobeCanvas";

export default function LandingPage() {
  return (
    <div className="relative min-h-screen flex flex-col bg-[#04070f] text-slate-100 overflow-hidden">
      {/* 3D Sci-Fi Background */}
      <SciFiGlobeCanvas />
      <div className="pointer-events-none fixed inset-0 bg-gradient-to-b from-[#04070f]/40 via-transparent to-[#04070f]/90" />

      {/* Minimal Header */}
      <header className="relative z-10 mx-auto w-full max-w-6xl flex items-center justify-between px-6 py-6">
        <Link href="/" className="flex items-center gap-2.5">
          <Eye className="h-5 w-5 text-sky-400" />
          <span className="text-base font-semibold tracking-wide text-white">
            GOD&apos;S Eye
          </span>
        </Link>

        <div className="flex items-center gap-3">
          <Link
            href="/login"
            className="rounded-lg px-4 py-2 text-sm font-medium text-slate-300 hover:text-white transition-colors"
          >
            Log In
          </Link>
          <Link
            href="/register"
            className="rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400 transition-colors"
          >
            Create Account
          </Link>
        </div>
      </header>

      {/* Clean Centered Hero */}
      <main className="relative z-10 flex-1 flex flex-col items-center justify-center px-6 text-center">
        <div className="max-w-xl space-y-6">
          <h1 className="text-4xl sm:text-6xl font-bold tracking-tight text-white">
            GOD&apos;S Eye
          </h1>

          <p className="text-base sm:text-lg text-slate-300 leading-relaxed">
            Monitor daily critical CVEs, CISA KEV advisories, and IP threat intelligence using your own API keys.
          </p>

          <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
            <Link
              href="/register"
              className="rounded-lg bg-sky-500 px-6 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400 transition-colors"
            >
              Create Account
            </Link>
            <Link
              href="/login"
              className="rounded-lg border border-slate-700 bg-slate-900/70 px-6 py-2.5 text-sm font-medium text-slate-200 hover:border-slate-500 hover:text-white transition-colors"
            >
              Log In
            </Link>
          </div>
        </div>
      </main>

      {/* Watermark Footer */}
      <footer className="relative z-10 py-6 text-center text-xs text-slate-500">
        Made With Love By Somesh Som Pattnaik
      </footer>
    </div>
  );
}
