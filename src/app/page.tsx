import Link from "next/link";
import { Database, KeyRound, Search, ShieldAlert } from "lucide-react";
import { SciFiGlobeCanvas } from "@/components/SciFiGlobeCanvas";
import { LandingShowcase } from "@/components/LandingShowcase";
import { TryDemoButton } from "@/components/TryDemoButton";
import { GodsEyeLogo } from "@/components/GodsEyeLogo";

const FEATURES = [
  {
    icon: ShieldAlert,
    title: "Daily CVE, CISA KEV & EPSS Surveillance",
    description:
      "Continuously pulls NVD 2.0 vulnerabilities (2,000/page pagination), cross-checks active CISA KEV exploits and FIRST EPSS scores, and highlights affected vendors & products.",
    accent: "text-rose-400 border-rose-500/30 bg-rose-500/10",
  },
  {
    icon: Search,
    title: "Deep IP & IOC Triage",
    description:
      "Inspects ASN, RIR, BGP routing, Shodan InternetDB open ports & CVEs, transparent Risk Score Breakdowns, and optional AbuseIPDB, VirusTotal, GreyNoise, and OTX lookups.",
    accent: "text-sky-400 border-sky-500/30 bg-sky-500/10",
  },
  {
    icon: Database,
    title: "Threat Feeds & 500-IOC Excel Reports",
    description:
      "Aggregates ThreatFox, URLhaus, MalwareBazaar, Feodo Tracker, Spamhaus DROP, OpenPhish, and Phishing Army using Public Suffix List classification and defanged .xlsx exports.",
    accent: "text-emerald-400 border-emerald-500/30 bg-emerald-500/10",
  },
  {
    icon: KeyRound,
    title: "Encrypted BYOK Vault & Neon Storage",
    description:
      "Per-analyst accounts with salted scrypt authentication, Resend email alerts & password resets, AES-256-GCM encrypted API key storage, and Neon Serverless PostgreSQL.",
    accent: "text-amber-300 border-amber-500/30 bg-amber-500/10",
  },
];

export default function LandingPage() {
  return (
    <div className="relative min-h-screen flex flex-col bg-[#04070f] text-slate-100 overflow-x-hidden">
      {/* 3D Sci-Fi Background */}
      <SciFiGlobeCanvas />
      <div className="pointer-events-none fixed inset-0 bg-gradient-to-b from-[#04070f]/45 via-transparent to-[#04070f]/95" />

      {/* Header */}
      <header className="relative z-10 mx-auto w-full max-w-6xl flex flex-wrap items-center justify-between gap-2.5 px-4 py-4 sm:px-6 sm:py-6">
        <Link href="/" className="flex items-center gap-2">
          <GodsEyeLogo className="h-6 w-6 sm:h-7 sm:w-7" />
          <span className="text-sm sm:text-base font-semibold tracking-wide text-white">
            GOD&apos;S Eye
          </span>
        </Link>

        <div className="flex items-center gap-1.5 sm:gap-2.5">
          <TryDemoButton label="Try Demo" className="px-2.5 py-1.5 text-[11px] sm:px-3.5 sm:py-2 sm:text-sm" />
          <Link
            href="/login"
            className="rounded-lg px-2.5 py-1.5 text-[11px] sm:px-3.5 sm:py-2 sm:text-sm font-medium text-slate-200 hover:text-white transition-colors"
          >
            Log In
          </Link>
          <Link
            href="/register"
            className="rounded-lg bg-sky-500 px-2.5 py-1.5 text-[11px] sm:px-3.5 sm:py-2 sm:text-sm font-semibold text-slate-950 hover:bg-sky-400 transition-colors"
          >
            Create Account
          </Link>
        </div>
      </header>

      {/* Clean Centered Hero */}
      <section className="relative z-10 flex flex-col items-center justify-center px-4 sm:px-6 py-16 sm:py-32 text-center">
        <div className="max-w-xl space-y-6">
          <h1 className="text-4xl sm:text-6xl font-bold tracking-tight text-white">
            GOD&apos;S Eye
          </h1>

          <p className="text-base sm:text-lg text-slate-200 leading-relaxed">
            Monitor daily critical CVEs, CISA KEV advisories, and IP threat intelligence using your own API keys.
          </p>

          <blockquote className="pt-4 space-y-1.5">
            <p className="text-sm sm:text-base italic text-sky-300">
              &ldquo;I see a suit of armor around the world.&rdquo;
            </p>
            <footer className="text-xs tracking-wide text-slate-300">
              — Tony Stark
            </footer>
          </blockquote>
        </div>
      </section>

      {/* Four Core Features */}
      <section className="relative z-10 mx-auto w-full max-w-6xl px-6 py-12 space-y-6">
        <div className="text-center space-y-2">
          <h2 className="text-2xl sm:text-3xl font-bold text-white">
            Built for Fast Daily SOC Triage
          </h2>
          <p className="text-sm text-slate-300 max-w-2xl mx-auto">
            Four focused security workflows unified inside a single Neon PostgreSQL &amp; Vercel console.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {FEATURES.map((feat) => {
            const Icon = feat.icon;
            return (
              <div
                key={feat.title}
                className="rounded-2xl border border-slate-800 bg-[#080e1c]/90 backdrop-blur p-6 space-y-3"
              >
                <div
                  className={`inline-flex h-10 w-10 items-center justify-center rounded-xl border ${feat.accent}`}
                >
                  <Icon className="h-5 w-5" />
                </div>
                <h3 className="text-base font-semibold text-white">{feat.title}</h3>
                <p className="text-sm text-slate-300 leading-relaxed">
                  {feat.description}
                </p>
              </div>
            );
          })}
        </div>
      </section>

      {/* Product Screenshots Showcase */}
      <section className="relative z-10 mx-auto w-full max-w-6xl px-6 py-12 space-y-6">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="space-y-1.5">
            <h2 className="text-2xl sm:text-3xl font-bold text-white">
              Inside GOD&apos;S Eye
            </h2>
            <p className="text-sm text-slate-300">
              Switch tabs to inspect live CVE prioritization, IP score breakdowns, threat feeds, and malware hashes.
            </p>
          </div>
          <TryDemoButton label="Try Demo as Guest" />
        </div>

        <LandingShowcase />
      </section>

      {/* Bottom Demo CTA */}
      <section className="relative z-10 mx-auto w-full max-w-4xl px-6 py-12">
        <div className="rounded-2xl border border-sky-500/35 bg-[#080e1c]/95 p-8 text-center space-y-4">
          <h2 className="text-xl sm:text-2xl font-bold text-white">
            Explore the Live Console Now
          </h2>
          <p className="text-sm text-slate-300 max-w-xl mx-auto">
            Launch straight into the read-only Guest Demo to browse real CVEs, CISA KEV advisories, Threat Feeds, and run live Tier-1 IP/DNS lookups—no account needed.
          </p>
          <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
            <TryDemoButton label="Try Demo" />
            <Link
              href="/register"
              className="rounded-lg bg-sky-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400 transition-colors"
            >
              Create Account
            </Link>
          </div>
        </div>
      </section>

      {/* Watermark Footer */}
      <footer className="relative z-10 py-8 text-center text-xs text-slate-300">
        Made With Love By Somesh Som Pattnaik
      </footer>
    </div>
  );
}
