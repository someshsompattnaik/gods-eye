import Link from "next/link";
import { ArrowRight, Database, KeyRound, Search, ShieldAlert } from "lucide-react";
import { GodsEye } from "@/components/GodsEye";
import { OrbitalEarthHero } from "@/components/OrbitalEarthHero";
import { SpaceStarfield } from "@/components/SpaceStarfield";
import { LandingShowcase } from "@/components/LandingShowcase";
import { TryDemoButton } from "@/components/TryDemoButton";
import { GlassCard } from "@/components/ui/GlassCard";
import { NeonLink } from "@/components/ui/NeonButton";
import { DecryptedText } from "@/components/motion/DecryptedText";
import { CountUpStat } from "@/components/motion/CountUpStat";
import { MotionProvider, RevealBlock } from "@/components/motion/MotionPrimitives";

const FEATURES = [
  {
    icon: ShieldAlert,
    title: "CVE, CISA KEV & EPSS Surveillance",
    description:
      "Continuously pulls NVD 2.0 vulnerabilities (2,000/page pagination), cross-checks active CISA KEV exploits and FIRST EPSS exploit probabilities, and maps affected vendors & products.",
    accent: "text-[#FF3B5C] border-[#FF3B5C]/40 bg-[#FF3B5C]/10",
    glow: "rgba(255, 59, 92, 0.18)",
  },
  {
    icon: Search,
    title: "Deep IP & IOC Triage",
    description:
      "Inspects ASN, RIR, BGP routing, Shodan InternetDB open ports & CVEs, transparent Risk Score Breakdowns, and optional AbuseIPDB, VirusTotal, GreyNoise, and OTX lookups.",
    accent: "text-[#22D3EE] border-cyan-400/40 bg-cyan-400/10",
    glow: "rgba(34, 211, 238, 0.18)",
  },
  {
    icon: Database,
    title: "Threat Feeds & 500-IOC Excel Reports",
    description:
      "Aggregates ThreatFox, URLhaus, MalwareBazaar, Feodo Tracker, Spamhaus DROP, OpenPhish, and Phishing Army with Public Suffix List classification and defanged .xlsx exports.",
    accent: "text-[#3DDC97] border-[#3DDC97]/40 bg-[#3DDC97]/10",
    glow: "rgba(61, 220, 151, 0.16)",
  },
  {
    icon: KeyRound,
    title: "Encrypted BYOK Vault & Neon Storage",
    description:
      "Per-analyst accounts with salted scrypt authentication, email verification & password resets, AES-256-GCM encrypted API key vault, and Neon Serverless PostgreSQL.",
    accent: "text-[#FFD24A] border-[#FFD24A]/40 bg-[#FFD24A]/10",
    glow: "rgba(255, 210, 74, 0.16)",
  },
];

export default function LandingPage() {
  return (
    <MotionProvider>
      <div className="relative min-h-screen flex flex-col bg-[#000105] text-[#E6F1FF] overflow-x-hidden">
        {/* Continuous Full-Screen Moving & Illuminating Starfield Across Entire Page */}
        <SpaceStarfield />

        {/* Full-Viewport First Screen Until Scroll Down */}
        <section className="relative z-10 min-h-[100dvh] flex flex-col justify-between overflow-hidden">
          <OrbitalEarthHero />

          {/* Minimalist Floating Navbar */}
          <header className="relative z-30 w-full">
            <div className="mx-auto w-full max-w-6xl flex items-center justify-between gap-3 px-4 py-4 sm:px-6">
              <Link href="/" className="flex items-center gap-2.5 group shrink-0">
                <GodsEye variant="small" />
                <span className="font-display text-sm sm:text-base font-bold tracking-[0.18em] text-white">
                  GOD&apos;S EYE
                </span>
              </Link>

              <Link
                href="/login"
                className="inline-flex items-center gap-1.5 rounded-full bg-gradient-to-r from-[#22D3EE] to-[#1E90FF] px-4 py-1.5 text-xs font-bold uppercase tracking-wider text-slate-950 shadow-[0_0_24px_rgba(34,211,238,0.45)] hover:brightness-110 transition shrink-0"
              >
                Log In
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </div>
          </header>

          {/* Center Space Headline Stack (positioned cleanly in upper starry space above the Earth globe) */}
          <div className="relative z-20 mx-auto w-full max-w-4xl px-4 sm:px-6 flex flex-col items-center text-center pt-2 sm:pt-4 pb-2">
            <RevealBlock y={10}>
              <p className="text-sm sm:text-lg font-medium text-slate-200/95 leading-snug max-w-xl mx-auto">
                Monitor daily critical CVEs, CISA KEV advisories,
                <br className="hidden sm:inline" /> and IP threat intelligence using your own API keys.
              </p>
            </RevealBlock>

            <RevealBlock delay={0.08} y={14} className="mt-3 sm:mt-4">
              <h1 className="font-display text-5xl sm:text-7xl md:text-8xl font-extrabold tracking-tight text-white drop-shadow-[0_0_32px_rgba(56,189,248,0.4)]">
                GOD&apos;S Eye
              </h1>
            </RevealBlock>

            <RevealBlock delay={0.14} y={10} className="mt-2.5 sm:mt-3">
              <p className="font-mono text-xs sm:text-sm text-[#7DD3FC]">
                &ldquo;<DecryptedText text="I see a suit of armor around the world." speedMs={22} />&rdquo;{" "}
                <span className="text-slate-300 not-italic">— Tony Stark</span>
              </p>
            </RevealBlock>

            <RevealBlock
              delay={0.2}
              y={10}
              className="mt-5 sm:mt-6 flex flex-wrap items-center justify-center gap-3"
            >
              <TryDemoButton
                label="Try Live Demo"
                variant="outline"
                className="!rounded-full !border-white/55 !bg-white/15 hover:!bg-white/25 !text-white !backdrop-blur-md !px-6 !py-2.5 !text-xs sm:!text-sm !tracking-wider !shadow-[0_0_28px_rgba(56,189,248,0.4)]"
              />
              <Link
                href="/register"
                className="inline-flex items-center gap-1.5 rounded-full border border-sky-300/40 bg-[#020611]/70 backdrop-blur-md px-5 py-2.5 text-xs sm:text-sm font-semibold uppercase tracking-wider text-cyan-200 hover:border-cyan-300 hover:text-white transition"
              >
                Create Account
              </Link>
            </RevealBlock>
          </div>

          {/* Transparent Columns Anchored Cleanly Across Lower Screen */}
          <div className="relative z-20 mx-auto w-full max-w-6xl px-4 sm:px-6 pb-6 sm:pb-8 pt-24 sm:pt-36">
            <RevealBlock delay={0.24}>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 sm:gap-6 border-t border-cyan-300/20 pt-4 bg-[#000105]/30 backdrop-blur-[2px] rounded-xl px-2">
                {[
                  {
                    label: "CVEs Tracked",
                    sub: "NVD 2.0 + EPSS",
                    value: 5168,
                    suffix: "+",
                    href: "/cves",
                  },
                  {
                    label: "KEV Active Exploits",
                    sub: "CISA Known Exploited",
                    value: 1400,
                    suffix: "+",
                    href: "/cves",
                  },
                  {
                    label: "IOCs Ingested",
                    sub: "IPv4 · Domain · Hash",
                    value: 7600,
                    suffix: "+",
                    href: "/intel",
                  },
                  {
                    label: "Feeds Online",
                    sub: "Live Sync + Excel",
                    value: 9,
                    suffix: "",
                    href: "/triage",
                  },
                ].map((stat) => (
                  <Link
                    key={stat.label}
                    href={stat.href}
                    className="group block rounded-lg px-2 py-1.5 transition hover:bg-sky-400/10"
                  >
                    <div className="font-hud text-[11px] uppercase tracking-[0.16em] text-cyan-200/90 group-hover:text-white transition-colors">
                      {stat.label}
                    </div>
                    <div className="mt-1 font-display text-2xl sm:text-3xl font-bold text-white drop-shadow-[0_2px_12px_rgba(2,6,17,0.95)]">
                      <CountUpStat to={stat.value} suffix={stat.suffix} />
                    </div>
                    <div className="mt-0.5 text-xs text-slate-200/85">{stat.sub}</div>
                  </Link>
                ))}
              </div>
            </RevealBlock>
          </div>
        </section>

        {/* Built for Fast Daily SOC Triage */}
        <section id="features" className="relative z-10 mx-auto w-full max-w-6xl px-4 sm:px-6 pt-16 pb-12 space-y-6">
          <RevealBlock>
            <div className="text-center space-y-2">
              <h2 className="font-display text-2xl sm:text-3xl font-bold tracking-wide text-[#E6F1FF] hud-text-glow">
                Built for Fast Daily SOC Triage
              </h2>
              <p className="text-sm text-[#8FA9CC] max-w-2xl mx-auto">
                Four mission-critical security workflows unified inside one classified Neon PostgreSQL &amp; Vercel command console.
              </p>
            </div>
          </RevealBlock>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {FEATURES.map((feat, idx) => {
              const Icon = feat.icon;
              return (
                <RevealBlock key={feat.title} delay={idx * 0.06}>
                  <GlassCard glowColor={feat.glow} className="p-6 h-full">
                    <div className="space-y-3">
                      <div
                        className={`inline-flex h-10 w-10 items-center justify-center hud-chamfer-sm border ${feat.accent} transition-transform duration-300 group-hover:scale-110`}
                      >
                        <Icon className="h-5 w-5" />
                      </div>
                      <h3 className="font-hud text-lg font-bold tracking-wide text-[#E6F1FF]">
                        {feat.title}
                      </h3>
                      <p className="text-sm text-[#8FA9CC] leading-relaxed">
                        {feat.description}
                      </p>
                    </div>
                  </GlassCard>
                </RevealBlock>
              );
            })}
          </div>
        </section>

        {/* Inside GOD'S Eye Showcase */}
        <section id="showcase" className="relative z-10 mx-auto w-full max-w-6xl px-4 sm:px-6 py-12 space-y-6">
          <RevealBlock>
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="space-y-1.5">
                <h2 className="font-display text-2xl sm:text-3xl font-bold tracking-wide text-[#E6F1FF] hud-text-glow">
                  Inside GOD&apos;S Eye
                </h2>
                <p className="text-sm text-[#8FA9CC]">
                  Switch views to inspect CVE prioritization, IP score breakdowns, threat feeds, and malware hashes.
                </p>
              </div>
              <TryDemoButton label="Try Demo as Guest" variant="outline" />
            </div>
          </RevealBlock>

          <RevealBlock delay={0.08}>
            <LandingShowcase />
          </RevealBlock>
        </section>

        {/* Final CTA Band with Watermark Eye */}
        <section className="relative z-10 mx-auto w-full max-w-4xl px-4 sm:px-6 py-12">
          <RevealBlock>
            <GlassCard chamfer glowColor="rgba(30, 144, 255, 0.24)" className="p-8 sm:p-10 text-center">
              <div className="pointer-events-none absolute inset-0 flex items-center justify-center overflow-hidden">
                <GodsEye variant="watermark" />
              </div>
              <div className="relative z-10 space-y-4">
                <h2 className="font-display text-xl sm:text-3xl font-bold tracking-wide text-[#E6F1FF] hud-text-glow">
                  Explore the Live Console Now
                </h2>
                <p className="text-sm text-[#8FA9CC] max-w-xl mx-auto">
                  Launch straight into the read-only Guest Demo to browse real CVEs, CISA KEV advisories, Threat Feeds, and run live Tier-1 IP/DNS lookups—no account required.
                </p>
                <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
                  <TryDemoButton label="Try Demo" variant="outline" className="px-5 py-2.5" />
                  <NeonLink href="/register" variant="primary" className="px-5 py-2.5">
                    Create Account
                  </NeonLink>
                </div>
              </div>
            </GlassCard>
          </RevealBlock>
        </section>

        {/* Glowing Divider Footer */}
        <footer className="relative z-10 mt-auto pb-8 pt-6 text-center">
          <div className="mx-auto mb-6 h-px w-full max-w-4xl bg-gradient-to-r from-transparent via-cyan-400/50 to-transparent shadow-[0_0_12px_rgba(34,211,238,0.4)]" />
          <p className="font-hud text-xs tracking-widest uppercase text-[#8FA9CC]">
            Made With Love By Somesh Som Pattnaik
          </p>
        </footer>
      </div>
    </MotionProvider>
  );
}
