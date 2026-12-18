import type { Metadata, Viewport } from "next";
import { Inter, JetBrains_Mono, Orbitron, Rajdhani } from "next/font/google";
import { AuthSessionProvider } from "@/components/AuthSessionProvider";
import "./globals.css";

const inter = Inter({
  variable: "--font-inter",
  subsets: ["latin"],
  display: "swap",
});

const orbitron = Orbitron({
  variable: "--font-orbitron",
  subsets: ["latin"],
  weight: ["500", "600", "700", "800"],
  display: "swap",
});

const rajdhani = Rajdhani({
  variable: "--font-rajdhani",
  subsets: ["latin"],
  weight: ["500", "600", "700"],
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  variable: "--font-jetbrains",
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  display: "swap",
});

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  viewportFit: "cover",
  themeColor: "#050912",
};

export const metadata: Metadata = {
  title: "GOD'S Eye — Orbital Threat Intelligence & CVE Monitor",
  description:
    "All-seeing threat intelligence and CVE monitoring platform. Track NVD vulnerabilities, CISA KEV advisories, threat feeds, and IP forensics with your own API keys.",
  appleWebApp: {
    capable: true,
    statusBarStyle: "black-translucent",
    title: "GOD'S Eye",
  },
  icons: {
    icon: [{ url: "/icon.svg", type: "image/svg+xml" }],
    shortcut: "/icon.svg",
    apple: "/icon.svg",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      className={`${inter.variable} ${orbitron.variable} ${rajdhani.variable} ${jetbrainsMono.variable} dark h-full antialiased`}
    >
      <body className="min-h-full bg-[#020611] text-[#E6F1FF] flex flex-col selection:bg-cyan-500/30 selection:text-cyan-100">
        <AuthSessionProvider>{children}</AuthSessionProvider>
        {/* Subtle 4% HUD scanline & grain texture overlay */}
        <div aria-hidden className="hud-scanlines pointer-events-none fixed inset-0 z-[90]" />
      </body>
    </html>
  );
}
