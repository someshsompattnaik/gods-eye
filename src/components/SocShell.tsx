"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { signOut, useSession } from "next-auth/react";
import { AnimatePresence, motion, MotionConfig } from "motion/react";
import {
  Activity,
  Bell,
  ChevronDown,
  Database,
  Globe,
  Hash,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  User,
  X,
} from "lucide-react";
import { GodsEye } from "@/components/GodsEye";
import { WorldMapBackground } from "@/components/WorldMapBackground";
import { cn } from "@/lib/utils";

interface NavItem {
  href: string;
  label: string;
  icon: typeof Activity;
  children?: Array<{ href: string; label: string; icon: typeof Activity }>;
}

const NAV_ITEMS: NavItem[] = [
  { href: "/console", label: "CVE & KEV Console", icon: Activity },
  { href: "/cves", label: "CVE Advisories", icon: ShieldAlert },
  { href: "/watchlists", label: "Watchlists", icon: Bell },
  { href: "/triage", label: "IP Triage", icon: Search },
  {
    href: "/intel",
    label: "Threat Feeds",
    icon: Database,
    children: [
      { href: "/domains", label: "Domains", icon: Globe },
      { href: "/hostnames", label: "Hostnames", icon: Server },
      { href: "/hashes", label: "File Hashes", icon: Hash },
    ],
  },
  { href: "/account", label: "Operator Profile", icon: User },
  { href: "/settings", label: "API Key Vault", icon: Settings },
];

export function SocShell({
  title,
  subtitle,
  actions,
  children,
}: {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
}) {
  const pathname = usePathname();
  const router = useRouter();
  const { data: session } = useSession();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [feedsExpanded, setFeedsExpanded] = useState(true);
  const [globalQuery, setGlobalQuery] = useState("");
  const [liveRole, setLiveRole] = useState<string | null>(null);

  const sessionRole = (session?.user as { role?: string } | undefined)?.role;
  const isGuest =
    sessionRole === "guest" ||
    session?.user?.id === "guest-demo";
  const isAdmin = !isGuest && (sessionRole === "admin" || liveRole === "admin");

  useEffect(() => {
    if (!session?.user || isGuest || sessionRole === "admin") return;
    let active = true;
    fetch("/api/account", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((json) => {
        if (active && json?.profile?.role) {
          setLiveRole(String(json.profile.role));
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [session?.user, isGuest, sessionRole]);

  const navItems: NavItem[] = isAdmin
    ? [...NAV_ITEMS, { href: "/admin", label: "Admin Console", icon: Shield }]
    : NAV_ITEMS;

  const isPathActive = (href: string) =>
    href === "/console" ? pathname.startsWith("/console") : pathname.startsWith(href);

  function onGlobalSearch(e: React.FormEvent) {
    e.preventDefault();
    const raw = globalQuery.trim();
    if (!raw) return;
    if (/^cve-\d{4}-\d+/i.test(raw)) {
      router.push(`/cves?q=${encodeURIComponent(raw.toUpperCase())}`);
    } else if (/^(\d{1,3}\.){3}\d{1,3}(:\d+)?$/.test(raw) || raw.includes(":")) {
      router.push(`/triage?ip=${encodeURIComponent(raw.split(":")[0])}`);
    } else if (/^[a-f0-9]{32,64}$/i.test(raw)) {
      router.push(`/hashes?q=${encodeURIComponent(raw)}`);
    } else {
      router.push(`/intel?q=${encodeURIComponent(raw)}`);
    }
    setGlobalQuery("");
  }

  const renderNavList = (isCollapsed: boolean) => (
    <nav className="flex-1 space-y-1 px-2.5 py-4 overflow-y-auto">
      {navItems.map((item) => {
        const Icon = item.icon;
        const active = isPathActive(item.href);
        const childActive = Boolean(item.children?.some((c) => isPathActive(c.href)));

        if (item.children) {
          return (
            <div key={item.href} className="space-y-1">
              <div
                className={cn(
                  "relative flex items-center justify-between hud-chamfer-sm transition-colors border",
                  active || childActive
                    ? "text-[#7DD3FC] border-cyan-400/45 bg-[#1E90FF]/15"
                    : "text-[#8FA9CC] hover:bg-sky-500/10 hover:text-[#E6F1FF] border-transparent"
                )}
              >
                <Link
                  href={item.href}
                  title={item.label}
                  onClick={() => setMobileOpen(false)}
                  className={cn(
                    "flex flex-1 items-center gap-3 px-3 py-2 text-xs font-hud uppercase tracking-wider font-semibold",
                    isCollapsed && "justify-center px-2"
                  )}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  {!isCollapsed && <span>{item.label}</span>}
                </Link>
                {!isCollapsed && (
                  <button
                    type="button"
                    onClick={() => setFeedsExpanded((v) => !v)}
                    aria-label="Toggle Threat Feeds sub-menu"
                    className="px-2.5 py-2 text-[#8FA9CC] hover:text-white"
                  >
                    <ChevronDown
                      className={cn(
                        "h-3.5 w-3.5 transition-transform",
                        feedsExpanded ? "rotate-0" : "-rotate-90"
                      )}
                    />
                  </button>
                )}
              </div>
              {feedsExpanded && !isCollapsed && (
                <div className="ml-4 space-y-1 border-l border-sky-400/25 pl-3">
                  {item.children.map((child) => {
                    const ChildIcon = child.icon;
                    const cActive = isPathActive(child.href);
                    return (
                      <Link
                        key={child.href}
                        href={child.href}
                        onClick={() => setMobileOpen(false)}
                        className={cn(
                          "flex items-center gap-2.5 hud-chamfer-sm px-2.5 py-1.5 font-hud text-xs tracking-wide font-medium transition-colors border",
                          cActive
                            ? "bg-[#1E90FF]/20 text-[#22D3EE] border-cyan-400/45"
                            : "text-[#8FA9CC] hover:bg-sky-500/10 hover:text-[#E6F1FF] border-transparent"
                        )}
                      >
                        <ChildIcon className="h-3.5 w-3.5 shrink-0" />
                        <span>{child.label}</span>
                      </Link>
                    );
                  })}
                </div>
              )}
            </div>
          );
        }

        return (
          <Link
            key={item.href}
            href={item.href}
            title={item.label}
            onClick={() => setMobileOpen(false)}
            className={cn(
              "relative flex items-center gap-3 hud-chamfer-sm px-3 py-2 font-hud text-xs uppercase tracking-wider font-semibold transition-colors border",
              isCollapsed && "justify-center px-2",
              active
                ? "text-[#7DD3FC] border-cyan-400/50"
                : "text-[#8FA9CC] hover:bg-sky-500/10 hover:text-[#E6F1FF] border-transparent"
            )}
          >
            {active && (
              <motion.span
                layoutId="shell-sidebar-active"
                transition={{ type: "spring", stiffness: 360, damping: 32 }}
                className="absolute inset-0 bg-gradient-to-r from-[#1E90FF]/25 to-[#22D3EE]/10"
              />
            )}
            <Icon className="relative z-10 h-4 w-4 shrink-0" />
            {!isCollapsed && <span className="relative z-10">{item.label}</span>}
          </Link>
        );
      })}
    </nav>
  );

  return (
    <MotionConfig reducedMotion="user">
      <div className="relative min-h-screen flex bg-[#020611] text-[#E6F1FF]">
        {/* Subtle Holographic World Map + Horizon Rim */}
        <WorldMapBackground intensity="subtle" />

        {/* Desktop Collapsible Sidebar */}
        <aside
          className={cn(
            "relative z-20 hidden lg:flex lg:flex-col border-r border-sky-400/20 bg-[rgba(5,9,18,0.82)] backdrop-blur-[14px] transition-all duration-300",
            collapsed ? "lg:w-[72px]" : "lg:w-64"
          )}
        >
          <div className="flex h-16 items-center justify-between border-b border-sky-400/20 px-4">
            <Link href="/" className="flex items-center gap-2.5 min-w-0">
              <GodsEye variant="small" />
              {!collapsed && (
                <div className="font-display text-sm font-bold tracking-widest text-[#E6F1FF] hud-text-glow truncate">
                  GOD&apos;S EYE
                </div>
              )}
            </Link>
            <button
              type="button"
              onClick={() => setCollapsed((v) => !v)}
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              className="rounded border border-sky-400/20 p-1.5 text-[#8FA9CC] hover:border-cyan-400/60 hover:text-white transition-colors"
            >
              {collapsed ? (
                <PanelLeftOpen className="h-3.5 w-3.5" />
              ) : (
                <PanelLeftClose className="h-3.5 w-3.5" />
              )}
            </button>
          </div>

          {renderNavList(collapsed)}

          <div className="border-t border-sky-400/20 p-3 space-y-2">
            <button
              type="button"
              onClick={() => signOut({ callbackUrl: "/" })}
              title={isGuest ? "Exit Guest Demo" : "Log out"}
              className={cn(
                "flex w-full items-center gap-2.5 hud-chamfer-sm px-3 py-2 font-hud text-xs uppercase tracking-wider font-semibold text-[#8FA9CC] hover:bg-[#FF3B5C]/15 hover:text-[#FF3B5C] transition-colors",
                collapsed && "justify-center px-2"
              )}
            >
              <LogOut className="h-4 w-4 shrink-0" />
              {!collapsed && <span>{isGuest ? "Exit Demo" : "Log out"}</span>}
            </button>
            {!collapsed && (
              <div className="px-2 text-[10px] font-hud tracking-wider text-[#8FA9CC]/80">
                Made With Love By Somesh Som Pattnaik
              </div>
            )}
          </div>
        </aside>

        {/* Mobile Drawer */}
        <AnimatePresence>
          {mobileOpen && (
            <motion.div
              key="mobile-nav-drawer"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.18 }}
              className="fixed inset-0 z-50 flex lg:hidden"
            >
              <div
                className="fixed inset-0 bg-black/80 backdrop-blur-xs"
                onClick={() => setMobileOpen(false)}
              />
              <motion.aside
                initial={{ x: "-100%" }}
                animate={{ x: 0 }}
                exit={{ x: "-100%" }}
                transition={{ type: "spring", stiffness: 320, damping: 32 }}
                className="relative z-10 flex w-[82vw] max-w-xs flex-col bg-[#020611]/95 backdrop-blur-xl border-r border-sky-400/30 pb-[env(safe-area-inset-bottom)]"
              >
                <div className="flex h-14 items-center justify-between border-b border-sky-400/20 px-4">
                  <div className="flex items-center gap-2.5">
                    <GodsEye variant="small" />
                    <span className="font-display text-sm font-bold tracking-wider text-[#E6F1FF]">
                      GOD&apos;S EYE
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setMobileOpen(false)}
                    aria-label="Close navigation menu"
                    className="flex h-9 w-9 items-center justify-center rounded border border-sky-400/25 text-[#8FA9CC] hover:text-white"
                  >
                    <X className="h-5 w-5" />
                  </button>
                </div>
                {renderNavList(false)}
                <div className="border-t border-sky-400/20 p-3 space-y-2">
                  <button
                    type="button"
                    onClick={() => signOut({ callbackUrl: "/" })}
                    className="flex w-full items-center gap-2.5 px-3 py-2.5 font-hud text-xs uppercase tracking-wider font-semibold text-[#8FA9CC] hover:text-[#FF3B5C]"
                  >
                    <LogOut className="h-4 w-4" />
                    <span>{isGuest ? "Exit Guest Demo" : "Log out"}</span>
                  </button>
                  <div className="px-3 text-[10px] font-hud tracking-wider text-[#8FA9CC]/80">
                    Made With Love By Somesh Som Pattnaik
                  </div>
                </div>
              </motion.aside>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Main Workspace */}
        <div className="relative z-10 flex-1 flex flex-col min-w-0">
          {isGuest && (
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#FF8A3D]/40 bg-[#FF8A3D]/10 px-3.5 py-2 text-[11px] sm:text-xs text-[#FFD24A] sm:px-6 backdrop-blur">
              <span className="font-mono leading-snug">
                <strong>READ-ONLY GUEST DEMO</strong>{" "}
                <span className="hidden sm:inline text-[#E6F1FF]/85">
                  — Live CVEs, threat feeds &amp; Tier-1 triage active. Create an account to save API keys &amp; alerts.
                </span>
              </span>
              <div className="flex items-center gap-2 shrink-0">
                <Link
                  href="/register"
                  className="hud-chamfer-sm bg-gradient-to-r from-[#1E90FF] to-[#0B3A8F] border border-cyan-400/60 px-2.5 py-1 font-hud text-[11px] font-bold uppercase tracking-wider text-white hover:brightness-110"
                >
                  Create Account
                </Link>
                <button
                  type="button"
                  onClick={() => signOut({ callbackUrl: "/" })}
                  className="hud-chamfer-sm border border-sky-400/30 bg-[#020611] px-2.5 py-1 font-hud text-[11px] uppercase text-[#E6F1FF] hover:border-cyan-400"
                >
                  Exit
                </button>
              </div>
            </div>
          )}

          {/* Top Bar */}
          <header className="sticky top-0 z-30 flex flex-col gap-2.5 border-b border-sky-400/20 bg-[#020611]/80 backdrop-blur-[14px] px-3.5 py-3 sm:px-6">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5">
              <div className="flex items-center gap-2.5 sm:gap-3 min-w-0">
                <button
                  type="button"
                  onClick={() => setMobileOpen(true)}
                  aria-label="Open navigation menu"
                  className="lg:hidden flex h-9 w-9 shrink-0 items-center justify-center hud-chamfer-sm border border-sky-400/30 bg-[rgba(8,20,45,0.65)] text-[#7DD3FC]"
                >
                  <Menu className="h-4 w-4" />
                </button>
                <div className="min-w-0 flex-1">
                  <h1 className="font-display text-base sm:text-lg font-bold tracking-wider text-[#E6F1FF] truncate">
                    {title}
                  </h1>
                  {subtitle && (
                    <p className="text-[11px] sm:text-xs text-[#8FA9CC] truncate">{subtitle}</p>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 sm:justify-end">
                {/* Global Quick Search */}
                <form onSubmit={onGlobalSearch} className="relative flex-1 sm:w-56 sm:flex-none">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-[#22D3EE]" />
                  <input
                    type="text"
                    value={globalQuery}
                    onChange={(e) => setGlobalQuery(e.target.value)}
                    placeholder="CVE / IP / Hash..."
                    aria-label="Global threat search"
                    className="w-full rounded border border-sky-400/25 bg-[rgba(8,20,45,0.55)] pl-8 pr-2.5 py-1.5 font-mono text-xs text-[#E6F1FF] placeholder-[#8FA9CC] focus:border-[#22D3EE] focus:shadow-[0_2px_12px_rgba(34,211,238,0.25)] focus:outline-none"
                  />
                </form>
                {actions && <div className="flex flex-wrap items-center gap-1.5 sm:gap-2">{actions}</div>}
              </div>
            </div>
          </header>

          <main className="flex-1 p-3.5 sm:p-6 pb-24 lg:pb-8 max-w-[1440px] w-full mx-auto space-y-4 sm:space-y-6">
            {children}
          </main>
        </div>

        {/* Fixed Mobile Bottom Navigation Bar */}
        <nav
          aria-label="Mobile quick navigation"
          className="fixed inset-x-0 bottom-0 z-40 lg:hidden border-t border-sky-400/25 bg-[#020611]/95 backdrop-blur-xl pb-[env(safe-area-inset-bottom)]"
        >
          <div className="grid grid-cols-5 h-15">
            {[
              {
                href: "/console",
                label: "Console",
                icon: Activity,
                active: pathname.startsWith("/console"),
              },
              {
                href: "/cves",
                label: "CVEs",
                icon: ShieldAlert,
                active: pathname.startsWith("/cves"),
              },
              {
                href: "/triage",
                label: "Triage",
                icon: Search,
                active: pathname.startsWith("/triage"),
              },
              {
                href: "/intel",
                label: "Feeds",
                icon: Database,
                active:
                  pathname.startsWith("/intel") ||
                  pathname.startsWith("/domains") ||
                  pathname.startsWith("/hostnames") ||
                  pathname.startsWith("/hashes"),
              },
            ].map((tab) => {
              const Icon = tab.icon;
              return (
                <Link
                  key={tab.href}
                  href={tab.href}
                  className={cn(
                    "relative flex flex-col items-center justify-center gap-1 font-hud text-[10px] uppercase tracking-wider font-semibold transition-colors",
                    tab.active ? "text-[#22D3EE]" : "text-[#8FA9CC] hover:text-white"
                  )}
                >
                  {tab.active && (
                    <motion.span
                      layoutId="mobile-bottom-active-bar"
                      transition={{ type: "spring", stiffness: 380, damping: 32 }}
                      className="absolute top-0 h-0.5 w-8 rounded-full bg-[#22D3EE] shadow-[0_0_10px_#22D3EE]"
                    />
                  )}
                  <Icon className="h-4 w-4" />
                  <span>{tab.label}</span>
                </Link>
              );
            })}
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="flex flex-col items-center justify-center gap-1 font-hud text-[10px] uppercase tracking-wider font-semibold text-[#8FA9CC] hover:text-white"
            >
              <Menu className="h-4 w-4" />
              <span>More</span>
            </button>
          </div>
        </nav>
      </div>
    </MotionConfig>
  );
}
