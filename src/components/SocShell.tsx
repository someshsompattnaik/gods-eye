"use client";

import { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { signOut, useSession } from "next-auth/react";
import {
  Activity,
  Bell,
  ChevronDown,
  Database,
  Globe,
  Hash,
  LogOut,
  Menu,
  Search,
  Server,
  Settings,
  ShieldAlert,
  User,
  X,
} from "lucide-react";
import { GodsEyeLogo } from "@/components/GodsEyeLogo";
import { cn } from "@/lib/utils";

interface NavItem {
  href: string;
  label: string;
  icon: typeof Activity;
  children?: Array<{ href: string; label: string; icon: typeof Activity }>;
}

const NAV_ITEMS: NavItem[] = [
  { href: "/console", label: "Dashboard", icon: Activity },
  { href: "/cves", label: "CVE & KEV", icon: ShieldAlert },
  { href: "/watchlists", label: "Watchlists", icon: Bell },
  { href: "/triage", label: "IP Triage", icon: Search },
  {
    href: "/intel",
    label: "Threat Feeds",
    icon: Database,
    children: [
      { href: "/domains", label: "Domains", icon: Globe },
      { href: "/hostnames", label: "Hostnames", icon: Server },
      { href: "/hashes", label: "Hashes", icon: Hash },
    ],
  },
  { href: "/account", label: "Account", icon: User },
  { href: "/settings", label: "API Keys & Settings", icon: Settings },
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
  const { data: session } = useSession();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [feedsExpanded, setFeedsExpanded] = useState(true);
  const isGuest =
    (session?.user as { role?: string } | undefined)?.role === "guest" ||
    session?.user?.id === "guest-demo";

  const isPathActive = (href: string) =>
    href === "/console" ? pathname === "/console" : pathname.startsWith(href);

  const navList = (
    <nav className="flex-1 space-y-1 px-3 py-4 overflow-y-auto">
      {NAV_ITEMS.map((item) => {
        const Icon = item.icon;
        const active = isPathActive(item.href);
        const childActive = Boolean(item.children?.some((c) => isPathActive(c.href)));

        if (item.children) {
          return (
            <div key={item.href} className="space-y-1">
              <div
                className={cn(
                  "flex items-center justify-between rounded-lg transition-colors border",
                  active || childActive
                    ? "bg-sky-500/15 text-sky-300 border-sky-500/35"
                    : "text-slate-300 hover:bg-slate-800/70 hover:text-white border-transparent"
                )}
              >
                <Link
                  href={item.href}
                  onClick={() => setMobileOpen(false)}
                  className="flex flex-1 items-center gap-3 px-3 py-2 text-sm font-medium"
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span>{item.label}</span>
                </Link>
                <button
                  type="button"
                  onClick={() => setFeedsExpanded((v) => !v)}
                  aria-label="Toggle Threat Feeds sub-menu"
                  className="px-2.5 py-2 text-slate-300 hover:text-white"
                >
                  <ChevronDown
                    className={cn(
                      "h-3.5 w-3.5 transition-transform",
                      feedsExpanded ? "rotate-0" : "-rotate-90"
                    )}
                  />
                </button>
              </div>
              {feedsExpanded && (
                <div className="ml-5 space-y-1 border-l border-slate-700/80 pl-3">
                  {item.children.map((child) => {
                    const ChildIcon = child.icon;
                    const cActive = isPathActive(child.href);
                    return (
                      <Link
                        key={child.href}
                        href={child.href}
                        onClick={() => setMobileOpen(false)}
                        className={cn(
                          "flex items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors border",
                          cActive
                            ? "bg-sky-500/15 text-sky-300 border-sky-500/35"
                            : "text-slate-300 hover:bg-slate-800/70 hover:text-white border-transparent"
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
            onClick={() => setMobileOpen(false)}
            className={cn(
              "flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors",
              active
                ? "bg-sky-500/15 text-sky-300 border border-sky-500/35"
                : "text-slate-300 hover:bg-slate-800/70 hover:text-white border border-transparent"
            )}
          >
            <Icon className="h-4 w-4 shrink-0" />
            <span>{item.label}</span>
          </Link>
        );
      })}
    </nav>
  );

  return (
    <div className="min-h-screen flex bg-[#050912] text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col border-r border-slate-800/90 bg-[#080e1c]">
        <Link
          href="/"
          className="flex h-16 items-center gap-2.5 border-b border-slate-800/90 px-5 hover:bg-slate-900/40 transition-colors"
        >
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/10 border border-sky-400/35">
            <GodsEyeLogo className="h-6 w-6" />
          </div>
          <div className="text-sm font-bold tracking-wide text-white">
            GOD&apos;S Eye
          </div>
        </Link>

        {navList}

        <div className="border-t border-slate-800/90 p-3 space-y-2">
          <button
            type="button"
            onClick={() => signOut({ callbackUrl: "/" })}
            className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm text-slate-300 hover:bg-slate-800/70 hover:text-rose-300 transition-colors"
          >
            <LogOut className="h-4 w-4" />
            <span>{isGuest ? "Exit Guest Demo" : "Log out"}</span>
          </button>
          <div className="px-3 text-[11px] text-slate-300/90">
            Made With Love By Somesh Som Pattnaik
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/75 backdrop-blur-xs"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 flex w-[82vw] max-w-xs flex-col bg-[#080e1c] border-r border-slate-800 pb-[env(safe-area-inset-bottom)]">
            <div className="flex h-14 items-center justify-between border-b border-slate-800 px-4">
              <div className="flex items-center gap-2">
                <GodsEyeLogo className="h-6 w-6" />
                <span className="font-bold text-white">GOD&apos;S Eye</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileOpen(false)}
                aria-label="Close navigation menu"
                className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-800 text-slate-300 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            {navList}
            <div className="border-t border-slate-800 p-3 space-y-2">
              <button
                type="button"
                onClick={() => signOut({ callbackUrl: "/" })}
                className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2.5 text-sm text-slate-300 hover:text-rose-300"
              >
                <LogOut className="h-4 w-4" />
                <span>{isGuest ? "Exit Guest Demo" : "Log out"}</span>
              </button>
              <div className="px-3 text-[11px] text-slate-300/90">
                Made With Love By Somesh Som Pattnaik
              </div>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        {isGuest && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-500/35 bg-amber-500/10 px-3.5 py-2 text-[11px] sm:text-xs text-amber-200 sm:px-6">
            <span className="leading-snug">
              <strong>Guest Demo:</strong> Live CVEs, feeds &amp; Tier-1 triage.{" "}
              <span className="hidden sm:inline">
                Create a free account to add API keys, watchlists, and alerts.
              </span>
            </span>
            <div className="flex items-center gap-2 shrink-0">
              <Link
                href="/register"
                className="rounded-md bg-sky-500 px-2.5 py-1 text-[11px] font-semibold text-slate-950 hover:bg-sky-400"
              >
                Create Account
              </Link>
              <button
                type="button"
                onClick={() => signOut({ callbackUrl: "/" })}
                className="rounded-md border border-slate-700 bg-[#080e1c] px-2.5 py-1 text-[11px] text-slate-200 hover:text-white"
              >
                Exit
              </button>
            </div>
          </div>
        )}
        <header className="sticky top-0 z-30 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5 sm:gap-4 border-b border-slate-800/90 bg-[#050912]/95 backdrop-blur px-3.5 py-3 sm:px-6 sm:py-3.5">
          <div className="flex items-center gap-2.5 sm:gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-slate-800 bg-[#080e1c] text-slate-200 hover:bg-slate-800"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="min-w-0 flex-1">
              <h1 className="text-base sm:text-lg font-semibold tracking-tight text-white truncate">
                {title}
              </h1>
              {subtitle && (
                <p className="text-[11px] sm:text-xs text-slate-300 truncate">{subtitle}</p>
              )}
            </div>
          </div>
          {actions && (
            <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 w-full sm:w-auto sm:justify-end">
              {actions}
            </div>
          )}
        </header>

        <main className="flex-1 p-3.5 sm:p-6 pb-24 lg:pb-8 max-w-[1440px] w-full mx-auto space-y-4 sm:space-y-6">
          {children}
        </main>
      </div>

      {/* Fixed Mobile Bottom Navigation Bar */}
      <nav
        aria-label="Mobile quick navigation"
        className="fixed inset-x-0 bottom-0 z-40 lg:hidden border-t border-slate-800/95 bg-[#080e1c]/95 backdrop-blur-md pb-[env(safe-area-inset-bottom)]"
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
              label: "IP Triage",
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
                  "flex flex-col items-center justify-center gap-1 text-[10px] font-medium transition-colors",
                  tab.active ? "text-sky-400" : "text-slate-300 hover:text-white"
                )}
              >
                <Icon className="h-4 w-4" />
                <span>{tab.label}</span>
              </Link>
            );
          })}
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            className="flex flex-col items-center justify-center gap-1 text-[10px] font-medium text-slate-300 hover:text-white"
          >
            <Menu className="h-4 w-4" />
            <span>More</span>
          </button>
        </div>
      </nav>
    </div>
  );
}
