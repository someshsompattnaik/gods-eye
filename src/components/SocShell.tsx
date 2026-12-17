"use client";

import { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { signOut } from "next-auth/react";
import {
  Activity,
  Bell,
  Database,
  Eye,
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
import { cn } from "@/lib/utils";

const NAV_ITEMS = [
  { href: "/console", label: "Dashboard", icon: Activity },
  { href: "/cves", label: "CVE & KEV", icon: ShieldAlert },
  { href: "/watchlists", label: "Watchlists", icon: Bell },
  { href: "/triage", label: "IP Triage", icon: Search },
  { href: "/intel", label: "Threat Feeds", icon: Database },
  { href: "/domains", label: "Domains", icon: Globe },
  { href: "/hostnames", label: "Hostnames", icon: Server },
  { href: "/hashes", label: "Hashes", icon: Hash },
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
  const [mobileOpen, setMobileOpen] = useState(false);

  const navList = (
    <nav className="flex-1 space-y-1 px-3 py-4 overflow-y-auto">
      {NAV_ITEMS.map((item) => {
        const Icon = item.icon;
        const active =
          item.href === "/console"
            ? pathname === "/console"
            : pathname.startsWith(item.href);
        return (
          <Link
            key={item.href}
            href={item.href}
            onClick={() => setMobileOpen(false)}
            className={cn(
              "flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors",
              active
                ? "bg-sky-500/15 text-sky-300 border border-sky-500/35"
                : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-100 border border-transparent"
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
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/15 border border-sky-400/40 text-sky-300">
            <Eye className="h-4 w-4" />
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
            className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm text-slate-400 hover:bg-slate-800/70 hover:text-rose-300 transition-colors"
          >
            <LogOut className="h-4 w-4" />
            <span>Log out</span>
          </button>
          <div className="px-3 text-[11px] text-slate-500">
            Made With Love By Somesh Som Pattnaik
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 flex w-64 flex-col bg-[#080e1c] border-r border-slate-800">
            <div className="flex h-16 items-center justify-between border-b border-slate-800 px-5">
              <div className="flex items-center gap-2">
                <Eye className="h-5 w-5 text-sky-400" />
                <span className="font-bold text-white">GOD&apos;S Eye</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileOpen(false)}
                className="text-slate-400 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            {navList}
            <div className="border-t border-slate-800 p-3 space-y-2">
              <button
                type="button"
                onClick={() => signOut({ callbackUrl: "/" })}
                className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm text-slate-400 hover:text-rose-300"
              >
                <LogOut className="h-4 w-4" />
                <span>Log out</span>
              </button>
              <div className="px-3 text-[11px] text-slate-500">
                Made With Love By Somesh Som Pattnaik
              </div>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/90 bg-[#050912]/90 backdrop-blur px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden rounded-lg border border-slate-800 p-2 text-slate-300 hover:bg-slate-800"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="min-w-0">
              <h1 className="text-lg font-semibold tracking-tight text-white truncate">
                {title}
              </h1>
              {subtitle && (
                <p className="text-xs text-slate-400 truncate">{subtitle}</p>
              )}
            </div>
          </div>
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto space-y-6">
          {children}
        </main>
      </div>
    </div>
  );
}
