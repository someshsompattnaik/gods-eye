"use client";

import type { ButtonHTMLAttributes, ReactNode } from "react";
import Link from "next/link";
import { cn } from "@/lib/utils";

type NeonVariant = "primary" | "outline" | "ghost";

function buttonClasses(variant: NeonVariant, className?: string) {
  return cn(
    "group relative inline-flex items-center justify-center gap-2 overflow-hidden hud-chamfer-sm px-4 py-2 font-hud text-xs sm:text-sm font-semibold tracking-wider uppercase transition-all duration-200 disabled:opacity-50 cursor-pointer",
    variant === "primary" &&
      "bg-gradient-to-r from-[#1E90FF] to-[#0B3A8F] text-[#E6F1FF] border border-cyan-400/60 shadow-[0_0_24px_rgba(30,144,255,0.4)] hover:shadow-[0_0_32px_rgba(34,211,238,0.6)] hover:brightness-110",
    variant === "outline" &&
      "bg-[rgba(8,20,45,0.65)] text-[#7DD3FC] border border-cyan-400/60 shadow-[0_0_14px_rgba(34,211,238,0.18)] hover:bg-cyan-400/15 hover:text-white hover:border-cyan-300",
    variant === "ghost" &&
      "bg-transparent text-[#E6F1FF] border border-sky-400/20 hover:border-cyan-400/50 hover:bg-sky-500/10",
    className
  );
}

export function NeonButton({
  children,
  variant = "outline",
  className,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  children: ReactNode;
  variant?: NeonVariant;
}) {
  return (
    <button {...props} className={buttonClasses(variant, className)}>
      <span
        aria-hidden
        className="pointer-events-none absolute inset-y-0 -left-full w-1/2 -skew-x-12 bg-gradient-to-r from-transparent via-white/25 to-transparent transition-transform duration-700 group-hover:translate-x-[350%]"
      />
      <span className="relative z-10 inline-flex items-center gap-2">{children}</span>
    </button>
  );
}

export function NeonLink({
  href,
  children,
  variant = "outline",
  className,
}: {
  href: string;
  children: ReactNode;
  variant?: NeonVariant;
  className?: string;
}) {
  return (
    <Link href={href} className={buttonClasses(variant, className)}>
      <span
        aria-hidden
        className="pointer-events-none absolute inset-y-0 -left-full w-1/2 -skew-x-12 bg-gradient-to-r from-transparent via-white/25 to-transparent transition-transform duration-700 group-hover:translate-x-[350%]"
      />
      <span className="relative z-10 inline-flex items-center gap-2">{children}</span>
    </Link>
  );
}
