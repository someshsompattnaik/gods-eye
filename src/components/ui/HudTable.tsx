"use client";

import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export function HudTable({
  headers,
  children,
  className = "",
}: {
  headers: string[];
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("overflow-x-auto", className)}>
      <table className="w-full text-left text-xs border-collapse">
        <thead className="sticky top-0 z-10 bg-[#040d21]/95 backdrop-blur border-b border-sky-400/25 font-hud text-[11px] uppercase tracking-widest text-[#8FA9CC]">
          <tr>
            {headers.map((h) => (
              <th key={h} className="px-4 py-3 font-semibold whitespace-nowrap">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-sky-500/10 [&>tr:nth-child(even)]:bg-sky-950/15 [&>tr]:transition-colors [&>tr:hover]:bg-sky-500/10 [&>tr]:border-l-2 [&>tr]:border-l-transparent [&>tr:hover]:border-l-cyan-400">
          {children}
        </tbody>
      </table>
    </div>
  );
}
