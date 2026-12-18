"use client";

import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { cn } from "@/lib/utils";

export function CopyButton({
  value,
  label,
  title = "Copy to clipboard",
  className,
}: {
  value: string;
  label?: string;
  title?: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);

  async function onCopy(e: React.MouseEvent) {
    e.stopPropagation();
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // ignore clipboard errors in restricted contexts
    }
  }

  return (
    <button
      type="button"
      onClick={onCopy}
      title={copied ? "Copied!" : title}
      aria-label={title}
      className={cn(
        "inline-flex items-center gap-1 hud-chamfer-sm border border-sky-400/30 bg-[#020611]/90 px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-[#8FA9CC] hover:border-cyan-400 hover:text-white transition-all shrink-0 cursor-pointer",
        copied &&
          "border-[#3DDC97]/80 bg-[#3DDC97]/20 text-[#3DDC97] shadow-[0_0_12px_rgba(61,220,151,0.4)]",
        className
      )}
    >
      {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
      {(label || copied) && <span>{copied ? "COPIED" : label}</span>}
    </button>
  );
}
