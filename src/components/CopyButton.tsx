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
        "inline-flex items-center gap-1 rounded border border-slate-700/90 bg-[#04070f] px-1.5 py-0.5 text-[11px] text-slate-300 hover:border-sky-500/60 hover:text-white transition-colors shrink-0",
        copied && "border-emerald-500/60 text-emerald-300",
        className
      )}
    >
      {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
      {label && <span>{copied ? "Copied" : label}</span>}
    </button>
  );
}
