"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { signIn } from "next-auth/react";
import { Play } from "lucide-react";
import { cn } from "@/lib/utils";

export function TryDemoButton({
  label = "Try Demo",
  className,
}: {
  label?: string;
  className?: string;
}) {
  const router = useRouter();
  const [loading, setLoading] = useState(false);

  async function startGuestDemo() {
    setLoading(true);
    try {
      const res = await signIn("guest-demo", {
        redirect: false,
        callbackUrl: "/console",
      });
      if (res?.ok) {
        router.push("/console");
        router.refresh();
      } else {
        setLoading(false);
      }
    } catch {
      setLoading(false);
    }
  }

  return (
    <button
      type="button"
      disabled={loading}
      onClick={startGuestDemo}
      className={cn(
        "inline-flex items-center justify-center gap-2 rounded-lg border border-sky-400/50 bg-sky-500/15 px-5 py-2.5 text-sm font-semibold text-sky-200 hover:bg-sky-500/25 hover:text-white transition-colors disabled:opacity-60 cursor-pointer",
        className
      )}
    >
      <Play className="h-4 w-4 fill-current" />
      <span>{loading ? "Launching Guest Demo..." : label}</span>
    </button>
  );
}
