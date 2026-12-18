"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { signIn } from "next-auth/react";
import { Play } from "lucide-react";
import { NeonButton } from "@/components/ui/NeonButton";

export function TryDemoButton({
  label = "Try Demo",
  className,
  variant = "outline",
}: {
  label?: string;
  className?: string;
  variant?: "primary" | "outline" | "ghost";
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
    <NeonButton
      type="button"
      variant={variant}
      disabled={loading}
      onClick={startGuestDemo}
      className={className}
    >
      <Play className="h-3.5 w-3.5 fill-current" />
      <span>{loading ? "Initializing Demo..." : label}</span>
    </NeonButton>
  );
}
