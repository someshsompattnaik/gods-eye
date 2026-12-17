import { NextResponse } from "next/server";
import { requireNonGuestSession } from "@/lib/security/auth-helpers";
import { sendCveDigestEmail } from "@/lib/notify/alerts";
import { resolveUserProviderKey } from "@/lib/storage/user-store";

export async function POST() {
  const session = await requireNonGuestSession();
  if (!session.ok) return session.response;

  const resendKey = await resolveUserProviderKey(session.userId, "resend");

  const res = await sendCveDigestEmail(
    [
      {
        cveId: "CVE-2026-0001",
        severity: "CRITICAL",
        priorityScore: 95,
        isKev: true,
        watchlistName: "GOD'S Eye Email Test",
        description:
          "Test alert dispatched from GOD'S Eye Settings to verify your Resend email alerting pipeline.",
      },
    ],
    {
      resendApiKey: resendKey,
      toEmail: session.email,
    }
  );

  if (!res.sent) {
    return NextResponse.json(
      { ok: false, error: res.reason || "Failed to send test email" },
      { status: 400 }
    );
  }

  return NextResponse.json({ ok: true });
}
