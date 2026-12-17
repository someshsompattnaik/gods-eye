import { NextResponse } from "next/server";
import { isDatabaseConfigured } from "@/db";
import { runThreatFeedSync } from "@/lib/jobs/sync-feeds";
import { requireNonGuestSession, verifyCronBearer } from "@/lib/security/auth-helpers";

async function handleSync(request: Request) {
  if (!isDatabaseConfigured()) {
    return NextResponse.json(
      { error: "DATABASE_URL is not configured" },
      { status: 503 }
    );
  }

  let userId: string | undefined;
  const isCron = verifyCronBearer(request);
  if (!isCron) {
    const session = await requireNonGuestSession();
    if (!session.ok) return session.response;
    userId = session.userId;
  }

  try {
    const result = await runThreatFeedSync({ userId });
    return NextResponse.json({ ok: true, result });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Threat feed sync failed" },
      { status: 500 }
    );
  }
}

export async function GET(request: Request) {
  return handleSync(request);
}

export async function POST(request: Request) {
  return handleSync(request);
}
