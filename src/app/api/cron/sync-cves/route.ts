import { NextResponse } from "next/server";
import { isDatabaseConfigured } from "@/db";
import { runCveSync } from "@/lib/jobs/sync-cves";
import { requireNonGuestSession, verifyCronBearer } from "@/lib/security/auth-helpers";

async function handleSync(request: Request) {
  if (!isDatabaseConfigured()) {
    return NextResponse.json(
      { error: "DATABASE_URL is not configured" },
      { status: 503 }
    );
  }

  let userId: string | undefined;
  let userEmail: string | undefined;
  const isCron = verifyCronBearer(request);
  if (!isCron) {
    const session = await requireNonGuestSession();
    if (!session.ok) return session.response;
    userId = session.userId;
    userEmail = session.email;
  }

  try {
    const url = new URL(request.url);
    const hoursParam = url.searchParams.get("hours");
    const lookbackHours = hoursParam ? Number.parseInt(hoursParam, 10) : undefined;
    const result = await runCveSync({
      lookbackHours: lookbackHours && !Number.isNaN(lookbackHours) ? lookbackHours : undefined,
      userId,
      userEmail,
    });
    return NextResponse.json({ ok: true, result });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "CVE sync failed" },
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
