import { NextResponse } from "next/server";
import { desc, eq } from "drizzle-orm";
import { z } from "zod";
import { getDb, ipEnrichments, auditLogs, isDatabaseConfigured } from "@/db";
import { requireApiSession } from "@/lib/security/auth-helpers";
import { extractUniqueIps } from "@/lib/security/ip-guard";
import { triageSingleIp } from "@/lib/jobs/triage-ip";

const TriageRequestSchema = z.union([
  z.object({
    ip: z.string().min(3).max(100),
    deepCheck: z.boolean().optional(),
    forceRefresh: z.boolean().optional(),
  }),
  z.object({
    bulkText: z.string().min(3).max(20_000),
  }),
]);

export async function GET() {
  const session = await requireApiSession();
  if (!session.ok) return session.response;

  if (session.isGuest || !isDatabaseConfigured()) {
    return NextResponse.json({
      history: [],
      isGuest: session.isGuest,
      dbConfigured: isDatabaseConfigured(),
    });
  }

  const db = getDb();
  const rows = await db
    .select({
      ip: ipEnrichments.ip,
      riskScore: ipEnrichments.riskScore,
      verdict: ipEnrichments.verdict,
      updatedAt: ipEnrichments.updatedAt,
      matchedIocs: ipEnrichments.matchedIocs,
      matchedCves: ipEnrichments.matchedCves,
    })
    .from(ipEnrichments)
    .where(eq(ipEnrichments.userId, session.userId))
    .orderBy(desc(ipEnrichments.updatedAt))
    .limit(20);

  return NextResponse.json({ history: rows, dbConfigured: true });
}

export async function POST(request: Request) {
  const session = await requireApiSession();
  if (!session.ok) return session.response;

  try {
    const body = await request.json();
    const parsed = TriageRequestSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid request payload", issues: parsed.error.issues },
        { status: 400 }
      );
    }

    if ("ip" in parsed.data) {
      const report = await triageSingleIp(parsed.data.ip, {
        deepCheck: session.isGuest ? false : parsed.data.deepCheck,
        forceRefresh: parsed.data.forceRefresh,
        userId: session.isGuest ? undefined : session.userId,
        guestMode: session.isGuest,
      });

      if (isDatabaseConfigured() && !session.isGuest) {
        const db = getDb();
        await db
          .insert(auditLogs)
          .values({
            userId: session.userId,
            actor: session.actor,
            action: parsed.data.deepCheck ? "ip_deep_check" : "ip_triage",
            target: report.ip,
            details: {
              verdict: report.verdict,
              riskScore: report.riskScore,
              fromCache: report.fromCache,
            },
          })
          .catch(() => {});
      }

      return NextResponse.json({ ok: true, mode: "single", report });
    }

    const ips = extractUniqueIps(parsed.data.bulkText, 25);
    if (ips.length === 0) {
      return NextResponse.json(
        { error: "No valid IPv4 or IPv6 addresses found in input" },
        { status: 400 }
      );
    }

    // Bulk mode runs Tier-1 only to protect VirusTotal and GreyNoise quotas
    const settled = await Promise.allSettled(
      ips.map((ip) =>
        triageSingleIp(ip, {
          deepCheck: false,
          userId: session.isGuest ? undefined : session.userId,
          guestMode: session.isGuest,
        })
      )
    );

    const reports = settled
      .filter((r): r is PromiseFulfilledResult<Awaited<ReturnType<typeof triageSingleIp>>> => r.status === "fulfilled")
      .map((r) => r.value);

    return NextResponse.json({
      ok: true,
      mode: "bulk",
      totalExtracted: ips.length,
      reports,
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "IP triage failed" },
      { status: 400 }
    );
  }
}
