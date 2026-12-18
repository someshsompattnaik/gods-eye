import { NextResponse } from "next/server";
import { desc, sql } from "drizzle-orm";
import { z } from "zod";
import {
  auditLogs,
  cveAlerts,
  cves,
  getDb,
  iocs,
  ipEnrichments,
  isDatabaseConfigured,
  syncRuns,
  userApiKeys,
  users,
  watchlists,
} from "@/db";
import {
  getAllQuotaUsages,
  isRedisConfigured,
  QUOTA_SPECS,
  resetQuotaUsage,
  type QuotaProvider,
} from "@/lib/cache/redis";
import { runCveSync } from "@/lib/jobs/sync-cves";
import { runThreatFeedSync } from "@/lib/jobs/sync-feeds";
import { sendCveDigestEmail } from "@/lib/notify/alerts";
import { requireAdminSession } from "@/lib/security/auth-helpers";
import { resolveUserProviderKey } from "@/lib/storage/user-store";

const OverviewActionSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("sync_cves"),
    lookbackHours: z.number().int().min(1).max(720).optional(),
  }),
  z.object({
    action: z.literal("sync_feeds"),
  }),
  z.object({
    action: z.literal("reset_quota"),
    provider: z.enum(Object.keys(QUOTA_SPECS) as [QuotaProvider, ...QuotaProvider[]]),
  }),
  z.object({
    action: z.literal("test_email"),
  }),
]);

export async function GET() {
  const session = await requireAdminSession();
  if (!session.ok) return session.response;

  const quotas = await getAllQuotaUsages();
  const envStatus = {
    database: isDatabaseConfigured(),
    redis: isRedisConfigured(),
    authSecret: Boolean(process.env.AUTH_SECRET?.trim()),
    keyEncryption: Boolean((process.env.KEY_ENCRYPTION_SECRET || process.env.AUTH_SECRET)?.trim()),
    cronSecret: Boolean(process.env.CRON_SECRET?.trim()),
    feedExportToken: Boolean(process.env.FEED_EXPORT_TOKEN?.trim()),
    gmailSmtp: Boolean(process.env.GMAIL_USER?.trim() && process.env.GMAIL_APP_PASSWORD?.trim()),
    resendKey: Boolean(process.env.RESEND_API_KEY?.trim()),
    adminAlertEmail: Boolean(process.env.ADMIN_ALERT_EMAIL?.trim()),
    nvdFallback: Boolean(process.env.NVD_API_KEY?.trim()),
    shodanFallback: Boolean(process.env.SHODAN_API_KEY?.trim()),
    vtFallback: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
  };

  if (!isDatabaseConfigured()) {
    return NextResponse.json({
      ok: true,
      dbConfigured: false,
      counts: {
        users: 0,
        admins: 1,
        apiKeys: 0,
        cves: 0,
        kevCves: 0,
        iocsActive: 0,
        iocsInactive: 0,
        watchlists: 0,
        cveAlerts: 0,
        ipEnrichments: 0,
        auditLogs: 0,
      },
      sourceBreakdown: [],
      recentRuns: [],
      quotas,
      envStatus,
    });
  }

  const db = getDb();
  const [
    [userCounts],
    [keyCount],
    [cveCounts],
    [iocCounts],
    [watchlistCount],
    [alertCount],
    [enrichmentCount],
    [auditCount],
    sourceRows,
    recentRuns,
  ] = await Promise.all([
    db
      .select({
        total: sql<number>`count(*)::int`,
        admins: sql<number>`count(*) filter (where ${users.role} = 'admin')::int`,
      })
      .from(users),
    db.select({ total: sql<number>`count(*)::int` }).from(userApiKeys),
    db
      .select({
        total: sql<number>`count(*)::int`,
        kev: sql<number>`count(*) filter (where ${cves.isKev} = true)::int`,
      })
      .from(cves),
    db
      .select({
        active: sql<number>`count(*) filter (where ${iocs.isActive} = true)::int`,
        inactive: sql<number>`count(*) filter (where ${iocs.isActive} = false)::int`,
      })
      .from(iocs),
    db.select({ total: sql<number>`count(*)::int` }).from(watchlists),
    db.select({ total: sql<number>`count(*)::int` }).from(cveAlerts),
    db.select({ total: sql<number>`count(*)::int` }).from(ipEnrichments),
    db.select({ total: sql<number>`count(*)::int` }).from(auditLogs),
    db
      .select({
        source: iocs.source,
        active: sql<number>`count(*) filter (where ${iocs.isActive} = true)::int`,
        inactive: sql<number>`count(*) filter (where ${iocs.isActive} = false)::int`,
      })
      .from(iocs)
      .groupBy(iocs.source)
      .orderBy(sql`count(*) desc`),
    db.select().from(syncRuns).orderBy(desc(syncRuns.startedAt)).limit(20),
  ]);

  return NextResponse.json({
    ok: true,
    dbConfigured: true,
    counts: {
      users: userCounts?.total ?? 0,
      admins: userCounts?.admins ?? 0,
      apiKeys: keyCount?.total ?? 0,
      cves: cveCounts?.total ?? 0,
      kevCves: cveCounts?.kev ?? 0,
      iocsActive: iocCounts?.active ?? 0,
      iocsInactive: iocCounts?.inactive ?? 0,
      watchlists: watchlistCount?.total ?? 0,
      cveAlerts: alertCount?.total ?? 0,
      ipEnrichments: enrichmentCount?.total ?? 0,
      auditLogs: auditCount?.total ?? 0,
    },
    sourceBreakdown: sourceRows,
    recentRuns: recentRuns.map((r) => ({
      ...r,
      startedAt: r.startedAt.toISOString(),
      finishedAt: r.finishedAt ? r.finishedAt.toISOString() : null,
    })),
    quotas,
    envStatus,
  });
}

export async function POST(request: Request) {
  const session = await requireAdminSession();
  if (!session.ok) return session.response;

  try {
    const body = await request.json();
    const parsed = OverviewActionSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: parsed.error.issues[0]?.message || "Invalid admin action" },
        { status: 400 }
      );
    }

    const db = isDatabaseConfigured() ? getDb() : null;

    if (parsed.data.action === "sync_cves") {
      if (!db) {
        return NextResponse.json({ error: "DATABASE_URL is not configured" }, { status: 503 });
      }
      const result = await runCveSync({
        lookbackHours: parsed.data.lookbackHours,
        userId: session.userId,
        userEmail: session.email,
      });
      await db
        .insert(auditLogs)
        .values({
          userId: session.userId,
          actor: session.actor,
          action: "admin_sync_cves",
          target: "cves",
          details: { ...result },
        })
        .catch(() => {});
      return NextResponse.json({ ok: true, result });
    }

    if (parsed.data.action === "sync_feeds") {
      if (!db) {
        return NextResponse.json({ error: "DATABASE_URL is not configured" }, { status: 503 });
      }
      const result = await runThreatFeedSync({ userId: session.userId });
      await db
        .insert(auditLogs)
        .values({
          userId: session.userId,
          actor: session.actor,
          action: "admin_sync_feeds",
          target: "iocs",
          details: { ...result },
        })
        .catch(() => {});
      return NextResponse.json({ ok: true, result });
    }

    if (parsed.data.action === "reset_quota") {
      await resetQuotaUsage(parsed.data.provider);
      if (db) {
        await db
          .insert(auditLogs)
          .values({
            userId: session.userId,
            actor: session.actor,
            action: "admin_reset_quota",
            target: parsed.data.provider,
            details: { provider: parsed.data.provider },
          })
          .catch(() => {});
      }
      return NextResponse.json({ ok: true, provider: parsed.data.provider });
    }

    // test_email
    const resendKey = await resolveUserProviderKey(session.userId, "resend");
    const emailRes = await sendCveDigestEmail(
      [
        {
          cveId: "CVE-2026-ADMIN-TEST",
          severity: "CRITICAL",
          priorityScore: 99,
          isKev: true,
          watchlistName: "Admin System Diagnostic",
          description: "Diagnostic test alert sent from the GOD'S Eye Admin Console.",
        },
      ],
      {
        resendApiKey: resendKey,
        toEmail: session.email,
      }
    );

    if (db) {
      await db
        .insert(auditLogs)
        .values({
          userId: session.userId,
          actor: session.actor,
          action: "admin_test_email",
          target: session.email,
          details: emailRes,
        })
        .catch(() => {});
    }

    if (!emailRes.sent) {
      return NextResponse.json(
        { error: emailRes.reason || "Email delivery failed" },
        { status: 400 }
      );
    }

    return NextResponse.json({ ok: true, sentTo: session.email });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Admin action failed" },
      { status: 500 }
    );
  }
}
