import { NextResponse } from "next/server";
import { and, desc, eq, gte, sql } from "drizzle-orm";
import {
  getDb,
  cves,
  iocs,
  cveAlerts,
  watchlists,
  ipEnrichments,
  syncRuns,
  isDatabaseConfigured,
} from "@/db";
import { requireApiSession } from "@/lib/security/auth-helpers";
import { getAllQuotaUsages, isRedisConfigured } from "@/lib/cache/redis";
import { listUserApiKeySummaries } from "@/lib/storage/user-store";

export async function GET() {
  const session = await requireApiSession();
  if (!session.ok) return session.response;

  const [quotas, keySummaries] = await Promise.all([
    getAllQuotaUsages(),
    session.isGuest
      ? Promise.resolve([])
      : listUserApiKeySummaries(session.userId),
  ]);

  const keyMap = Object.fromEntries(keySummaries.map((k) => [k.provider, k.configured]));

  const services = {
    database: isDatabaseConfigured(),
    redis: isRedisConfigured(),
    nvdKey: Boolean(keyMap.nvd),
    abuseIpDbKey: Boolean(keyMap.abuseipdb),
    abuseChKey: Boolean(keyMap.abusech),
    virusTotalKey: Boolean(keyMap.virustotal),
    greyNoiseKey: Boolean(keyMap.greynoise),
    otxKey: Boolean(keyMap.otx),
    ipinfoToken: Boolean(keyMap.ipinfo),
    resendEmail: Boolean(keyMap.resend),
  };

  if (!services.database) {
    return NextResponse.json({
      dbConfigured: false,
      user: { name: session.actor, email: session.email },
      services,
      quotas,
      stats: {
        totalCves: 0,
        criticalCves: 0,
        kevCount: 0,
        openAlerts: 0,
        activeIocs: 0,
        triagedIps: 0,
      },
      topCves: [],
      recentIps: [],
      recentRuns: [],
    });
  }

  const db = getDb();
  const since7d = new Date(Date.now() - 7 * 86_400 * 1000);

  const [
    cveCountRows,
    criticalCountRows,
    kevCountRows,
    alertCountRows,
    iocCountRows,
    ipCountRows,
    topCves,
    recentIps,
    recentRuns,
  ] = await Promise.all([
    db.select({ count: sql<number>`count(*)::int` }).from(cves),
    db
      .select({ count: sql<number>`count(*)::int` })
      .from(cves)
      .where(eq(cves.severity, "CRITICAL")),
    db.select({ count: sql<number>`count(*)::int` }).from(cves).where(eq(cves.isKev, true)),
    session.isGuest
      ? Promise.resolve([{ count: 0 }])
      : db
          .select({ count: sql<number>`count(*)::int` })
          .from(cveAlerts)
          .innerJoin(watchlists, eq(cveAlerts.watchlistId, watchlists.id))
          .where(and(eq(watchlists.userId, session.userId), eq(cveAlerts.status, "new"))),
    db.select({ count: sql<number>`count(*)::int` }).from(iocs).where(eq(iocs.isActive, true)),
    session.isGuest
      ? Promise.resolve([{ count: 0 }])
      : db
          .select({ count: sql<number>`count(*)::int` })
          .from(ipEnrichments)
          .where(
            and(
              eq(ipEnrichments.userId, session.userId),
              gte(ipEnrichments.updatedAt, since7d)
            )
          ),
    db
      .select()
      .from(cves)
      .orderBy(desc(cves.priorityScore), desc(cves.publishedAt))
      .limit(8),
    session.isGuest
      ? Promise.resolve([])
      : db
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
          .limit(6),
    db.select().from(syncRuns).orderBy(desc(syncRuns.startedAt)).limit(8),
  ]);

  return NextResponse.json({
    dbConfigured: true,
    isGuest: session.isGuest,
    user: { name: session.actor, email: session.email, role: session.role },
    services,
    quotas,
    stats: {
      totalCves: cveCountRows[0]?.count ?? 0,
      criticalCves: criticalCountRows[0]?.count ?? 0,
      kevCount: kevCountRows[0]?.count ?? 0,
      openAlerts: alertCountRows[0]?.count ?? 0,
      activeIocs: iocCountRows[0]?.count ?? 0,
      triagedIps: ipCountRows[0]?.count ?? 0,
    },
    topCves,
    recentIps,
    recentRuns,
  });
}
