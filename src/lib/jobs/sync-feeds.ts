import "server-only";
import { eq, lt, sql } from "drizzle-orm";
import { getDb, iocs, syncRuns } from "@/db";
import {
  fetchBlocklistDeSshIps,
  fetchCinsScoreIps,
  fetchFeodoTrackerIocs,
  fetchMalwareBazaarHashes,
  fetchOpenPhishHosts,
  fetchPhishingArmyHosts,
  fetchSpamhausDropCidrs,
  fetchThreatFoxIocs,
  fetchUrlhausRecentIocs,
  type NormalizedIoc,
} from "@/lib/connectors/threat-feeds";
import { resolveUserProviderKey } from "@/lib/storage/user-store";

export interface SyncFeedsResult {
  runId: string;
  countsBySource: Record<string, number>;
  upserted: number;
  errors: string[];
}

export async function runThreatFeedSync(options?: { userId?: string }): Promise<SyncFeedsResult> {
  const db = getDb();
  const abuseChKey = await resolveUserProviderKey(options?.userId, "abusech");

  const [runRow] = await db
    .insert(syncRuns)
    .values({
      jobName: "sync_feeds",
      status: "running",
      cursorState: { startedAt: new Date().toISOString() },
    })
    .returning();

  const errors: string[] = [];
  const countsBySource: Record<string, number> = {};
  const allItems: NormalizedIoc[] = [];

  const results = await Promise.allSettled([
    fetchThreatFoxIocs(7, abuseChKey),
    fetchUrlhausRecentIocs(abuseChKey),
    fetchMalwareBazaarHashes(abuseChKey),
    fetchFeodoTrackerIocs(),
    fetchSpamhausDropCidrs(),
    fetchBlocklistDeSshIps(),
    fetchCinsScoreIps(),
    fetchOpenPhishHosts(),
    fetchPhishingArmyHosts(),
  ]);

  const sourceNames = [
    "threatfox",
    "urlhaus",
    "malwarebazaar",
    "feodo",
    "spamhaus_drop",
    "blocklist_de",
    "cinsscore",
    "openphish",
    "phishing_army",
  ];

  results.forEach((res, idx) => {
    const name = sourceNames[idx];
    if (res.status === "fulfilled") {
      countsBySource[name] = res.value.length;
      allItems.push(...res.value);
    } else {
      countsBySource[name] = 0;
      errors.push(`${name}: ${res.reason instanceof Error ? res.reason.message : String(res.reason)}`);
    }
  });

  const deduped = new Map<string, NormalizedIoc>();
  for (const item of allItems) {
    deduped.set(`${item.iocType}|${item.value}|${item.source}`, item);
  }

  let upserted = 0;
  const rows = Array.from(deduped.values());
  const chunkSize = 200;

  for (let i = 0; i < rows.length; i += chunkSize) {
    const chunk = rows.slice(i, i + chunkSize);
    await db
      .insert(iocs)
      .values(
        chunk.map((item) => ({
          iocType: item.iocType,
          value: item.value,
          rawValue: item.rawValue ?? null,
          port: item.port ?? null,
          ipNet: item.ipNet ?? null,
          source: item.source,
          threatType: item.threatType,
          malwareFamily: item.malwareFamily ?? null,
          confidence: item.confidence,
          tags: item.tags,
          referenceUrl: item.referenceUrl ?? null,
          metadata: item.metadata ?? {},
          firstSeen: item.firstSeen,
          lastSeen: item.lastSeen ?? null,
          expiresAt: item.expiresAt ?? null,
          isActive: true,
          updatedAt: new Date(),
        }))
      )
      .onConflictDoUpdate({
        target: [iocs.iocType, iocs.value, iocs.source],
        set: {
          confidence: sql`EXCLUDED.confidence`,
          metadata: sql`EXCLUDED.metadata`,
          referenceUrl: sql`EXCLUDED.reference_url`,
          lastSeen: new Date(),
          isActive: true,
          updatedAt: new Date(),
        },
      });
    upserted += chunk.length;
  }

  await db
    .update(iocs)
    .set({ isActive: false })
    .where(lt(iocs.expiresAt, new Date()));

  const finalStatus = errors.length === 0 ? "success" : upserted > 0 ? "partial" : "failed";
  await db
    .update(syncRuns)
    .set({
      status: finalStatus,
      recordsFetched: rows.length,
      recordsUpserted: upserted,
      errorSummary: errors.length > 0 ? errors.join(" | ").slice(0, 500) : null,
      finishedAt: new Date(),
    })
    .where(eq(syncRuns.id, runRow.id));

  return {
    runId: runRow.id,
    countsBySource,
    upserted,
    errors,
  };
}
