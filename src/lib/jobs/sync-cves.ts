import "server-only";
import { desc, eq, inArray } from "drizzle-orm";
import { getDb, cves, watchlists, cveAlerts, syncRuns } from "@/db";
import { fetchNvdModifiedCves } from "@/lib/connectors/nvd";
import { fetchCisaKevMap } from "@/lib/connectors/cisa-kev";
import { fetchEpssScores } from "@/lib/connectors/epss";
import { computeCvePriorityScore, matchesWatchlistRule } from "@/lib/scoring/cve-priority";
import { sendCveDigestEmail, type CveAlertDigestItem } from "@/lib/notify/alerts";
import { resolveUserProviderKey } from "@/lib/storage/user-store";

export interface SyncCvesResult {
  runId: string;
  fetched: number;
  upserted: number;
  alertsCreated: number;
  emailSent: boolean;
  emailReason?: string;
}

export async function runCveSync(options?: {
  lookbackHours?: number;
  maxPages?: number;
  userId?: string;
  userEmail?: string;
}): Promise<SyncCvesResult> {
  const db = getDb();
  const [nvdKey, resendKey] = await Promise.all([
    resolveUserProviderKey(options?.userId, "nvd"),
    resolveUserProviderKey(options?.userId, "resend"),
  ]);

  const [lastRun] = await db
    .select()
    .from(syncRuns)
    .where(eq(syncRuns.jobName, "sync_cves"))
    .orderBy(desc(syncRuns.startedAt))
    .limit(1);

  const now = new Date();
  const defaultLookbackMs = (options?.lookbackHours ?? 48) * 3600 * 1000;
  let startDate = new Date(now.getTime() - defaultLookbackMs);

  const lastCursor = lastRun?.status === "success" ? lastRun.cursorState?.lastModEndDate : null;
  if (typeof lastCursor === "string" && !options?.lookbackHours) {
    const parsed = new Date(lastCursor);
    if (!Number.isNaN(parsed.getTime())) {
      // Overlap by 1 hour to avoid boundary misses
      startDate = new Date(parsed.getTime() - 3600 * 1000);
    }
  }

  // NVD enforces max 120-day range per request
  const maxSpanMs = 115 * 24 * 3600 * 1000;
  if (now.getTime() - startDate.getTime() > maxSpanMs) {
    startDate = new Date(now.getTime() - maxSpanMs);
  }

  const [runRow] = await db
    .insert(syncRuns)
    .values({
      jobName: "sync_cves",
      status: "running",
      cursorState: {
        lastModStartDate: startDate.toISOString(),
        lastModEndDate: now.toISOString(),
      },
    })
    .returning();

  try {
    const [nvdItems, kevMap] = await Promise.all([
      fetchNvdModifiedCves({
        startDate,
        endDate: now,
        maxPages: options?.maxPages ?? 5,
        apiKey: nvdKey,
      }),
      fetchCisaKevMap(),
    ]);

    const epssMap = await fetchEpssScores(nvdItems.map((c) => c.cveId));

    let upserted = 0;
    const upsertedIds: string[] = [];

    for (const item of nvdItems) {
      const kev = kevMap.get(item.cveId);
      const epss = epssMap.get(item.cveId);
      const isKev = Boolean(kev);
      const kevRansomware = kev?.knownRansomwareCampaignUse === "Known";
      const effectiveCvss = item.cvssV4Score ?? item.cvssV3Score;

      const priorityScore = computeCvePriorityScore({
        cvssScore: effectiveCvss,
        isKev,
        kevRansomware,
        epssScore: epss?.epss ?? null,
      });

      await db
        .insert(cves)
        .values({
          cveId: item.cveId,
          publishedAt: item.publishedAt,
          lastModifiedAt: item.lastModifiedAt,
          severity: item.severity,
          cvssV3Score: item.cvssV3Score,
          cvssV4Score: item.cvssV4Score,
          cvssVector: item.cvssVector,
          description: item.description,
          cwes: item.cwes,
          cpes: item.cpes,
          vendors: item.vendors,
          products: item.products,
          references: item.references,
          isKev,
          kevDateAdded: kev?.dateAdded ?? null,
          kevDueDate: kev?.dueDate ?? null,
          kevRansomware,
          kevNotes: kev?.notes ?? null,
          epssScore: epss?.epss ?? null,
          epssPercentile: epss?.percentile ?? null,
          priorityScore,
          updatedAt: new Date(),
        })
        .onConflictDoUpdate({
          target: cves.cveId,
          set: {
            lastModifiedAt: item.lastModifiedAt,
            severity: item.severity,
            cvssV3Score: item.cvssV3Score,
            cvssV4Score: item.cvssV4Score,
            cvssVector: item.cvssVector,
            description: item.description,
            cwes: item.cwes,
            cpes: item.cpes,
            vendors: item.vendors,
            products: item.products,
            references: item.references,
            isKev,
            kevDateAdded: kev?.dateAdded ?? null,
            kevDueDate: kev?.dueDate ?? null,
            kevRansomware,
            kevNotes: kev?.notes ?? null,
            epssScore: epss?.epss ?? null,
            epssPercentile: epss?.percentile ?? null,
            priorityScore,
            updatedAt: new Date(),
          },
        });

      upserted += 1;
      upsertedIds.push(item.cveId);
    }

    // Evaluate active watchlists on newly synced CVEs
    const activeRules = await db
      .select()
      .from(watchlists)
      .where(eq(watchlists.enabled, true));

    const digestItems: CveAlertDigestItem[] = [];
    let alertsCreated = 0;

    if (upsertedIds.length > 0) {
      const syncedRows = await db
        .select()
        .from(cves)
        .where(inArray(cves.cveId, upsertedIds));

      for (const row of syncedRows) {
        let matchedWatchlist = false;
        for (const rule of activeRules) {
          if (matchesWatchlistRule(row, rule)) {
            matchedWatchlist = true;
            const inserted = await db
              .insert(cveAlerts)
              .values({
                cveId: row.cveId,
                watchlistId: rule.id,
                status: "new",
              })
              .onConflictDoNothing()
              .returning();

            if (inserted.length > 0) {
              alertsCreated += 1;
              if (rule.notifyEmail) {
                digestItems.push({
                  cveId: row.cveId,
                  severity: row.severity,
                  priorityScore: row.priorityScore,
                  isKev: row.isKev,
                  watchlistName: rule.name,
                  description: row.description,
                });
              }
            }
          }
        }

        // Also surface brand-new CISA KEV or >= 9.0 CRITICAL CVEs published in last 36h in digest
        const ageMs = Date.now() - row.publishedAt.getTime();
        if (!matchedWatchlist && (row.isKev || (row.severity === "CRITICAL" && ageMs <= 36 * 3600 * 1000))) {
          digestItems.push({
            cveId: row.cveId,
            severity: row.severity,
            priorityScore: row.priorityScore,
            isKev: row.isKev,
            description: row.description,
          });
        }
      }
    }

    const emailResult = await sendCveDigestEmail(digestItems, {
      resendApiKey: resendKey,
      toEmail: options?.userEmail,
    });

    await db
      .update(syncRuns)
      .set({
        status: "success",
        recordsFetched: nvdItems.length,
        recordsUpserted: upserted,
        finishedAt: new Date(),
      })
      .where(eq(syncRuns.id, runRow.id));

    return {
      runId: runRow.id,
      fetched: nvdItems.length,
      upserted,
      alertsCreated,
      emailSent: emailResult.sent,
      emailReason: emailResult.reason,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    await db
      .update(syncRuns)
      .set({
        status: "failed",
        errorSummary: message.slice(0, 500),
        finishedAt: new Date(),
      })
      .where(eq(syncRuns.id, runRow.id));
    throw err;
  }
}
