import "server-only";
import { desc, eq, inArray, sql } from "drizzle-orm";
import { getDb, cves, watchlists, cveAlerts, syncRuns } from "@/db";
import { fetchNvdModifiedCvesPaged } from "@/lib/connectors/nvd";
import { fetchCisaKevMap } from "@/lib/connectors/cisa-kev";
import { fetchEpssScores } from "@/lib/connectors/epss";
import { computeCvePriorityScore, matchesWatchlistRule } from "@/lib/scoring/cve-priority";
import { sendCveDigestEmail, type CveAlertDigestItem } from "@/lib/notify/alerts";
import { resolveUserProviderKey } from "@/lib/storage/user-store";

export interface SyncCvesResult {
  runId: string;
  fetched: number;
  totalAvailable: number;
  truncated: boolean;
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
  let endDate = now;
  let resumeStartIndex = 0;

  // Resume interrupted pagination if the previous run hit maxPages before reaching totalResults
  if (
    lastRun?.status === "success" &&
    !options?.lookbackHours &&
    lastRun.cursorState?.truncated === true &&
    typeof lastRun.cursorState?.lastModStartDate === "string" &&
    typeof lastRun.cursorState?.lastModEndDate === "string" &&
    typeof lastRun.cursorState?.nextStartIndex === "number"
  ) {
    const prevStart = new Date(lastRun.cursorState.lastModStartDate);
    const prevEnd = new Date(lastRun.cursorState.lastModEndDate);
    if (!Number.isNaN(prevStart.getTime()) && !Number.isNaN(prevEnd.getTime())) {
      startDate = prevStart;
      endDate = prevEnd;
      resumeStartIndex = lastRun.cursorState.nextStartIndex;
    }
  } else {
    const lastCursor = lastRun?.status === "success" ? lastRun.cursorState?.lastModEndDate : null;
    if (typeof lastCursor === "string" && !options?.lookbackHours) {
      const parsed = new Date(lastCursor);
      if (!Number.isNaN(parsed.getTime())) {
        // Overlap by 1 hour to avoid boundary misses
        startDate = new Date(parsed.getTime() - 3600 * 1000);
      }
    }
  }

  // NVD enforces max 120-day range per request
  const maxSpanMs = 115 * 24 * 3600 * 1000;
  if (endDate.getTime() - startDate.getTime() > maxSpanMs) {
    startDate = new Date(endDate.getTime() - maxSpanMs);
  }

  const [runRow] = await db
    .insert(syncRuns)
    .values({
      jobName: "sync_cves",
      status: "running",
      cursorState: {
        lastModStartDate: startDate.toISOString(),
        lastModEndDate: endDate.toISOString(),
        startIndex: resumeStartIndex,
      },
    })
    .returning();

  try {
    const [nvdPageResult, kevMap] = await Promise.all([
      fetchNvdModifiedCvesPaged({
        startDate,
        endDate,
        startIndex: resumeStartIndex,
        maxPages: options?.maxPages,
        apiKey: nvdKey,
      }),
      fetchCisaKevMap(),
    ]);

    const nvdItems = nvdPageResult.items;
    const epssMap = await fetchEpssScores(nvdItems.map((c) => c.cveId));

    const dedupedCves = new Map<string, typeof cves.$inferInsert>();
    const syncTime = new Date();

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

      dedupedCves.set(item.cveId, {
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
        updatedAt: syncTime,
      });
    }

    const rowsToUpsert = Array.from(dedupedCves.values());
    const upsertedIds = rowsToUpsert.map((r) => r.cveId);
    let upserted = 0;
    const chunkSize = 100;

    for (let i = 0; i < rowsToUpsert.length; i += chunkSize) {
      const chunk = rowsToUpsert.slice(i, i + chunkSize);
      await db
        .insert(cves)
        .values(chunk)
        .onConflictDoUpdate({
          target: cves.cveId,
          set: {
            lastModifiedAt: sql`EXCLUDED.last_modified_at`,
            severity: sql`EXCLUDED.severity`,
            cvssV3Score: sql`EXCLUDED.cvss_v3_score`,
            cvssV4Score: sql`EXCLUDED.cvss_v4_score`,
            cvssVector: sql`EXCLUDED.cvss_vector`,
            description: sql`EXCLUDED.description`,
            cwes: sql`EXCLUDED.cwes`,
            cpes: sql`EXCLUDED.cpes`,
            vendors: sql`EXCLUDED.vendors`,
            products: sql`EXCLUDED.products`,
            references: sql`EXCLUDED.references`,
            isKev: sql`EXCLUDED.is_kev`,
            kevDateAdded: sql`EXCLUDED.kev_date_added`,
            kevDueDate: sql`EXCLUDED.kev_due_date`,
            kevRansomware: sql`EXCLUDED.kev_ransomware`,
            kevNotes: sql`EXCLUDED.kev_notes`,
            epssScore: sql`EXCLUDED.epss_score`,
            epssPercentile: sql`EXCLUDED.epss_percentile`,
            priorityScore: sql`EXCLUDED.priority_score`,
            updatedAt: sql`EXCLUDED.updated_at`,
          },
        });
      upserted += chunk.length;
    }

    // Reconcile CISA KEV status across existing DB CVEs and insert recent missing KEV entries (last 60d)
    const kevEntries = Array.from(kevMap.values());
    const kevIds = kevEntries.map((k) => k.cveID);
    const existingKevRowsMap = new Map<
      string,
      {
        cvssV4Score: number | null;
        cvssV3Score: number | null;
        epssScore: number | null;
        isKev: boolean;
        kevDateAdded: string | null;
        kevDueDate: string | null;
      }
    >();
    for (let i = 0; i < kevIds.length; i += 500) {
      const batchIds = kevIds.slice(i, i + 500);
      const foundRows = await db
        .select({
          cveId: cves.cveId,
          cvssV4Score: cves.cvssV4Score,
          cvssV3Score: cves.cvssV3Score,
          epssScore: cves.epssScore,
          isKev: cves.isKev,
          kevDateAdded: cves.kevDateAdded,
          kevDueDate: cves.kevDueDate,
        })
        .from(cves)
        .where(inArray(cves.cveId, batchIds));
      for (const r of foundRows) {
        existingKevRowsMap.set(r.cveId, r);
      }
    }

    const cutoff60dStr = new Date(Date.now() - 60 * 86_400 * 1000).toISOString().slice(0, 10);
    const missingRecentKevs: Array<typeof cves.$inferInsert> = [];

    for (const kev of kevEntries) {
      const existing = existingKevRowsMap.get(kev.cveID);
      const kevRansomware = kev.knownRansomwareCampaignUse === "Known";
      if (existing) {
        if (
          !existing.isKev ||
          existing.kevDateAdded !== (kev.dateAdded || null) ||
          existing.kevDueDate !== (kev.dueDate || null)
        ) {
          const priorityScore = computeCvePriorityScore({
            cvssScore: existing.cvssV4Score ?? existing.cvssV3Score,
            isKev: true,
            kevRansomware,
            epssScore: existing.epssScore,
          });
          await db
            .update(cves)
            .set({
              isKev: true,
              kevDateAdded: kev.dateAdded || null,
              kevDueDate: kev.dueDate || null,
              kevRansomware,
              kevNotes: kev.notes || null,
              priorityScore,
              updatedAt: syncTime,
            })
            .where(eq(cves.cveId, kev.cveID));
          upsertedIds.push(kev.cveID);
          upserted += 1;
        }
      } else if (kev.dateAdded && kev.dateAdded >= cutoff60dStr) {
        const pubDate = new Date(`${kev.dateAdded}T00:00:00Z`);
        const validPub = Number.isNaN(pubDate.getTime()) ? syncTime : pubDate;
        const priorityScore = computeCvePriorityScore({
          cvssScore: 8.5,
          isKev: true,
          kevRansomware,
          epssScore: null,
        });
        missingRecentKevs.push({
          cveId: kev.cveID,
          publishedAt: validPub,
          lastModifiedAt: validPub,
          severity: kevRansomware ? "CRITICAL" : "HIGH",
          cvssV3Score: null,
          cvssV4Score: null,
          cvssVector: null,
          description: kev.shortDescription || kev.vulnerabilityName || kev.cveID,
          cwes: [],
          cpes: [],
          vendors: kev.vendorProject ? [kev.vendorProject] : [],
          products: kev.product ? [kev.product] : [],
          references: [],
          isKev: true,
          kevDateAdded: kev.dateAdded || null,
          kevDueDate: kev.dueDate || null,
          kevRansomware,
          kevNotes: kev.notes || null,
          epssScore: null,
          epssPercentile: null,
          priorityScore,
          updatedAt: syncTime,
        });
      }
    }

    for (let i = 0; i < missingRecentKevs.length; i += 100) {
      const chunk = missingRecentKevs.slice(i, i + 100);
      await db.insert(cves).values(chunk).onConflictDoNothing();
      for (const c of chunk) {
        upsertedIds.push(c.cveId);
      }
      upserted += chunk.length;
    }

    // Evaluate active watchlists on newly synced CVEs
    const activeRules = await db
      .select()
      .from(watchlists)
      .where(eq(watchlists.enabled, true));

    const digestItems: CveAlertDigestItem[] = [];
    let alertsCreated = 0;

    if (upsertedIds.length > 0) {
      const syncedRows: Array<typeof cves.$inferSelect> = [];
      for (let i = 0; i < upsertedIds.length; i += 500) {
        const batchIds = upsertedIds.slice(i, i + 500);
        const batchRows = await db
          .select()
          .from(cves)
          .where(inArray(cves.cveId, batchIds));
        syncedRows.push(...batchRows);
      }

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
        cursorState: {
          lastModStartDate: startDate.toISOString(),
          lastModEndDate: endDate.toISOString(),
          totalResults: nvdPageResult.totalResults,
          nextStartIndex: nvdPageResult.nextStartIndex,
          truncated: nvdPageResult.truncated,
        },
        recordsFetched: nvdItems.length,
        recordsUpserted: upserted,
        finishedAt: new Date(),
      })
      .where(eq(syncRuns.id, runRow.id));

    return {
      runId: runRow.id,
      fetched: nvdItems.length,
      totalAvailable: nvdPageResult.totalResults,
      truncated: nvdPageResult.truncated,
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
