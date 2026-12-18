import "server-only";
import { and, desc, eq, gte, sql } from "drizzle-orm";
import { auditLogs, cves, getDb, iocs, ipEnrichments, syncRuns } from "@/db";
import { analyzeHostWithPsl } from "@/lib/security/ip-guard";
import { resolveHashPresentation } from "@/lib/utils";
import {
  parseDashboardRange,
  type DashboardRange,
} from "@/lib/analytics/colors";

export { parseDashboardRange };

const RANGE_HOURS: Record<DashboardRange, number> = {
  "24h": 24,
  "7d": 7 * 24,
  "30d": 30 * 24,
  "90d": 90 * 24,
};

function toDayKey(date: Date): string {
  return date.toISOString().slice(0, 10);
}

function toWeekKey(dateStr: string): string {
  const d = new Date(`${dateStr}T00:00:00Z`);
  if (Number.isNaN(d.getTime())) return dateStr.slice(0, 10);
  const day = d.getUTCDay();
  const diff = (day + 6) % 7; // Monday start
  d.setUTCDate(d.getUTCDate() - diff);
  return d.toISOString().slice(0, 10);
}

function classifyCweCategory(cwes: string[]): string {
  const upper = cwes.map((c) => c.toUpperCase());
  if (upper.some((c) => ["CWE-89", "CWE-78", "CWE-94", "CWE-77", "CWE-611", "CWE-434"].includes(c))) {
    return "Injection / RCE";
  }
  if (upper.some((c) => ["CWE-119", "CWE-125", "CWE-787", "CWE-416", "CWE-190", "CWE-476", "CWE-120", "CWE-122"].includes(c))) {
    return "Memory Safety";
  }
  if (upper.some((c) => ["CWE-287", "CWE-306", "CWE-862", "CWE-863", "CWE-269", "CWE-798", "CWE-284", "CWE-285"].includes(c))) {
    return "Auth & Access Control";
  }
  if (upper.some((c) => ["CWE-79", "CWE-352", "CWE-918", "CWE-22", "CWE-601"].includes(c))) {
    return "Web / XSS / Traversal";
  }
  if (upper.some((c) => ["CWE-200", "CWE-522", "CWE-312", "CWE-532"].includes(c))) {
    return "Info Disclosure";
  }
  if (upper.some((c) => ["CWE-502", "CWE-20", "CWE-400", "CWE-770"].includes(c))) {
    return "Input / DoS / Deser";
  }
  return "Other Weaknesses";
}

function buildDayBuckets(start: Date, end: Date, maxDays = 90): string[] {
  const days: string[] = [];
  const cur = new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), start.getUTCDate()));
  const endDay = new Date(Date.UTC(end.getUTCFullYear(), end.getUTCMonth(), end.getUTCDate()));
  while (cur <= endDay && days.length < maxDays) {
    days.push(cur.toISOString().slice(0, 10));
    cur.setUTCDate(cur.getUTCDate() + 1);
  }
  return days;
}

export async function buildDashboardAnalytics(options: {
  range: DashboardRange;
  userId: string;
  isGuest: boolean;
}) {
  const db = getDb();
  const hours = RANGE_HOURS[options.range];
  const now = new Date();
  const rangeStart = new Date(now.getTime() - hours * 3600 * 1000);
  const prevStart = new Date(rangeStart.getTime() - hours * 3600 * 1000);
  const since24h = new Date(now.getTime() - 24 * 3600 * 1000);
  const since7dStr = new Date(now.getTime() - 7 * 86_400 * 1000).toISOString().slice(0, 10);
  const prev7dStr = new Date(now.getTime() - 14 * 86_400 * 1000).toISOString().slice(0, 10);
  const todayStr = now.toISOString().slice(0, 10);
  const in14dStr = new Date(now.getTime() + 14 * 86_400 * 1000).toISOString().slice(0, 10);
  const compareLabel = options.range === "24h" ? "vs yesterday" : "vs prev period";

  const [
    cvePeriodAggRows,
    iocPeriodAggRows,
    cveRows,
    allKevRows,
    recentIocRows,
    feedFreshnessRows,
    recentSyncRuns,
    allIpRows,
    userAuditRows,
    cvesNewTodayRows,
    iocsNewTodayRows,
  ] = await Promise.all([
    // Exact SQL period comparison counts for CVEs (not capped by chart row limits)
    db
      .select({
        curTotal: sql<number>`count(*) filter (where ${cves.publishedAt} >= ${rangeStart})::int`,
        prevTotal: sql<number>`count(*) filter (where ${cves.publishedAt} >= ${prevStart} and ${cves.publishedAt} < ${rangeStart})::int`,
        curCritical: sql<number>`count(*) filter (where ${cves.publishedAt} >= ${rangeStart} and upper(${cves.severity}) = 'CRITICAL')::int`,
        prevCritical: sql<number>`count(*) filter (where ${cves.publishedAt} >= ${prevStart} and ${cves.publishedAt} < ${rangeStart} and upper(${cves.severity}) = 'CRITICAL')::int`,
        curKev: sql<number>`count(*) filter (where ${cves.publishedAt} >= ${rangeStart} and ${cves.isKev} = true)::int`,
        prevKev: sql<number>`count(*) filter (where ${cves.publishedAt} >= ${prevStart} and ${cves.publishedAt} < ${rangeStart} and ${cves.isKev} = true)::int`,
      })
      .from(cves)
      .where(gte(cves.publishedAt, prevStart)),
    // Exact SQL period comparison counts for active IOCs
    db
      .select({
        curTotal: sql<number>`count(*) filter (where ${iocs.firstSeen} >= ${rangeStart})::int`,
        prevTotal: sql<number>`count(*) filter (where ${iocs.firstSeen} >= ${prevStart} and ${iocs.firstSeen} < ${rangeStart})::int`,
      })
      .from(iocs)
      .where(and(eq(iocs.isActive, true), gte(iocs.firstSeen, prevStart))),
    // Fetch lightweight CVE columns inside active window (25k cap covers full 90d charts)
    db
      .select({
        cveId: cves.cveId,
        publishedAt: cves.publishedAt,
        severity: cves.severity,
        cvssV3Score: cves.cvssV3Score,
        cvssV4Score: cves.cvssV4Score,
        epssScore: cves.epssScore,
        priorityScore: cves.priorityScore,
        isKev: cves.isKev,
        vendors: cves.vendors,
        products: cves.products,
        cwes: cves.cwes,
      })
      .from(cves)
      .where(gte(cves.publishedAt, rangeStart))
      .orderBy(desc(cves.publishedAt))
      .limit(25_000),
    db
      .select({
        cveId: cves.cveId,
        kevDateAdded: cves.kevDateAdded,
        kevDueDate: cves.kevDueDate,
        kevRansomware: cves.kevRansomware,
        vendors: cves.vendors,
        products: cves.products,
      })
      .from(cves)
      .where(eq(cves.isKev, true))
      .limit(5000),
    // Fetch active IOCs inside active window WITHOUT bulky JSONB metadata (50k cap covers full 90d charts)
    db
      .select({
        iocType: iocs.iocType,
        value: iocs.value,
        source: iocs.source,
        threatType: iocs.threatType,
        malwareFamily: iocs.malwareFamily,
        confidence: iocs.confidence,
        metaDesc: sql<string | null>`${iocs.metadata}->>'description'`,
        fileType: sql<string | null>`${iocs.metadata}->>'fileType'`,
        fileName: sql<string | null>`${iocs.metadata}->>'fileName'`,
        firstSeen: iocs.firstSeen,
      })
      .from(iocs)
      .where(and(eq(iocs.isActive, true), gte(iocs.firstSeen, rangeStart)))
      .orderBy(desc(iocs.firstSeen))
      .limit(50_000),
    // SQL GROUP BY for feed freshness across ALL active IOCs (~9 tiny rows)
    db
      .select({
        source: iocs.source,
        lastSeen: sql<Date | null>`max(${iocs.firstSeen})`,
        activeCount: sql<number>`count(*)::int`,
      })
      .from(iocs)
      .where(eq(iocs.isActive, true))
      .groupBy(iocs.source),
    db
      .select({
        id: syncRuns.id,
        jobName: syncRuns.jobName,
        status: syncRuns.status,
        recordsFetched: syncRuns.recordsFetched,
        recordsUpserted: syncRuns.recordsUpserted,
        startedAt: syncRuns.startedAt,
      })
      .from(syncRuns)
      .orderBy(desc(syncRuns.startedAt))
      .limit(24),
    options.isGuest
      ? Promise.resolve([])
      : db
          .select({
            ip: ipEnrichments.ip,
            riskScore: ipEnrichments.riskScore,
            verdict: ipEnrichments.verdict,
            tier1Data: ipEnrichments.tier1Data,
            updatedAt: ipEnrichments.updatedAt,
          })
          .from(ipEnrichments)
          .where(eq(ipEnrichments.userId, options.userId))
          .orderBy(desc(ipEnrichments.updatedAt))
          .limit(300),
    options.isGuest
      ? Promise.resolve([])
      : db
          .select({
            action: auditLogs.action,
            target: auditLogs.target,
            details: auditLogs.details,
            createdAt: auditLogs.createdAt,
          })
          .from(auditLogs)
          .where(
            and(
              eq(auditLogs.userId, options.userId),
              gte(auditLogs.createdAt, rangeStart)
            )
          )
          .orderBy(desc(auditLogs.createdAt))
          .limit(500),
    db
      .select({ count: sql<number>`count(*)::int` })
      .from(cves)
      .where(gte(cves.publishedAt, since24h)),
    db
      .select({ count: sql<number>`count(*)::int` })
      .from(iocs)
      .where(and(eq(iocs.isActive, true), gte(iocs.firstSeen, since24h))),
  ]);

  // --- CVE Analytics ---
  const cvesInRange = cveRows;
  const cvePeriodAgg = cvePeriodAggRows[0] ?? {
    curTotal: cvesInRange.length,
    prevTotal: 0,
    curCritical: 0,
    prevCritical: 0,
    curKev: 0,
    prevKev: 0,
  };
  const iocPeriodAgg = iocPeriodAggRows[0] ?? {
    curTotal: recentIocRows.length,
    prevTotal: 0,
  };

  const dayBuckets = buildDayBuckets(rangeStart, now);
  const cveDailyMap = new Map<string, { critical: number; high: number; medium: number; total: number }>();
  for (const d of dayBuckets) cveDailyMap.set(d, { critical: 0, high: 0, medium: 0, total: 0 });

  const severityCounts: Record<string, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  const vendorCounts = new Map<string, number>();
  const productCounts = new Map<string, number>();
  const cweCounts = new Map<string, number>();
  const epssBuckets = [
    { label: "0–1%", count: 0 },
    { label: "1–5%", count: 0 },
    { label: "5–20%", count: 0 },
    { label: "20–50%", count: 0 },
    { label: "50–80%", count: 0 },
    { label: "80–100%", count: 0 },
  ];

  const priorityMatrix: Array<{
    cveId: string;
    cvss: number;
    epss: number;
    isKev: boolean;
    severity: string;
    priority: number;
  }> = [];

  for (const c of cvesInRange) {
    const sev = c.severity.toUpperCase();
    if (sev in severityCounts) severityCounts[sev] += 1;

    const dk = toDayKey(c.publishedAt);
    const bucket = cveDailyMap.get(dk);
    if (bucket) {
      bucket.total += 1;
      if (sev === "CRITICAL") bucket.critical += 1;
      else if (sev === "HIGH") bucket.high += 1;
      else if (sev === "MEDIUM") bucket.medium += 1;
    }

    for (const v of c.vendors.slice(0, 3)) {
      if (v) vendorCounts.set(v, (vendorCounts.get(v) ?? 0) + 1);
    }
    for (const p of c.products.slice(0, 3)) {
      const clean = p.replaceAll("_", " ");
      if (clean) productCounts.set(clean, (productCounts.get(clean) ?? 0) + 1);
    }

    const cweCat = classifyCweCategory(c.cwes);
    cweCounts.set(cweCat, (cweCounts.get(cweCat) ?? 0) + 1);

    if (c.epssScore !== null) {
      const pct = c.epssScore * 100;
      if (pct < 1) epssBuckets[0].count += 1;
      else if (pct < 5) epssBuckets[1].count += 1;
      else if (pct < 20) epssBuckets[2].count += 1;
      else if (pct < 50) epssBuckets[3].count += 1;
      else if (pct < 80) epssBuckets[4].count += 1;
      else epssBuckets[5].count += 1;
    }

    const cvss = c.cvssV4Score ?? c.cvssV3Score;
    if (cvss !== null && c.epssScore !== null && priorityMatrix.length < 180) {
      priorityMatrix.push({
        cveId: c.cveId,
        cvss: Number(cvss.toFixed(1)),
        epss: Number((c.epssScore * 100).toFixed(1)),
        isKev: c.isKev,
        severity: sev,
        priority: c.priorityScore,
      });
    }
  }

  // KEV metrics (7d new, <=14d due, weekly timeline, due-date countdown)
  const newKev7d = allKevRows.filter((k) => k.kevDateAdded && k.kevDateAdded >= since7dStr).length;
  const prevKev7d = allKevRows.filter(
    (k) => k.kevDateAdded && k.kevDateAdded >= prev7dStr && k.kevDateAdded < since7dStr
  ).length;
  const due14dItems = allKevRows
    .filter((k) => k.kevDueDate && k.kevDueDate >= todayStr && k.kevDueDate <= in14dStr)
    .sort((a, b) => (a.kevDueDate! < b.kevDueDate! ? -1 : 1));
  const dueUpcomingOrOverdue = allKevRows
    .filter((k) => k.kevDueDate)
    .map((k) => {
      const dueMs = new Date(`${k.kevDueDate}T00:00:00Z`).getTime();
      const todayMs = new Date(`${todayStr}T00:00:00Z`).getTime();
      const daysLeft = Math.round((dueMs - todayMs) / 86_400_000);
      return {
        cveId: k.cveId,
        dueDate: k.kevDueDate!,
        daysLeft,
        ransomware: k.kevRansomware,
        component: k.vendors[0] || k.products[0] || "Vendor advisory",
      };
    })
    .filter((k) => k.daysLeft >= -7 && k.daysLeft <= 45)
    .sort((a, b) => a.daysLeft - b.daysLeft)
    .slice(0, 8);

  const kevWeeklyMap = new Map<string, { ransomware: number; other: number }>();
  for (const k of allKevRows) {
    if (!k.kevDateAdded) continue;
    const addedDate = new Date(`${k.kevDateAdded}T00:00:00Z`);
    if (Number.isNaN(addedDate.getTime()) || addedDate < rangeStart) continue;
    const wk = toWeekKey(k.kevDateAdded);
    const cur = kevWeeklyMap.get(wk) ?? { ransomware: 0, other: 0 };
    if (k.kevRansomware) cur.ransomware += 1;
    else cur.other += 1;
    kevWeeklyMap.set(wk, cur);
  }

  // --- Threat Feed Analytics ---
  const iocsInRange = recentIocRows;

  const iocMixCounts: Record<string, number> = {
    IPv4: 0,
    Domain: 0,
    Hostname: 0,
    Hash: 0,
  };
  const sourceTotals = new Map<string, number>();
  const malwareCounts = new Map<string, number>();
  const hostingCounts = new Map<string, number>();
  const tldCounts = new Map<string, number>();
  const iocAgeBuckets = [
    { label: "<24h", count: 0 },
    { label: "1–3d", count: 0 },
    { label: "3–7d", count: 0 },
    { label: "7–30d", count: 0 },
    { label: "30–90d", count: 0 },
    { label: "90d+", count: 0 },
  ];
  const confidenceBuckets = [
    { label: "<50%", count: 0 },
    { label: "50–69%", count: 0 },
    { label: "70–79%", count: 0 },
    { label: "80–89%", count: 0 },
    { label: "90–100%", count: 0 },
  ];

  const iocDailySourceMap = new Map<string, Record<string, number>>();
  for (const d of dayBuckets) iocDailySourceMap.set(d, {});

  for (const i of iocsInRange) {
    if (i.iocType === "ip") iocMixCounts.IPv4 += 1;
    else if (i.iocType === "domain") iocMixCounts.Domain += 1;
    else if (i.iocType === "hostname") iocMixCounts.Hostname += 1;
    else if (i.iocType === "sha256" || i.iocType === "sha1" || i.iocType === "md5") {
      iocMixCounts.Hash += 1;
      const pres = resolveHashPresentation({
        malwareFamily: i.malwareFamily,
        threatType: i.threatType,
        metadata: {
          description: i.metaDesc,
          fileType: i.fileType,
          fileName: i.fileName,
        },
      });
      if (pres.malwareLabel && pres.malwareLabel !== "Unclassified Malware") {
        malwareCounts.set(pres.malwareLabel, (malwareCounts.get(pres.malwareLabel) ?? 0) + 1);
      }
    }

    if (
      i.malwareFamily &&
      i.iocType !== "sha256" &&
      i.iocType !== "sha1" &&
      i.iocType !== "md5" &&
      !["Phishing", "Phishing Army", "CINS Badguys", "SSH Brute-Force"].includes(i.malwareFamily) &&
      !i.malwareFamily.startsWith("SBL")
    ) {
      malwareCounts.set(i.malwareFamily, (malwareCounts.get(i.malwareFamily) ?? 0) + 1);
    }

    sourceTotals.set(i.source, (sourceTotals.get(i.source) ?? 0) + 1);
    const dk = toDayKey(i.firstSeen);
    const dayObj = iocDailySourceMap.get(dk);
    if (dayObj) {
      dayObj[i.source] = (dayObj[i.source] ?? 0) + 1;
    }

    if (i.iocType === "hostname" || i.iocType === "domain") {
      const psl = analyzeHostWithPsl(i.value);
      if (psl.valid && psl.publicSuffix) {
        tldCounts.set(`.${psl.publicSuffix}`, (tldCounts.get(`.${psl.publicSuffix}`) ?? 0) + 1);
      }
      if (i.iocType === "hostname" && psl.valid && psl.rootDomain) {
        hostingCounts.set(psl.rootDomain, (hostingCounts.get(psl.rootDomain) ?? 0) + 1);
      }
    }

    const ageDays = (now.getTime() - i.firstSeen.getTime()) / 86_400_000;
    if (ageDays < 1) iocAgeBuckets[0].count += 1;
    else if (ageDays < 3) iocAgeBuckets[1].count += 1;
    else if (ageDays < 7) iocAgeBuckets[2].count += 1;
    else if (ageDays < 30) iocAgeBuckets[3].count += 1;
    else if (ageDays < 90) iocAgeBuckets[4].count += 1;
    else iocAgeBuckets[5].count += 1;

    if (i.confidence < 50) confidenceBuckets[0].count += 1;
    else if (i.confidence < 70) confidenceBuckets[1].count += 1;
    else if (i.confidence < 80) confidenceBuckets[2].count += 1;
    else if (i.confidence < 90) confidenceBuckets[3].count += 1;
    else confidenceBuckets[4].count += 1;
  }

  // --- IP Triage Analytics ---
  const ipsInRange = allIpRows.filter((r) => r.updatedAt >= rangeStart);
  const countryCounts = new Map<string, number>();
  const asnCounts = new Map<string, number>();
  const verdictCounts: Record<string, number> = {
    malicious: 0,
    suspicious: 0,
    benign: 0,
    noise: 0,
    unknown: 0,
  };
  const portCounts = new Map<string, number>();

  for (const row of ipsInRange) {
    const v = row.verdict.toLowerCase();
    verdictCounts[v in verdictCounts ? v : "unknown"] += 1;

    const t1 = (row.tier1Data ?? {}) as {
      geo?: { country?: string; countryCode?: string; asn?: string; asLabel?: string };
      internetDb?: { ports?: number[] };
    };
    const country = t1.geo?.country || t1.geo?.countryCode;
    if (country) {
      countryCounts.set(country, (countryCounts.get(country) ?? 0) + 1);
    }
    const asnLabel = t1.geo?.asn
      ? `${t1.geo.asn}${t1.geo.asLabel ? ` ${t1.geo.asLabel}` : ""}`
      : t1.geo?.asLabel;
    if (asnLabel) {
      asnCounts.set(asnLabel, (asnCounts.get(asnLabel) ?? 0) + 1);
    }
    for (const p of t1.internetDb?.ports ?? []) {
      portCounts.set(String(p), (portCounts.get(String(p)) ?? 0) + 1);
    }
  }

  // Multi-check Risk Score Timeline from audit_logs (for IPs checked >1 time)
  const ipTimelineMap = new Map<
    string,
    Array<{ timestamp: string; riskScore: number; verdict: string }>
  >();
  const analystDailyMap = new Map<string, { cacheHits: number; freshCalls: number }>();
  for (const d of dayBuckets) analystDailyMap.set(d, { cacheHits: 0, freshCalls: 0 });

  for (const log of userAuditRows) {
    if (log.action === "ip_triage" || log.action === "ip_deep_check") {
      const dk = toDayKey(log.createdAt);
      const dayEntry = analystDailyMap.get(dk);
      const details = (log.details ?? {}) as {
        riskScore?: number;
        verdict?: string;
        fromCache?: boolean;
      };
      if (dayEntry) {
        if (details.fromCache) dayEntry.cacheHits += 1;
        else dayEntry.freshCalls += 1;
      }
      if (log.target && typeof details.riskScore === "number") {
        const list = ipTimelineMap.get(log.target) ?? [];
        list.push({
          timestamp: log.createdAt.toISOString(),
          riskScore: details.riskScore,
          verdict: String(details.verdict || "unknown"),
        });
        ipTimelineMap.set(log.target, list);
      }
    }
  }

  const repeatIpTimelines = Array.from(ipTimelineMap.entries())
    .filter(([, points]) => points.length >= 2)
    .map(([ip, points]) => ({
      ip,
      points: points.sort((a, b) => a.timestamp.localeCompare(b.timestamp)),
    }))
    .slice(0, 5);

  // Feed freshness status rows
  const allTrackedSources = [
    "threatfox",
    "urlhaus",
    "malwarebazaar",
    "feodo",
    "spamhaus_drop",
    "openphish",
    "phishing_army",
    "blocklist_de",
    "cinsscore",
  ];
  const freshnessMap = new Map(
    feedFreshnessRows.map((r) => [
      r.source,
      {
        lastSeen: r.lastSeen ? new Date(r.lastSeen) : null,
        activeCount: r.activeCount,
      },
    ])
  );
  const feedFreshness = allTrackedSources.map((src) => {
    const info = freshnessMap.get(src);
    const last = info?.lastSeen ?? null;
    const ageHrs = last ? (now.getTime() - last.getTime()) / 3_600_000 : Infinity;
    const health: "green" | "amber" | "red" =
      ageHrs <= 24 ? "green" : ageHrs <= 72 ? "amber" : "red";
    return {
      source: src,
      lastSeen: last ? last.toISOString() : null,
      health,
      activeCount: info?.activeCount ?? 0,
    };
  });

  // KPI sparkline trends (last 7 day buckets)
  const last7Days = dayBuckets.slice(-7);
  const cveSpark = last7Days.map((d) => cveDailyMap.get(d)?.total ?? 0);
  const criticalSpark = last7Days.map((d) => cveDailyMap.get(d)?.critical ?? 0);
  const iocSpark = last7Days.map((d) =>
    Object.values(iocDailySourceMap.get(d) ?? {}).reduce((a, b) => a + b, 0)
  );

  const topMapEntries = (m: Map<string, number>, limit = 8) =>
    Array.from(m.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, limit)
      .map(([label, count]) => ({ label, count }));

  return {
    range: options.range,
    compareLabel,
    todayStrip: {
      date: todayStr,
      newCves24h: cvesNewTodayRows[0]?.count ?? 0,
      newIocs24h: iocsNewTodayRows[0]?.count ?? 0,
      newKev7d,
      kevDue14d: due14dItems.length,
    },
    kpiTrends: {
      totalCvesDelta: cvePeriodAgg.curTotal - cvePeriodAgg.prevTotal,
      criticalCvesDelta: cvePeriodAgg.curCritical - cvePeriodAgg.prevCritical,
      kevDelta: cvePeriodAgg.curKev - cvePeriodAgg.prevKev,
      newKev7d,
      newKev7dDelta: newKev7d - prevKev7d,
      kevDue14d: due14dItems.length,
      iocsDelta: iocPeriodAgg.curTotal - iocPeriodAgg.prevTotal,
      cveSpark,
      criticalSpark,
      iocSpark,
    },
    vulnerabilities: {
      priorityMatrix,
      volumeByDay: dayBuckets.map((date) => ({
        date,
        ...(cveDailyMap.get(date) ?? { critical: 0, high: 0, medium: 0, total: 0 }),
      })),
      kevWeekly: Array.from(kevWeeklyMap.entries())
        .sort((a, b) => a[0].localeCompare(b[0]))
        .map(([week, counts]) => ({ week, ...counts })),
      severityDonut: Object.entries(severityCounts).map(([label, count]) => ({
        label,
        count,
      })),
      topVendors: topMapEntries(vendorCounts, 8),
      topProducts: topMapEntries(productCounts, 8),
      epssDistribution: epssBuckets,
      kevCountdown: dueUpcomingOrOverdue,
      cweBreakdown: topMapEntries(cweCounts, 8),
    },
    threatFeeds: {
      iocMix: Object.entries(iocMixCounts).map(([label, count]) => ({ label, count })),
      dailyBySource: dayBuckets.map((date) => ({
        date,
        sources: iocDailySourceMap.get(date) ?? {},
      })),
      sourceContribution: topMapEntries(sourceTotals, 10),
      topMalwareFamilies: topMapEntries(malwareCounts, 10),
      phishingHostingAbuse: topMapEntries(hostingCounts, 8),
      tldRanking: topMapEntries(tldCounts, 8),
      iocAgeHistogram: iocAgeBuckets,
      confidenceDistribution: confidenceBuckets,
    },
    ipTriage: {
      countries: topMapEntries(countryCounts, 8),
      topAsns: topMapEntries(asnCounts, 8),
      verdictSplit: Object.entries(verdictCounts)
        .filter(([, c]) => c > 0)
        .map(([label, count]) => ({ label, count })),
      openPorts: topMapEntries(portCounts, 10),
      repeatIpTimelines,
    },
    system: {
      syncHistory: recentSyncRuns
        .slice()
        .reverse()
        .map((r) => ({
          id: r.id,
          jobName: r.jobName,
          status: r.status,
          recordsUpserted: r.recordsUpserted,
          startedAt: r.startedAt.toISOString(),
        })),
      feedFreshness,
      analystActivity: dayBuckets.map((date) => ({
        date,
        ...(analystDailyMap.get(date) ?? { cacheHits: 0, freshCalls: 0 }),
      })),
    },
  };
}
