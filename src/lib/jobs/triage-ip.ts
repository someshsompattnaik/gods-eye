import "server-only";
import { and, eq, inArray, or, sql } from "drizzle-orm";
import { getDb, iocs, cves, ipEnrichments, isDatabaseConfigured } from "@/db";
import { validateAndClassifyIp } from "@/lib/security/ip-guard";
import { lookupInternetDb, type InternetDbResult } from "@/lib/connectors/internetdb";
import { lookupShodanHost, type ShodanHostResult } from "@/lib/connectors/shodan";
import { lookupAbuseIpDb, type AbuseIpDbResult } from "@/lib/connectors/abuseipdb";
import { lookupGeoAndRdap, type IpGeoRdapResult } from "@/lib/connectors/ipinfo";
import {
  lookupGreyNoiseIp,
  lookupOtxIp,
  lookupVirusTotalIp,
  type GreyNoiseResult,
  type OtxIpResult,
  type VirusTotalIpResult,
} from "@/lib/connectors/deep-intel";
import { fetchCisaKevMap } from "@/lib/connectors/cisa-kev";
import {
  computeIpRiskVerdict,
  type IpVerdict,
  type ScoreBreakdownItem,
} from "@/lib/scoring/ip-risk";
import { resolveAllKeysForUser } from "@/lib/storage/user-store";

export interface MatchedLocalIoc {
  id: string;
  iocType: string;
  value: string;
  rawValue?: string | null;
  port?: number | null;
  source: string;
  threatType: string;
  malwareFamily: string | null;
  confidence: number;
  tags: string[];
  firstSeen?: string | null;
  lastSeen?: string | null;
  referenceUrl?: string | null;
  matchReason?: string;
}

export interface CrossLinkedCve {
  cveId: string;
  severity: string;
  isKev: boolean;
  priorityScore: number;
  epssScore: number | null;
}

export interface IpTriageReport {
  ip: string;
  isPrivateOrReserved: boolean;
  reservedReason?: string;
  riskScore: number;
  verdict: IpVerdict;
  reasons: string[];
  scoreBreakdown: ScoreBreakdownItem[];
  geo: IpGeoRdapResult | null;
  internetDb: InternetDbResult | null;
  abuseIpDb: AbuseIpDbResult | null;
  otx: OtxIpResult | null;
  virusTotal: VirusTotalIpResult | null;
  greyNoise: GreyNoiseResult | null;
  shodan: ShodanHostResult | null;
  matchedIocs: MatchedLocalIoc[];
  matchedCves: CrossLinkedCve[];
  updatedAt: string;
  fromCache: boolean;
}

async function findLocalIocHits(ip: string): Promise<MatchedLocalIoc[]> {
  if (!isDatabaseConfigured()) return [];
  try {
    const db = getDb();
    const rows = await db
      .select({
        id: iocs.id,
        iocType: iocs.iocType,
        value: iocs.value,
        rawValue: iocs.rawValue,
        port: iocs.port,
        source: iocs.source,
        threatType: iocs.threatType,
        malwareFamily: iocs.malwareFamily,
        confidence: iocs.confidence,
        tags: iocs.tags,
        firstSeen: iocs.firstSeen,
        lastSeen: iocs.lastSeen,
        referenceUrl: iocs.referenceUrl,
      })
      .from(iocs)
      .where(
        and(
          eq(iocs.isActive, true),
          or(eq(iocs.value, ip), sql`${iocs.ipNet} >>= ${ip}::inet`)
        )
      )
      .limit(25);

    return rows.map((r) => {
      let matchReason = `Exact IPv4 indicator match (${r.value})`;
      if (r.iocType === "cidr") {
        matchReason = `IP falls inside listed malicious CIDR range (${r.value})`;
      } else if (r.port) {
        matchReason = `Exact IPv4 + port match (${r.value}:${r.port})`;
      } else if (r.value !== ip) {
        matchReason = `Network match against ${r.iocType.toUpperCase()} (${r.value})`;
      }
      return {
        id: r.id,
        iocType: r.iocType,
        value: r.value,
        rawValue: r.rawValue,
        port: r.port,
        source: r.source,
        threatType: r.threatType,
        malwareFamily: r.malwareFamily,
        confidence: r.confidence,
        tags: r.tags,
        firstSeen: r.firstSeen ? r.firstSeen.toISOString() : null,
        lastSeen: r.lastSeen ? r.lastSeen.toISOString() : null,
        referenceUrl: r.referenceUrl,
        matchReason,
      };
    });
  } catch {
    return [];
  }
}

async function crossLinkCves(cveIds: string[]): Promise<CrossLinkedCve[]> {
  if (cveIds.length === 0) return [];
  const uniqueIds = Array.from(new Set(cveIds)).slice(0, 30);

  const localMap = new Map<string, CrossLinkedCve>();
  if (isDatabaseConfigured()) {
    try {
      const db = getDb();
      const rows = await db
        .select({
          cveId: cves.cveId,
          severity: cves.severity,
          isKev: cves.isKev,
          priorityScore: cves.priorityScore,
          epssScore: cves.epssScore,
        })
        .from(cves)
        .where(inArray(cves.cveId, uniqueIds));
      for (const r of rows) {
        localMap.set(r.cveId, r);
      }
    } catch {
      // ignore db read issue
    }
  }

  let kevMap = new Map<string, unknown>();
  try {
    kevMap = await fetchCisaKevMap();
  } catch {
    // non-fatal
  }

  return uniqueIds.map((cveId) => {
    const existing = localMap.get(cveId);
    if (existing) return existing;
    const isKev = kevMap.has(cveId);
    return {
      cveId,
      severity: isKev ? "CRITICAL" : "UNKNOWN",
      isKev,
      priorityScore: isKev ? 75 : 30,
      epssScore: null,
    };
  });
}

export async function triageSingleIp(
  rawIp: string,
  options?: {
    deepCheck?: boolean;
    forceRefresh?: boolean;
    userId?: string;
    guestMode?: boolean;
  }
): Promise<IpTriageReport> {
  const check = validateAndClassifyIp(rawIp);
  if (!check.valid) {
    throw new Error(check.reason || "Invalid IP address");
  }

  const ip = check.normalized;
  if (check.isPrivateOrReserved) {
    return {
      ip,
      isPrivateOrReserved: true,
      reservedReason: check.reason,
      riskScore: 0,
      verdict: "private",
      reasons: [`Blocked external lookup: ${check.reason}`],
      scoreBreakdown: [],
      geo: null,
      internetDb: null,
      abuseIpDb: null,
      otx: null,
      virusTotal: null,
      greyNoise: null,
      shodan: null,
      matchedIocs: [],
      matchedCves: [],
      updatedAt: new Date().toISOString(),
      fromCache: false,
    };
  }

  const includeDeep = options?.deepCheck !== false;

  if (isDatabaseConfigured() && options?.userId && !options?.guestMode && !options?.forceRefresh) {
    try {
      const db = getDb();
      const [existing] = await db
        .select()
        .from(ipEnrichments)
        .where(and(eq(ipEnrichments.userId, options.userId), eq(ipEnrichments.ip, ip)))
        .limit(1);

      if (existing) {
        const ageMs = Date.now() - existing.updatedAt.getTime();
        const t2Raw = (existing.tier2Data ?? null) as Record<string, unknown> | null;
        const hasTier2 = Boolean(t2Raw && "shodan" in t2Raw);
        if (ageMs < 12 * 3600 * 1000 && (!includeDeep || hasTier2)) {
          const t1 = existing.tier1Data as {
            geo?: IpGeoRdapResult;
            internetDb?: InternetDbResult;
            abuseIpDb?: AbuseIpDbResult;
            otx?: OtxIpResult;
          };
          const t2 = (existing.tier2Data ?? {}) as {
            virusTotal?: VirusTotalIpResult;
            greyNoise?: GreyNoiseResult;
            shodan?: ShodanHostResult;
          };
          const sum = existing.summary as {
            reasons?: string[];
            scoreBreakdown?: ScoreBreakdownItem[];
          };
          let cachedIocs = existing.matchedIocs as unknown as MatchedLocalIoc[];
          if (cachedIocs.length > 0 && cachedIocs.some((i) => !i.firstSeen || !i.matchReason)) {
            const freshHits = await findLocalIocHits(ip);
            if (freshHits.length > 0) cachedIocs = freshHits;
          }
          const cachedCves = existing.matchedCves as unknown as CrossLinkedCve[];
          const cachedBreakdown =
            Array.isArray(sum.scoreBreakdown) && sum.scoreBreakdown.length > 0
              ? sum.scoreBreakdown
              : computeIpRiskVerdict({
                  localIocCount: cachedIocs.length,
                  maxLocalConfidence: cachedIocs.reduce((m, i) => Math.max(m, i.confidence ?? 0), 0),
                  localIocSources: Array.from(new Set(cachedIocs.map((i) => i.source))),
                  abuseConfidenceScore: t1.abuseIpDb?.available
                    ? t1.abuseIpDb.abuseConfidenceScore
                    : 0,
                  abuseTotalReports: t1.abuseIpDb?.available ? t1.abuseIpDb.totalReports : 0,
                  abuseAvailable: Boolean(t1.abuseIpDb?.available),
                  vtMalicious: t2.virusTotal?.available ? t2.virusTotal.malicious : 0,
                  vtSuspicious: t2.virusTotal?.available ? t2.virusTotal.suspicious : 0,
                  vtChecked: Boolean(t2.virusTotal?.available),
                  internetDbVulnCount: t1.internetDb?.vulns.length ?? 0,
                  kevMatchedCount: cachedCves.filter((c) => c.isKev).length,
                  otxPulseCount: t1.otx?.available ? t1.otx.pulseCount : 0,
                  otxAvailable: Boolean(t1.otx?.available),
                  greyNoiseRiot: Boolean(t2.greyNoise?.available && t2.greyNoise.riot),
                  greyNoiseScanner: Boolean(t2.greyNoise?.available && t2.greyNoise.noise),
                  greyNoiseChecked: Boolean(t2.greyNoise?.available),
                }).scoreBreakdown;

          return {
            ip,
            isPrivateOrReserved: false,
            riskScore: existing.riskScore,
            verdict: existing.verdict as IpVerdict,
            reasons: sum.reasons ?? [],
            scoreBreakdown: cachedBreakdown,
            geo: t1.geo ?? null,
            internetDb: t1.internetDb ?? null,
            abuseIpDb: t1.abuseIpDb ?? null,
            otx: t1.otx ?? null,
            virusTotal: t2.virusTotal ?? null,
            greyNoise: t2.greyNoise ?? null,
            shodan: t2.shodan ?? null,
            matchedIocs: cachedIocs,
            matchedCves: cachedCves,
            updatedAt: existing.updatedAt.toISOString(),
            fromCache: true,
          };
        }
      }
    } catch {
      // continue to live enrichment
    }
  }

  const keys = options?.guestMode
    ? ({} as Awaited<ReturnType<typeof resolveAllKeysForUser>>)
    : await resolveAllKeysForUser(options?.userId);

  const [geoRes, internetDbRes, abuseRes, otxRes, localHits, virusTotal, greyNoise, shodan] =
    await Promise.all([
      lookupGeoAndRdap(ip, keys.ipinfo),
      lookupInternetDb(ip),
      lookupAbuseIpDb(ip, keys.abuseipdb),
      lookupOtxIp(ip, keys.otx),
      findLocalIocHits(ip),
      includeDeep ? lookupVirusTotalIp(ip, keys.virustotal) : Promise.resolve(null),
      includeDeep ? lookupGreyNoiseIp(ip, keys.greynoise) : Promise.resolve(null),
      includeDeep ? lookupShodanHost(ip, keys.shodan) : Promise.resolve(null),
    ]);

  const combinedVulns = Array.from(
    new Set([...internetDbRes.vulns, ...(shodan?.available ? shodan.vulns : [])])
  );
  const matchedCves = await crossLinkCves(combinedVulns);

  const maxLocalConf = localHits.reduce((m, i) => Math.max(m, i.confidence), 0);
  const localSources = Array.from(new Set(localHits.map((i) => i.source)));
  const kevMatchedCount = matchedCves.filter((c) => c.isKev).length;

  const { riskScore, verdict, reasons, scoreBreakdown } = computeIpRiskVerdict({
    localIocCount: localHits.length,
    maxLocalConfidence: maxLocalConf,
    localIocSources: localSources,
    abuseConfidenceScore: abuseRes.available ? abuseRes.abuseConfidenceScore : 0,
    abuseTotalReports: abuseRes.available ? abuseRes.totalReports : 0,
    abuseAvailable: abuseRes.available,
    vtMalicious: virusTotal?.available ? virusTotal.malicious : 0,
    vtSuspicious: virusTotal?.available ? virusTotal.suspicious : 0,
    vtChecked: Boolean(virusTotal?.available),
    internetDbVulnCount: combinedVulns.length,
    kevMatchedCount,
    otxPulseCount: otxRes.available ? otxRes.pulseCount : 0,
    otxAvailable: otxRes.available,
    greyNoiseRiot: Boolean(greyNoise?.available && greyNoise.riot),
    greyNoiseScanner: Boolean(greyNoise?.available && greyNoise.noise),
    greyNoiseChecked: Boolean(greyNoise?.available),
  });

  const now = new Date();
  if (isDatabaseConfigured() && options?.userId && !options?.guestMode) {
    try {
      const db = getDb();
      await db
        .insert(ipEnrichments)
        .values({
          userId: options.userId,
          ip,
          riskScore,
          verdict,
          summary: { reasons, scoreBreakdown },
          tier1Data: {
            geo: geoRes,
            internetDb: internetDbRes,
            abuseIpDb: abuseRes,
            otx: otxRes,
          },
          tier2Data: includeDeep ? { virusTotal, greyNoise, shodan } : null,
          matchedIocs: localHits as unknown as Array<Record<string, unknown>>,
          matchedCves: matchedCves as unknown as Array<Record<string, unknown>>,
          updatedAt: now,
        })
        .onConflictDoUpdate({
          target: [ipEnrichments.userId, ipEnrichments.ip],
          set: {
            riskScore,
            verdict,
            summary: { reasons, scoreBreakdown },
            tier1Data: {
              geo: geoRes,
              internetDb: internetDbRes,
              abuseIpDb: abuseRes,
              otx: otxRes,
            },
            ...(includeDeep ? { tier2Data: { virusTotal, greyNoise, shodan } } : {}),
            matchedIocs: localHits as unknown as Array<Record<string, unknown>>,
            matchedCves: matchedCves as unknown as Array<Record<string, unknown>>,
            updatedAt: now,
          },
        });
    } catch {
      // non-fatal DB cache failure
    }
  }

  return {
    ip,
    isPrivateOrReserved: false,
    riskScore,
    verdict,
    reasons,
    scoreBreakdown,
    geo: geoRes,
    internetDb: internetDbRes,
    abuseIpDb: abuseRes,
    otx: otxRes,
    virusTotal,
    greyNoise,
    shodan,
    matchedIocs: localHits,
    matchedCves,
    updatedAt: now.toISOString(),
    fromCache: false,
  };
}
