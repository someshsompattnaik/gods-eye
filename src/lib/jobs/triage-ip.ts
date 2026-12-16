import "server-only";
import { and, eq, inArray, or, sql } from "drizzle-orm";
import { getDb, iocs, cves, ipEnrichments, isDatabaseConfigured } from "@/db";
import { validateAndClassifyIp } from "@/lib/security/ip-guard";
import { lookupInternetDb, type InternetDbResult } from "@/lib/connectors/internetdb";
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
import { computeIpRiskVerdict, type IpVerdict } from "@/lib/scoring/ip-risk";
import { resolveAllKeysForUser } from "@/lib/storage/user-store";

export interface MatchedLocalIoc {
  id: string;
  iocType: string;
  value: string;
  source: string;
  threatType: string;
  malwareFamily: string | null;
  confidence: number;
  tags: string[];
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
  geo: IpGeoRdapResult | null;
  internetDb: InternetDbResult | null;
  abuseIpDb: AbuseIpDbResult | null;
  otx: OtxIpResult | null;
  virusTotal: VirusTotalIpResult | null;
  greyNoise: GreyNoiseResult | null;
  matchedIocs: MatchedLocalIoc[];
  matchedCves: CrossLinkedCve[];
  updatedAt: string;
  fromCache: boolean;
}

async function findLocalIocHits(ip: string): Promise<MatchedLocalIoc[]> {
  if (!isDatabaseConfigured()) return [];
  try {
    const db = getDb();
    return await db
      .select({
        id: iocs.id,
        iocType: iocs.iocType,
        value: iocs.value,
        source: iocs.source,
        threatType: iocs.threatType,
        malwareFamily: iocs.malwareFamily,
        confidence: iocs.confidence,
        tags: iocs.tags,
      })
      .from(iocs)
      .where(
        and(
          eq(iocs.isActive, true),
          or(eq(iocs.value, ip), sql`${iocs.ipNet} >>= ${ip}::inet`)
        )
      )
      .limit(25);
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
  options?: { deepCheck?: boolean; forceRefresh?: boolean; userId?: string }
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
      geo: null,
      internetDb: null,
      abuseIpDb: null,
      otx: null,
      virusTotal: null,
      greyNoise: null,
      matchedIocs: [],
      matchedCves: [],
      updatedAt: new Date().toISOString(),
      fromCache: false,
    };
  }

  if (isDatabaseConfigured() && options?.userId && !options?.forceRefresh) {
    try {
      const db = getDb();
      const [existing] = await db
        .select()
        .from(ipEnrichments)
        .where(and(eq(ipEnrichments.userId, options.userId), eq(ipEnrichments.ip, ip)))
        .limit(1);

      if (existing) {
        const ageMs = Date.now() - existing.updatedAt.getTime();
        const hasTier2 = Boolean(existing.tier2Data);
        if (ageMs < 12 * 3600 * 1000 && (!options?.deepCheck || hasTier2)) {
          const t1 = existing.tier1Data as {
            geo?: IpGeoRdapResult;
            internetDb?: InternetDbResult;
            abuseIpDb?: AbuseIpDbResult;
            otx?: OtxIpResult;
          };
          const t2 = (existing.tier2Data ?? {}) as {
            virusTotal?: VirusTotalIpResult;
            greyNoise?: GreyNoiseResult;
          };
          const sum = existing.summary as { reasons?: string[] };
          return {
            ip,
            isPrivateOrReserved: false,
            riskScore: existing.riskScore,
            verdict: existing.verdict as IpVerdict,
            reasons: sum.reasons ?? [],
            geo: t1.geo ?? null,
            internetDb: t1.internetDb ?? null,
            abuseIpDb: t1.abuseIpDb ?? null,
            otx: t1.otx ?? null,
            virusTotal: t2.virusTotal ?? null,
            greyNoise: t2.greyNoise ?? null,
            matchedIocs: existing.matchedIocs as unknown as MatchedLocalIoc[],
            matchedCves: existing.matchedCves as unknown as CrossLinkedCve[],
            updatedAt: existing.updatedAt.toISOString(),
            fromCache: true,
          };
        }
      }
    } catch {
      // continue to live enrichment
    }
  }

  const keys = await resolveAllKeysForUser(options?.userId);

  const [geoRes, internetDbRes, abuseRes, otxRes, localHits] = await Promise.all([
    lookupGeoAndRdap(ip, keys.ipinfo),
    lookupInternetDb(ip),
    lookupAbuseIpDb(ip, keys.abuseipdb),
    lookupOtxIp(ip, keys.otx),
    findLocalIocHits(ip),
  ]);

  const matchedCves = await crossLinkCves(internetDbRes.vulns);

  let virusTotal: VirusTotalIpResult | null = null;
  let greyNoise: GreyNoiseResult | null = null;
  if (options?.deepCheck) {
    [virusTotal, greyNoise] = await Promise.all([
      lookupVirusTotalIp(ip, keys.virustotal),
      lookupGreyNoiseIp(ip, keys.greynoise),
    ]);
  }

  const maxLocalConf = localHits.reduce((m, i) => Math.max(m, i.confidence), 0);
  const kevMatchedCount = matchedCves.filter((c) => c.isKev).length;

  const { riskScore, verdict, reasons } = computeIpRiskVerdict({
    localIocCount: localHits.length,
    maxLocalConfidence: maxLocalConf,
    abuseConfidenceScore: abuseRes.available ? abuseRes.abuseConfidenceScore : 0,
    abuseTotalReports: abuseRes.available ? abuseRes.totalReports : 0,
    vtMalicious: virusTotal?.available ? virusTotal.malicious : 0,
    vtSuspicious: virusTotal?.available ? virusTotal.suspicious : 0,
    internetDbVulnCount: internetDbRes.vulns.length,
    kevMatchedCount,
    otxPulseCount: otxRes.available ? otxRes.pulseCount : 0,
    greyNoiseRiot: Boolean(greyNoise?.available && greyNoise.riot),
    greyNoiseScanner: Boolean(greyNoise?.available && greyNoise.noise),
  });

  const now = new Date();
  if (isDatabaseConfigured() && options?.userId) {
    try {
      const db = getDb();
      await db
        .insert(ipEnrichments)
        .values({
          userId: options.userId,
          ip,
          riskScore,
          verdict,
          summary: { reasons },
          tier1Data: {
            geo: geoRes,
            internetDb: internetDbRes,
            abuseIpDb: abuseRes,
            otx: otxRes,
          },
          tier2Data: options?.deepCheck ? { virusTotal, greyNoise } : null,
          matchedIocs: localHits as unknown as Array<Record<string, unknown>>,
          matchedCves: matchedCves as unknown as Array<Record<string, unknown>>,
          updatedAt: now,
        })
        .onConflictDoUpdate({
          target: [ipEnrichments.userId, ipEnrichments.ip],
          set: {
            riskScore,
            verdict,
            summary: { reasons },
            tier1Data: {
              geo: geoRes,
              internetDb: internetDbRes,
              abuseIpDb: abuseRes,
              otx: otxRes,
            },
            ...(options?.deepCheck ? { tier2Data: { virusTotal, greyNoise } } : {}),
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
    geo: geoRes,
    internetDb: internetDbRes,
    abuseIpDb: abuseRes,
    otx: otxRes,
    virusTotal,
    greyNoise,
    matchedIocs: localHits,
    matchedCves,
    updatedAt: now.toISOString(),
    fromCache: false,
  };
}
