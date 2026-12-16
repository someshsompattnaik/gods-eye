import "server-only";
import { cacheGet, cacheSet, incrementQuota, getQuotaUsage } from "@/lib/cache/redis";

export interface AbuseIpDbResult {
  configured: boolean;
  available: boolean;
  abuseConfidenceScore: number;
  totalReports: number;
  numDistinctUsers: number;
  countryCode: string | null;
  usageType: string | null;
  isp: string | null;
  domain: string | null;
  isTor: boolean;
  isWhitelisted: boolean;
  lastReportedAt: string | null;
  error?: string;
}

export async function lookupAbuseIpDb(
  ip: string,
  apiKeyOverride?: string | null
): Promise<AbuseIpDbResult> {
  const apiKey = apiKeyOverride?.trim() || process.env.ABUSEIPDB_API_KEY?.trim();
  if (!apiKey || apiKey === "your-abuseipdb-api-key") {
    return {
      configured: false,
      available: false,
      abuseConfidenceScore: 0,
      totalReports: 0,
      numDistinctUsers: 0,
      countryCode: null,
      usageType: null,
      isp: null,
      domain: null,
      isTor: false,
      isWhitelisted: false,
      lastReportedAt: null,
      error: "Add your AbuseIPDB key in Settings to enable reputation checks",
    };
  }

  const cacheKey = `cache:abuseipdb:${ip}`;
  const cached = await cacheGet<AbuseIpDbResult>(cacheKey);
  if (cached) return cached;

  const currentUsage = await getQuotaUsage("abuseipdb");
  if (currentUsage.remaining <= 0) {
    return {
      configured: true,
      available: false,
      abuseConfidenceScore: 0,
      totalReports: 0,
      numDistinctUsers: 0,
      countryCode: null,
      usageType: null,
      isp: null,
      domain: null,
      isTor: false,
      isWhitelisted: false,
      lastReportedAt: null,
      error: "Daily AbuseIPDB quota (1,000/day) reached",
    };
  }

  try {
    await incrementQuota("abuseipdb");
    const params = new URLSearchParams({
      ipAddress: ip,
      maxAgeInDays: "90",
    });
    const res = await fetch(`https://api.abuseipdb.com/api/v2/check?${params.toString()}`, {
      headers: {
        Key: apiKey,
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(6000),
    });

    if (!res.ok) {
      return {
        configured: true,
        available: false,
        abuseConfidenceScore: 0,
        totalReports: 0,
        numDistinctUsers: 0,
        countryCode: null,
        usageType: null,
        isp: null,
        domain: null,
        isTor: false,
        isWhitelisted: false,
        lastReportedAt: null,
        error: `AbuseIPDB HTTP ${res.status}`,
      };
    }

    const payload = (await res.json()) as { data?: Record<string, unknown> };
    const d = payload.data ?? {};
    const result: AbuseIpDbResult = {
      configured: true,
      available: true,
      abuseConfidenceScore: Number(d.abuseConfidenceScore ?? 0),
      totalReports: Number(d.totalReports ?? 0),
      numDistinctUsers: Number(d.numDistinctUsers ?? 0),
      countryCode: typeof d.countryCode === "string" ? d.countryCode : null,
      usageType: typeof d.usageType === "string" ? d.usageType : null,
      isp: typeof d.isp === "string" ? d.isp : null,
      domain: typeof d.domain === "string" ? d.domain : null,
      isTor: Boolean(d.isTor),
      isWhitelisted: Boolean(d.isWhitelisted),
      lastReportedAt: typeof d.lastReportedAt === "string" ? d.lastReportedAt : null,
    };
    await cacheSet(cacheKey, result, 24 * 3600);
    return result;
  } catch (err) {
    return {
      configured: true,
      available: false,
      abuseConfidenceScore: 0,
      totalReports: 0,
      numDistinctUsers: 0,
      countryCode: null,
      usageType: null,
      isp: null,
      domain: null,
      isTor: false,
      isWhitelisted: false,
      lastReportedAt: null,
      error: err instanceof Error ? err.message : "Lookup failed",
    };
  }
}
