import "server-only";
import { cacheGet, cacheSet, getQuotaUsage, incrementQuota } from "@/lib/cache/redis";

export interface VirusTotalIpResult {
  configured: boolean;
  available: boolean;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  reputation: number;
  asn: number | null;
  asOwner: string | null;
  network: string | null;
  regionalInternetRegistry: string | null;
  country: string | null;
  continent: string | null;
  jarm: string | null;
  tags: string[];
  totalVotes: { harmless: number; malicious: number } | null;
  httpsCert: {
    subjectCn: string | null;
    issuer: string | null;
    validAfter: string | null;
    validUntil: string | null;
    sans: string[];
  } | null;
  lastAnalysisDate: string | null;
  error?: string;
}

export interface GreyNoiseResult {
  configured: boolean;
  available: boolean;
  noise: boolean;
  riot: boolean;
  classification: string | null;
  name: string | null;
  lastSeen: string | null;
  link: string | null;
  error?: string;
}

export interface OtxIpResult {
  configured: boolean;
  available: boolean;
  pulseCount: number;
  pulses: Array<{ id: string; name: string; tags: string[] }>;
  error?: string;
}

function emptyVt(configured: boolean, error?: string): VirusTotalIpResult {
  return {
    configured,
    available: false,
    malicious: 0,
    suspicious: 0,
    harmless: 0,
    undetected: 0,
    reputation: 0,
    asn: null,
    asOwner: null,
    network: null,
    regionalInternetRegistry: null,
    country: null,
    continent: null,
    jarm: null,
    tags: [],
    totalVotes: null,
    httpsCert: null,
    lastAnalysisDate: null,
    error,
  };
}

export async function lookupVirusTotalIp(
  ip: string,
  apiKeyOverride?: string | null
): Promise<VirusTotalIpResult> {
  const apiKey = apiKeyOverride?.trim() || process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!apiKey || apiKey === "your-virustotal-api-key") {
    return emptyVt(false, "Add your VirusTotal key in Settings to view VirusTotal analysis");
  }

  const cacheKey = `cache:vt:v2:ip:${ip}`;
  const cached = await cacheGet<VirusTotalIpResult>(cacheKey);
  if (cached) return cached;

  const quota = await getQuotaUsage("virustotal");
  if (quota.remaining <= 0) {
    return emptyVt(true, "Daily VirusTotal quota (500/day) reached");
  }

  try {
    await incrementQuota("virustotal");
    const res = await fetch(`https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`, {
      headers: {
        "x-apikey": apiKey,
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(7000),
    });

    if (!res.ok) {
      return emptyVt(true, `VirusTotal HTTP ${res.status}`);
    }

    const payload = (await res.json()) as {
      data?: { attributes?: Record<string, unknown> };
    };
    const attr = payload.data?.attributes ?? {};
    const stats = (attr.last_analysis_stats as Record<string, number> | undefined) ?? {};
    const votes = attr.total_votes as Record<string, number> | undefined;
    const cert = attr.last_https_certificate as Record<string, unknown> | undefined;
    const certSubject = cert?.subject as Record<string, unknown> | undefined;
    const certIssuer = cert?.issuer as Record<string, unknown> | undefined;
    const certValidity = cert?.validity as Record<string, unknown> | undefined;
    const certExt = cert?.extensions as Record<string, unknown> | undefined;

    const ts =
      typeof attr.last_analysis_date === "number"
        ? new Date(attr.last_analysis_date * 1000).toISOString()
        : null;

    const result: VirusTotalIpResult = {
      configured: true,
      available: true,
      malicious: Number(stats.malicious ?? 0),
      suspicious: Number(stats.suspicious ?? 0),
      harmless: Number(stats.harmless ?? 0),
      undetected: Number(stats.undetected ?? 0),
      reputation: Number(attr.reputation ?? 0),
      asn: typeof attr.asn === "number" ? attr.asn : null,
      asOwner: typeof attr.as_owner === "string" ? attr.as_owner : null,
      network: typeof attr.network === "string" ? attr.network : null,
      regionalInternetRegistry:
        typeof attr.regional_internet_registry === "string"
          ? attr.regional_internet_registry
          : null,
      country: typeof attr.country === "string" ? attr.country : null,
      continent: typeof attr.continent === "string" ? attr.continent : null,
      jarm: typeof attr.jarm === "string" ? attr.jarm : null,
      tags: Array.isArray(attr.tags) ? attr.tags.map(String) : [],
      totalVotes: votes
        ? { harmless: Number(votes.harmless ?? 0), malicious: Number(votes.malicious ?? 0) }
        : null,
      httpsCert: cert
        ? {
            subjectCn: typeof certSubject?.CN === "string" ? certSubject.CN : null,
            issuer:
              typeof certIssuer?.O === "string"
                ? certIssuer.O
                : typeof certIssuer?.CN === "string"
                ? certIssuer.CN
                : null,
            validAfter:
              typeof certValidity?.not_before === "string" ? certValidity.not_before : null,
            validUntil:
              typeof certValidity?.not_after === "string" ? certValidity.not_after : null,
            sans: Array.isArray(certExt?.subject_alternative_name)
              ? certExt.subject_alternative_name.slice(0, 8).map(String)
              : [],
          }
        : null,
      lastAnalysisDate: ts,
    };

    await cacheSet(cacheKey, result, 48 * 3600);
    return result;
  } catch (err) {
    return emptyVt(true, err instanceof Error ? err.message : "Lookup failed");
  }
}

export async function lookupGreyNoiseIp(
  ip: string,
  apiKeyOverride?: string | null
): Promise<GreyNoiseResult> {
  const apiKey = apiKeyOverride?.trim() || process.env.GREYNOISE_API_KEY?.trim();
  if (!apiKey) {
    return {
      configured: false,
      available: false,
      noise: false,
      riot: false,
      classification: null,
      name: null,
      lastSeen: null,
      link: null,
      error: "GREYNOISE_API_KEY not configured (optional)",
    };
  }

  const cacheKey = `cache:greynoise:${ip}`;
  const cached = await cacheGet<GreyNoiseResult>(cacheKey);
  if (cached) return cached;

  const quota = await getQuotaUsage("greynoise");
  if (quota.remaining <= 0) {
    return {
      configured: true,
      available: false,
      noise: false,
      riot: false,
      classification: null,
      name: null,
      lastSeen: null,
      link: null,
      error: "Weekly GreyNoise Community quota (50/week) reached",
    };
  }

  try {
    await incrementQuota("greynoise");
    const res = await fetch(`https://api.greynoise.io/v3/community/${encodeURIComponent(ip)}`, {
      headers: {
        key: apiKey,
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(6000),
    });

    if (res.status === 404) {
      const notSeen: GreyNoiseResult = {
        configured: true,
        available: true,
        noise: false,
        riot: false,
        classification: "unknown",
        name: null,
        lastSeen: null,
        link: null,
      };
      await cacheSet(cacheKey, notSeen, 72 * 3600);
      return notSeen;
    }

    if (!res.ok) {
      return {
        configured: true,
        available: false,
        noise: false,
        riot: false,
        classification: null,
        name: null,
        lastSeen: null,
        link: null,
        error: `GreyNoise HTTP ${res.status}`,
      };
    }

    const d = (await res.json()) as Record<string, unknown>;
    const result: GreyNoiseResult = {
      configured: true,
      available: true,
      noise: Boolean(d.noise),
      riot: Boolean(d.riot),
      classification: typeof d.classification === "string" ? d.classification : null,
      name: typeof d.name === "string" ? d.name : null,
      lastSeen: typeof d.last_seen === "string" ? d.last_seen : null,
      link: typeof d.link === "string" ? d.link : null,
    };
    await cacheSet(cacheKey, result, 72 * 3600);
    return result;
  } catch (err) {
    return {
      configured: true,
      available: false,
      noise: false,
      riot: false,
      classification: null,
      name: null,
      lastSeen: null,
      link: null,
      error: err instanceof Error ? err.message : "Lookup failed",
    };
  }
}

export async function lookupOtxIp(
  ip: string,
  apiKeyOverride?: string | null
): Promise<OtxIpResult> {
  const apiKey = apiKeyOverride?.trim() || process.env.OTX_API_KEY?.trim();
  if (!apiKey) {
    return {
      configured: false,
      available: false,
      pulseCount: 0,
      pulses: [],
    };
  }

  const cacheKey = `cache:otx:${ip}`;
  const cached = await cacheGet<OtxIpResult>(cacheKey);
  if (cached) return cached;

  try {
    const res = await fetch(
      `https://otx.alienvault.com/api/v1/indicators/IPv4/${encodeURIComponent(ip)}/general`,
      {
        headers: {
          "X-OTX-API-KEY": apiKey,
          Accept: "application/json",
        },
        signal: AbortSignal.timeout(6000),
      }
    );

    if (!res.ok) {
      return {
        configured: true,
        available: false,
        pulseCount: 0,
        pulses: [],
        error: `OTX HTTP ${res.status}`,
      };
    }

    const d = (await res.json()) as {
      pulse_info?: {
        count?: number;
        pulses?: Array<{ id?: string; name?: string; tags?: string[] }>;
      };
    };

    const pulses = (d.pulse_info?.pulses ?? []).slice(0, 8).map((p) => ({
      id: String(p.id ?? ""),
      name: String(p.name ?? "Unnamed Pulse"),
      tags: Array.isArray(p.tags) ? p.tags.slice(0, 5).map(String) : [],
    }));

    const result: OtxIpResult = {
      configured: true,
      available: true,
      pulseCount: Number(d.pulse_info?.count ?? pulses.length),
      pulses,
    };
    await cacheSet(cacheKey, result, 12 * 3600);
    return result;
  } catch (err) {
    return {
      configured: true,
      available: false,
      pulseCount: 0,
      pulses: [],
      error: err instanceof Error ? err.message : "Lookup failed",
    };
  }
}
