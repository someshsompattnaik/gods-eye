import "server-only";
import { cacheGet, cacheSet, getQuotaUsage, incrementQuota } from "@/lib/cache/redis";

export interface ShodanServiceBanner {
  port: number;
  transport: string;
  product: string | null;
  version: string | null;
  cpe: string[];
  httpTitle: string | null;
  sslSubject: string | null;
  sslIssuer: string | null;
  jarm: string | null;
  banner: string | null;
}

export interface ShodanHostResult {
  configured: boolean;
  available: boolean;
  ip: string;
  org: string | null;
  isp: string | null;
  asn: string | null;
  os: string | null;
  city: string | null;
  countryName: string | null;
  countryCode: string | null;
  ports: number[];
  hostnames: string[];
  domains: string[];
  tags: string[];
  vulns: string[];
  lastUpdate: string | null;
  services: ShodanServiceBanner[];
  error?: string;
}

function emptyShodan(
  ip: string,
  configured: boolean,
  available: boolean,
  error?: string
): ShodanHostResult {
  return {
    configured,
    available,
    ip,
    org: null,
    isp: null,
    asn: null,
    os: null,
    city: null,
    countryName: null,
    countryCode: null,
    ports: [],
    hostnames: [],
    domains: [],
    tags: [],
    vulns: [],
    lastUpdate: null,
    services: [],
    error,
  };
}

export async function lookupShodanHost(
  ip: string,
  apiKeyOverride?: string | null
): Promise<ShodanHostResult> {
  const apiKey = apiKeyOverride?.trim() || process.env.SHODAN_API_KEY?.trim();
  if (!apiKey || apiKey.startsWith("your-")) {
    return emptyShodan(
      ip,
      false,
      false,
      "Add your Shodan API key in Settings to inspect full service banners, OS, and certificates"
    );
  }

  const cacheKey = `cache:shodan:v1:ip:${ip}`;
  const cached = await cacheGet<ShodanHostResult>(cacheKey);
  if (cached) return cached;

  const quota = await getQuotaUsage("shodan");
  if (quota.remaining <= 0) {
    return emptyShodan(ip, true, false, "Daily Shodan query quota reached");
  }

  try {
    await incrementQuota("shodan");
    const res = await fetch(
      `https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${encodeURIComponent(apiKey)}`,
      {
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(7000),
      }
    );

    if (res.status === 404) {
      const noRecords = emptyShodan(ip, true, true);
      await cacheSet(cacheKey, noRecords, 24 * 3600);
      return noRecords;
    }

    if (!res.ok) {
      let msg = `Shodan HTTP ${res.status}`;
      try {
        const errJson = (await res.json()) as { error?: string };
        if (errJson.error) msg = errJson.error;
      } catch {
        // ignore JSON parse failure
      }
      return emptyShodan(ip, true, false, msg);
    }

    const raw = (await res.json()) as Record<string, unknown>;
    const rawData = Array.isArray(raw.data)
      ? (raw.data as Array<Record<string, unknown>>)
      : [];

    const services: ShodanServiceBanner[] = rawData.slice(0, 15).map((item) => {
      const http = item.http as Record<string, unknown> | undefined;
      const ssl = item.ssl as Record<string, unknown> | undefined;
      const cert = ssl?.cert as Record<string, unknown> | undefined;
      const subject = cert?.subject as Record<string, unknown> | undefined;
      const issuer = cert?.issuer as Record<string, unknown> | undefined;
      const bannerRaw = typeof item.data === "string" ? item.data.trim() : "";

      return {
        port: Number(item.port ?? 0),
        transport: typeof item.transport === "string" ? item.transport : "tcp",
        product: typeof item.product === "string" ? item.product : null,
        version: typeof item.version === "string" ? item.version : null,
        cpe: Array.isArray(item.cpe23)
          ? item.cpe23.map(String)
          : Array.isArray(item.cpe)
          ? item.cpe.map(String)
          : [],
        httpTitle: typeof http?.title === "string" ? http.title : null,
        sslSubject: typeof subject?.CN === "string" ? subject.CN : null,
        sslIssuer: typeof issuer?.CN === "string" ? issuer.CN : null,
        jarm: typeof ssl?.jarm === "string" ? ssl.jarm : null,
        banner: bannerRaw ? bannerRaw.slice(0, 240) : null,
      };
    });

    const vulnSet = new Set<string>();
    if (Array.isArray(raw.vulns)) {
      for (const v of raw.vulns) vulnSet.add(String(v));
    } else if (raw.vulns && typeof raw.vulns === "object") {
      for (const v of Object.keys(raw.vulns as Record<string, unknown>)) {
        vulnSet.add(v);
      }
    }
    for (const item of rawData) {
      if (item.vulns && typeof item.vulns === "object") {
        for (const v of Object.keys(item.vulns as Record<string, unknown>)) {
          vulnSet.add(v);
        }
      }
    }

    const result: ShodanHostResult = {
      configured: true,
      available: true,
      ip,
      org: typeof raw.org === "string" ? raw.org : null,
      isp: typeof raw.isp === "string" ? raw.isp : null,
      asn: typeof raw.asn === "string" ? raw.asn : null,
      os: typeof raw.os === "string" ? raw.os : null,
      city: typeof raw.city === "string" ? raw.city : null,
      countryName: typeof raw.country_name === "string" ? raw.country_name : null,
      countryCode: typeof raw.country_code === "string" ? raw.country_code : null,
      ports: Array.isArray(raw.ports) ? raw.ports.map(Number) : [],
      hostnames: Array.isArray(raw.hostnames) ? raw.hostnames.map(String) : [],
      domains: Array.isArray(raw.domains) ? raw.domains.map(String) : [],
      tags: Array.isArray(raw.tags) ? raw.tags.map(String) : [],
      vulns: Array.from(vulnSet),
      lastUpdate: typeof raw.last_update === "string" ? raw.last_update : null,
      services,
    };

    await cacheSet(cacheKey, result, 24 * 3600);
    return result;
  } catch (err) {
    return emptyShodan(
      ip,
      true,
      false,
      err instanceof Error ? err.message : "Shodan lookup failed"
    );
  }
}
