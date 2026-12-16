import "server-only";
import { cacheGet, cacheSet } from "@/lib/cache/redis";

export interface InternetDbResult {
  available: boolean;
  ip: string;
  ports: number[];
  hostnames: string[];
  tags: string[];
  cpes: string[];
  vulns: string[];
  error?: string;
}

export async function lookupInternetDb(ip: string): Promise<InternetDbResult> {
  const cacheKey = `cache:internetdb:${ip}`;
  const cached = await cacheGet<InternetDbResult>(cacheKey);
  if (cached) return cached;

  try {
    const res = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(6000),
    });

    if (res.status === 404) {
      const empty: InternetDbResult = {
        available: true,
        ip,
        ports: [],
        hostnames: [],
        tags: [],
        cpes: [],
        vulns: [],
      };
      await cacheSet(cacheKey, empty, 24 * 3600);
      return empty;
    }

    if (!res.ok) {
      return {
        available: false,
        ip,
        ports: [],
        hostnames: [],
        tags: [],
        cpes: [],
        vulns: [],
        error: `HTTP ${res.status}`,
      };
    }

    const data = (await res.json()) as Record<string, unknown>;
    const result: InternetDbResult = {
      available: true,
      ip,
      ports: Array.isArray(data.ports) ? data.ports.map(Number) : [],
      hostnames: Array.isArray(data.hostnames) ? data.hostnames.map(String) : [],
      tags: Array.isArray(data.tags) ? data.tags.map(String) : [],
      cpes: Array.isArray(data.cpes) ? data.cpes.map(String) : [],
      vulns: Array.isArray(data.vulns) ? data.vulns.map(String) : [],
    };
    await cacheSet(cacheKey, result, 24 * 3600);
    return result;
  } catch (err) {
    return {
      available: false,
      ip,
      ports: [],
      hostnames: [],
      tags: [],
      cpes: [],
      vulns: [],
      error: err instanceof Error ? err.message : "Lookup failed",
    };
  }
}
