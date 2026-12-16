import "server-only";
import { cacheGet, cacheSet } from "@/lib/cache/redis";

const CISA_KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

export interface KevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse: string;
  notes: string;
}

interface CisaKevFeed {
  catalogVersion?: string;
  dateReleased?: string;
  vulnerabilities?: KevEntry[];
}

export async function fetchCisaKevMap(): Promise<Map<string, KevEntry>> {
  const cacheKey = "feed:cisa-kev:v1";
  const cached = await cacheGet<KevEntry[]>(cacheKey);
  if (cached && Array.isArray(cached)) {
    return new Map(cached.map((v) => [v.cveID, v]));
  }

  const res = await fetch(CISA_KEV_URL, {
    headers: { Accept: "application/json" },
    signal: AbortSignal.timeout(15_000),
  });

  if (!res.ok) {
    throw new Error(`CISA KEV fetch failed with HTTP ${res.status}`);
  }

  const json = (await res.json()) as CisaKevFeed;
  const list = json.vulnerabilities ?? [];
  await cacheSet(cacheKey, list, 6 * 3600);
  return new Map(list.map((v) => [v.cveID, v]));
}
