import "server-only";
import { incrementQuota } from "@/lib/cache/redis";
import type { CpeMatch, CveReference } from "@/db/schema";

const NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0";

export interface NormalizedNvdCve {
  cveId: string;
  publishedAt: Date;
  lastModifiedAt: Date;
  severity: string;
  cvssV3Score: number | null;
  cvssV4Score: number | null;
  cvssVector: string | null;
  description: string;
  cwes: string[];
  cpes: CpeMatch[];
  vendors: string[];
  products: string[];
  references: CveReference[];
}

interface NvdRawResponse {
  resultsPerPage?: number;
  startIndex?: number;
  totalResults?: number;
  vulnerabilities?: Array<{ cve?: Record<string, unknown> }>;
}

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseCpe23(criteria: string): CpeMatch | null {
  const parts = criteria.split(":");
  if (parts.length < 6 || parts[0] !== "cpe" || parts[1] !== "2.3") return null;
  const vendor = parts[3] && parts[3] !== "*" ? parts[3] : "";
  const product = parts[4] && parts[4] !== "*" ? parts[4] : "";
  const version = parts[5] && parts[5] !== "*" && parts[5] !== "-" ? parts[5] : undefined;
  if (!vendor && !product) return null;
  return { criteria, vendor, product, version };
}

export function normalizeNvdCve(raw: Record<string, unknown>): NormalizedNvdCve | null {
  const cveId = typeof raw.id === "string" ? raw.id : null;
  if (!cveId) return null;

  const publishedAt = new Date(String(raw.published || Date.now()));
  const lastModifiedAt = new Date(String(raw.lastModified || raw.published || Date.now()));

  const descriptions = Array.isArray(raw.descriptions) ? raw.descriptions : [];
  const enDesc =
    descriptions.find((d: Record<string, unknown>) => d?.lang === "en")?.value ??
    descriptions[0]?.value ??
    "No description provided.";

  const metrics = (raw.metrics as Record<string, unknown[]> | undefined) ?? {};
  const v40 = Array.isArray(metrics.cvssMetricV40) ? metrics.cvssMetricV40[0] : undefined;
  const v31 = Array.isArray(metrics.cvssMetricV31) ? metrics.cvssMetricV31[0] : undefined;
  const v30 = Array.isArray(metrics.cvssMetricV30) ? metrics.cvssMetricV30[0] : undefined;
  const v2 = Array.isArray(metrics.cvssMetricV2) ? metrics.cvssMetricV2[0] : undefined;

  const v4Data = (v40 as Record<string, unknown> | undefined)?.cvssData as Record<string, unknown> | undefined;
  const v3Data = ((v31 ?? v30) as Record<string, unknown> | undefined)?.cvssData as
    | Record<string, unknown>
    | undefined;
  const v2Data = (v2 as Record<string, unknown> | undefined)?.cvssData as Record<string, unknown> | undefined;

  const cvssV4Score = typeof v4Data?.baseScore === "number" ? v4Data.baseScore : null;
  const cvssV3Score =
    typeof v3Data?.baseScore === "number"
      ? v3Data.baseScore
      : typeof v2Data?.baseScore === "number"
      ? v2Data.baseScore
      : null;

  const severity = String(
    v4Data?.baseSeverity ??
      v3Data?.baseSeverity ??
      (v2 as Record<string, unknown> | undefined)?.baseSeverity ??
      "UNKNOWN"
  ).toUpperCase();

  const cvssVector =
    (typeof v4Data?.vectorString === "string" ? v4Data.vectorString : null) ??
    (typeof v3Data?.vectorString === "string" ? v3Data.vectorString : null) ??
    (typeof v2Data?.vectorString === "string" ? v2Data.vectorString : null);

  // Extract CWEs
  const cweSet = new Set<string>();
  const weaknesses = Array.isArray(raw.weaknesses) ? raw.weaknesses : [];
  for (const w of weaknesses) {
    const descs = Array.isArray((w as Record<string, unknown>).description)
      ? ((w as Record<string, unknown>).description as Array<Record<string, unknown>>)
      : [];
    for (const d of descs) {
      if (typeof d.value === "string" && d.value.startsWith("CWE-")) {
        cweSet.add(d.value);
      }
    }
  }

  // Extract CPEs, vendors, products
  const cpeList: CpeMatch[] = [];
  const vendorSet = new Set<string>();
  const productSet = new Set<string>();
  const seenCriteria = new Set<string>();

  const configs = Array.isArray(raw.configurations) ? raw.configurations : [];
  for (const cfg of configs) {
    const nodes = Array.isArray((cfg as Record<string, unknown>).nodes)
      ? ((cfg as Record<string, unknown>).nodes as Array<Record<string, unknown>>)
      : [];
    for (const node of nodes) {
      const cpeMatch = Array.isArray(node.cpeMatch)
        ? (node.cpeMatch as Array<Record<string, unknown>>)
        : [];
      for (const m of cpeMatch) {
        if (m.vulnerable === false) continue;
        const criteria = typeof m.criteria === "string" ? m.criteria : "";
        if (!criteria || seenCriteria.has(criteria)) continue;
        seenCriteria.add(criteria);
        const parsed = parseCpe23(criteria);
        if (parsed) {
          if (cpeList.length < 40) cpeList.push(parsed);
          if (parsed.vendor) vendorSet.add(parsed.vendor);
          if (parsed.product) productSet.add(parsed.product);
        }
      }
    }
  }

  const rawRefs = Array.isArray(raw.references) ? raw.references : [];
  const references: CveReference[] = rawRefs
    .filter((r: Record<string, unknown>) => typeof r?.url === "string")
    .slice(0, 15)
    .map((r: Record<string, unknown>) => ({
      url: String(r.url),
      source: typeof r.source === "string" ? r.source : undefined,
      tags: Array.isArray(r.tags) ? r.tags.map(String) : undefined,
    }));

  return {
    cveId,
    publishedAt,
    lastModifiedAt,
    severity,
    cvssV3Score,
    cvssV4Score,
    cvssVector,
    description: String(enDesc),
    cwes: Array.from(cweSet),
    cpes: cpeList,
    vendors: Array.from(vendorSet).slice(0, 20),
    products: Array.from(productSet).slice(0, 30),
    references,
  };
}

export interface NvdPagedFetchResult {
  items: NormalizedNvdCve[];
  totalResults: number;
  pagesFetched: number;
  nextStartIndex: number;
  truncated: boolean;
}

export async function fetchNvdModifiedCvesPaged(options: {
  startDate: Date;
  endDate: Date;
  startIndex?: number;
  maxPages?: number;
  apiKey?: string | null;
}): Promise<NvdPagedFetchResult> {
  const apiKey = options.apiKey?.trim() || process.env.NVD_API_KEY?.trim();
  const maxPages = options.maxPages ?? (apiKey ? 10 : 3);
  // NVD API v2.0 supports up to 2,000 vulnerabilities per page
  const resultsPerPage = 2000;
  const collected: NormalizedNvdCve[] = [];

  let startIndex = Math.max(0, options.startIndex ?? 0);
  let totalResults = Infinity;
  let page = 0;

  while (startIndex < totalResults && page < maxPages) {
    const params = new URLSearchParams({
      lastModStartDate: options.startDate.toISOString(),
      lastModEndDate: options.endDate.toISOString(),
      resultsPerPage: String(resultsPerPage),
      startIndex: String(startIndex),
    });

    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (apiKey) {
      headers.apiKey = apiKey;
    }

    await incrementQuota("nvd");
    const res = await fetch(`${NVD_API_URL}?${params.toString()}`, {
      headers,
      signal: AbortSignal.timeout(25_000),
    });

    if (!res.ok) {
      // NVD v2.0 returns HTTP 404 when a queried modification window has 0 vulnerabilities
      if (res.status === 404) {
        return {
          items: collected,
          totalResults: collected.length,
          pagesFetched: page,
          nextStartIndex: startIndex,
          truncated: false,
        };
      }
      const body = await res.text().catch(() => "");
      throw new Error(`NVD API error ${res.status}: ${body.slice(0, 200)}`);
    }

    const json = (await res.json()) as NvdRawResponse;
    totalResults = json.totalResults ?? 0;
    const vulns = json.vulnerabilities ?? [];

    for (const item of vulns) {
      if (!item.cve) continue;
      const normalized = normalizeNvdCve(item.cve);
      if (normalized) collected.push(normalized);
    }

    if (vulns.length === 0) break;
    startIndex += vulns.length;
    page += 1;

    if (startIndex < totalResults && page < maxPages) {
      await sleep(apiKey ? 650 : 6500);
    }
  }

  const resolvedTotal = Number.isFinite(totalResults) ? totalResults : collected.length;
  return {
    items: collected,
    totalResults: resolvedTotal,
    pagesFetched: page,
    nextStartIndex: startIndex,
    truncated: startIndex < resolvedTotal,
  };
}

export async function fetchNvdModifiedCves(options: {
  startDate: Date;
  endDate: Date;
  maxPages?: number;
  apiKey?: string | null;
}): Promise<NormalizedNvdCve[]> {
  const res = await fetchNvdModifiedCvesPaged(options);
  return res.items;
}

export async function fetchNvdSingleCve(cveId: string): Promise<NormalizedNvdCve | null> {
  const apiKey = process.env.NVD_API_KEY?.trim();
  const headers: Record<string, string> = { Accept: "application/json" };
  if (apiKey) headers.apiKey = apiKey;

  await incrementQuota("nvd");
  const res = await fetch(`${NVD_API_URL}?cveId=${encodeURIComponent(cveId)}`, {
    headers,
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) return null;
  const json = (await res.json()) as NvdRawResponse;
  const raw = json.vulnerabilities?.[0]?.cve;
  return raw ? normalizeNvdCve(raw) : null;
}
