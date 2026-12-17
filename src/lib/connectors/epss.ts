import "server-only";

const FIRST_EPSS_URL = "https://api.first.org/data/v1/epss";

export interface EpssScore {
  epss: number;
  percentile: number;
}

interface EpssApiResponse {
  status?: string;
  data?: Array<{
    cve: string;
    epss: string;
    percentile: string;
  }>;
}

export async function fetchEpssScores(cveIds: string[]): Promise<Map<string, EpssScore>> {
  const result = new Map<string, EpssScore>();
  if (cveIds.length === 0) return result;

  const unique = Array.from(new Set(cveIds));
  const chunkSize = 100;
  const chunks: string[][] = [];
  for (let i = 0; i < unique.length; i += chunkSize) {
    chunks.push(unique.slice(i, i + chunkSize));
  }

  // Fetch EPSS chunks in small parallel batches to handle >2,500 CVEs quickly
  const batchConcurrency = 5;
  for (let b = 0; b < chunks.length; b += batchConcurrency) {
    const batch = chunks.slice(b, b + batchConcurrency);
    await Promise.all(
      batch.map(async (chunk) => {
        const url = `${FIRST_EPSS_URL}?cve=${encodeURIComponent(chunk.join(","))}`;
        try {
          const res = await fetch(url, {
            headers: { Accept: "application/json" },
            signal: AbortSignal.timeout(12_000),
          });
          if (!res.ok) return;
          const json = (await res.json()) as EpssApiResponse;
          for (const row of json.data ?? []) {
            const epss = Number.parseFloat(row.epss);
            const percentile = Number.parseFloat(row.percentile);
            if (!Number.isNaN(epss)) {
              result.set(row.cve, {
                epss,
                percentile: Number.isNaN(percentile) ? 0 : percentile,
              });
            }
          }
        } catch {
          // Non-fatal: EPSS enrichment degrades gracefully
        }
      })
    );
  }

  return result;
}
