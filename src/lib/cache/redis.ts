import "server-only";
import { Redis } from "@upstash/redis";

export type QuotaProvider =
  | "abuseipdb"
  | "virustotal"
  | "greynoise"
  | "shodan"
  | "nvd"
  | "abusech";

export interface QuotaSpec {
  provider: QuotaProvider;
  label: string;
  window: "day" | "week" | "30s";
  limit: number;
  windowSeconds: number;
}

export const QUOTA_SPECS: Record<QuotaProvider, QuotaSpec> = {
  abuseipdb: {
    provider: "abuseipdb",
    label: "AbuseIPDB",
    window: "day",
    limit: 1000,
    windowSeconds: 86_400,
  },
  virustotal: {
    provider: "virustotal",
    label: "VirusTotal",
    window: "day",
    limit: 500,
    windowSeconds: 86_400,
  },
  greynoise: {
    provider: "greynoise",
    label: "GreyNoise Community",
    window: "week",
    limit: 50,
    windowSeconds: 604_800,
  },
  shodan: {
    provider: "shodan",
    label: "Shodan Host API",
    window: "day",
    limit: 100,
    windowSeconds: 86_400,
  },
  nvd: {
    provider: "nvd",
    label: "NVD API 2.0 (30s rolling)",
    window: "30s",
    limit: 50,
    windowSeconds: 30,
  },
  abusech: {
    provider: "abusech",
    label: "abuse.ch (Daily syncs)",
    window: "day",
    limit: 500,
    windowSeconds: 86_400,
  },
};

let cachedRedis: Redis | null = null;
const memoryStore = new Map<string, { value: string; expiresAt: number }>();

export function isRedisConfigured(): boolean {
  const url = process.env.UPSTASH_REDIS_REST_URL?.trim();
  const token = process.env.UPSTASH_REDIS_REST_TOKEN?.trim();
  return Boolean(url && token && !url.includes("xxxx.upstash.io"));
}

export function getRedis(): Redis | null {
  if (!isRedisConfigured()) return null;
  if (!cachedRedis) {
    cachedRedis = new Redis({
      url: process.env.UPSTASH_REDIS_REST_URL!,
      token: process.env.UPSTASH_REDIS_REST_TOKEN!,
    });
  }
  return cachedRedis;
}

export async function cacheGet<T>(key: string): Promise<T | null> {
  const redis = getRedis();
  if (redis) {
    const val = await redis.get<T>(key);
    return val ?? null;
  }
  const hit = memoryStore.get(key);
  if (!hit) return null;
  if (Date.now() > hit.expiresAt) {
    memoryStore.delete(key);
    return null;
  }
  return JSON.parse(hit.value) as T;
}

export async function cacheSet<T>(key: string, value: T, ttlSeconds: number): Promise<void> {
  const redis = getRedis();
  if (redis) {
    await redis.set(key, value, { ex: ttlSeconds });
    return;
  }
  memoryStore.set(key, {
    value: JSON.stringify(value),
    expiresAt: Date.now() + ttlSeconds * 1000,
  });
}

function getQuotaKey(provider: QuotaProvider): string {
  const now = new Date();
  const spec = QUOTA_SPECS[provider];
  if (spec.window === "day") {
    const day = now.toISOString().slice(0, 10);
    return `quota:${provider}:${day}`;
  }
  if (spec.window === "week") {
    // ISO week bucket starting Monday
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
    const dayNum = d.getUTCDay() || 7;
    d.setUTCDate(d.getUTCDate() - dayNum + 1);
    return `quota:${provider}:w:${d.toISOString().slice(0, 10)}`;
  }
  const bucket = Math.floor(Date.now() / 30_000);
  return `quota:${provider}:30s:${bucket}`;
}

export async function incrementQuota(
  provider: QuotaProvider,
  amount = 1
): Promise<{ used: number; limit: number; remaining: number; allowed: boolean }> {
  const spec = QUOTA_SPECS[provider];
  const key = getQuotaKey(provider);
  const redis = getRedis();

  let used = 0;
  if (redis) {
    used = await redis.incrby(key, amount);
    if (used === amount) {
      await redis.expire(key, spec.windowSeconds);
    }
  } else {
    const existing = memoryStore.get(key);
    const prev = existing && Date.now() < existing.expiresAt ? Number(existing.value) : 0;
    used = prev + amount;
    memoryStore.set(key, {
      value: String(used),
      expiresAt: Date.now() + spec.windowSeconds * 1000,
    });
  }

  return {
    used,
    limit: spec.limit,
    remaining: Math.max(0, spec.limit - used),
    allowed: used <= spec.limit,
  };
}

export async function getQuotaUsage(
  provider: QuotaProvider
): Promise<{ provider: QuotaProvider; label: string; window: string; used: number; limit: number; remaining: number }> {
  const spec = QUOTA_SPECS[provider];
  const key = getQuotaKey(provider);
  const redis = getRedis();
  let used = 0;

  if (redis) {
    const val = await redis.get<number>(key);
    used = typeof val === "number" ? val : Number(val ?? 0);
  } else {
    const existing = memoryStore.get(key);
    used = existing && Date.now() < existing.expiresAt ? Number(existing.value) : 0;
  }

  return {
    provider,
    label: spec.label,
    window: spec.window,
    used,
    limit: spec.limit,
    remaining: Math.max(0, spec.limit - used),
  };
}

export async function getAllQuotaUsages() {
  const providers: QuotaProvider[] = [
    "abuseipdb",
    "virustotal",
    "greynoise",
    "shodan",
    "nvd",
    "abusech",
  ];
  return Promise.all(providers.map((p) => getQuotaUsage(p)));
}

export async function resetQuotaUsage(provider: QuotaProvider): Promise<void> {
  const key = getQuotaKey(provider);
  const redis = getRedis();
  if (redis) {
    await redis.del(key);
  }
  memoryStore.delete(key);
}
