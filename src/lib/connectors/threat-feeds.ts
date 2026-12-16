import "server-only";
import net from "node:net";
import { incrementQuota } from "@/lib/cache/redis";
import { isValidCidr } from "@/lib/security/ip-guard";

export interface NormalizedIoc {
  iocType: "ip" | "cidr" | "domain" | "url" | "sha256" | "md5";
  value: string;
  rawValue?: string;
  port?: number | null;
  ipNet?: string | null;
  source: "threatfox" | "urlhaus" | "feodo" | "spamhaus_drop";
  threatType: string;
  malwareFamily?: string | null;
  confidence: number;
  tags: string[];
  referenceUrl?: string | null;
  firstSeen: Date;
  lastSeen?: Date | null;
  expiresAt?: Date | null;
}

function parseAbuseChDate(raw: unknown): Date | null {
  if (typeof raw !== "string" || !raw.trim()) return null;
  const iso = raw.replace(" UTC", "Z").replace(" ", "T");
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? null : d;
}

function splitIpPort(raw: string): { ip: string; port: number | null } | null {
  const match = raw.trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?$/);
  if (!match) return null;
  if (net.isIPv4(match[1]) === false) return null;
  const port = match[2] ? Number.parseInt(match[2], 10) : null;
  return { ip: match[1], port };
}

export async function fetchThreatFoxIocs(
  days = 3,
  authKeyOverride?: string | null
): Promise<NormalizedIoc[]> {
  const authKey = authKeyOverride?.trim() || process.env.ABUSECH_AUTH_KEY?.trim();
  if (!authKey || authKey === "your-abuse-ch-auth-key") {
    return [];
  }

  await incrementQuota("abusech");
  const res = await fetch("https://threatfox-api.abuse.ch/api/v1/", {
    method: "POST",
    headers: {
      "Auth-Key": authKey,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ query: "get_iocs", days: Math.min(7, Math.max(1, days)) }),
    signal: AbortSignal.timeout(15_000),
  });

  if (!res.ok) {
    throw new Error(`ThreatFox HTTP ${res.status}`);
  }

  const json = (await res.json()) as {
    query_status?: string;
    data?: Array<Record<string, unknown>>;
  };

  if (json.query_status !== "ok" || !Array.isArray(json.data)) {
    return [];
  }

  const items: NormalizedIoc[] = [];
  for (const row of json.data.slice(0, 1500)) {
    const rawIoc = String(row.ioc ?? "").trim();
    const rawType = String(row.ioc_type ?? "").toLowerCase();
    if (!rawIoc) continue;

    const firstSeen = parseAbuseChDate(row.first_seen) ?? new Date();
    const lastSeen = parseAbuseChDate(row.last_seen);
    const expiresAt = new Date(firstSeen.getTime() + 180 * 86_400 * 1000);

    let iocType: NormalizedIoc["iocType"] = "domain";
    let value = rawIoc;
    let port: number | null = null;
    let ipNet: string | null = null;

    if (rawType === "ip:port" || rawType === "ip") {
      const parsed = splitIpPort(rawIoc);
      if (!parsed) continue;
      iocType = "ip";
      value = parsed.ip;
      port = parsed.port;
      ipNet = parsed.ip;
    } else if (rawType === "domain") {
      iocType = "domain";
      value = rawIoc.toLowerCase();
    } else if (rawType === "url") {
      iocType = "url";
    } else if (rawType === "sha256_hash") {
      iocType = "sha256";
      value = rawIoc.toLowerCase();
    } else if (rawType === "md5_hash") {
      iocType = "md5";
      value = rawIoc.toLowerCase();
    } else {
      continue;
    }

    items.push({
      iocType,
      value,
      rawValue: rawIoc,
      port,
      ipNet,
      source: "threatfox",
      threatType: String(row.threat_type ?? "botnet_cc"),
      malwareFamily:
        typeof row.malware_printable === "string"
          ? row.malware_printable
          : typeof row.malware === "string"
          ? row.malware
          : null,
      confidence: Number(row.confidence_level ?? 50),
      tags: Array.isArray(row.tags) ? row.tags.map(String).slice(0, 10) : [],
      referenceUrl: typeof row.reference === "string" ? row.reference : null,
      firstSeen,
      lastSeen,
      expiresAt,
    });
  }

  return items;
}

export async function fetchUrlhausRecentIocs(
  authKeyOverride?: string | null
): Promise<NormalizedIoc[]> {
  const authKey = authKeyOverride?.trim() || process.env.ABUSECH_AUTH_KEY?.trim();
  if (!authKey || authKey === "your-abuse-ch-auth-key") {
    return [];
  }

  await incrementQuota("abusech");
  const res = await fetch("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/400/", {
    headers: {
      "Auth-Key": authKey,
      Accept: "application/json",
    },
    signal: AbortSignal.timeout(15_000),
  });

  if (!res.ok) {
    throw new Error(`URLhaus HTTP ${res.status}`);
  }

  const json = (await res.json()) as {
    query_status?: string;
    urls?: Array<Record<string, unknown>>;
  };

  const rows = Array.isArray(json.urls) ? json.urls : [];
  const items: NormalizedIoc[] = [];

  for (const row of rows) {
    const urlStr = typeof row.url === "string" ? row.url.trim() : "";
    if (!urlStr) continue;
    const firstSeen = parseAbuseChDate(row.date_added) ?? new Date();
    const tags = Array.isArray(row.tags) ? row.tags.map(String).slice(0, 10) : [];

    items.push({
      iocType: "url",
      value: urlStr,
      rawValue: urlStr,
      source: "urlhaus",
      threatType: String(row.threat ?? "malware_download"),
      malwareFamily: tags[0] ?? null,
      confidence: row.url_status === "online" ? 85 : 65,
      tags,
      referenceUrl: typeof row.urlhaus_reference === "string" ? row.urlhaus_reference : null,
      firstSeen,
      expiresAt: new Date(firstSeen.getTime() + 90 * 86_400 * 1000),
    });

    // Also extract raw IP if URL host is an IPv4 address
    try {
      const host = new URL(urlStr).hostname;
      if (net.isIPv4(host)) {
        items.push({
          iocType: "ip",
          value: host,
          rawValue: urlStr,
          ipNet: host,
          source: "urlhaus",
          threatType: String(row.threat ?? "malware_download"),
          malwareFamily: tags[0] ?? null,
          confidence: row.url_status === "online" ? 80 : 60,
          tags,
          referenceUrl: typeof row.urlhaus_reference === "string" ? row.urlhaus_reference : null,
          firstSeen,
          expiresAt: new Date(firstSeen.getTime() + 30 * 86_400 * 1000),
        });
      }
    } catch {
      // ignore invalid URLs
    }
  }

  return items;
}

export async function fetchFeodoTrackerIocs(): Promise<NormalizedIoc[]> {
  const res = await fetch("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json", {
    headers: { Accept: "application/json" },
    signal: AbortSignal.timeout(12_000),
  });
  if (!res.ok) {
    throw new Error(`Feodo Tracker HTTP ${res.status}`);
  }
  const rows = (await res.json()) as Array<Record<string, unknown>>;
  if (!Array.isArray(rows)) return [];

  const items: NormalizedIoc[] = [];
  for (const row of rows.slice(0, 1500)) {
    const ip = typeof row.ip_address === "string" ? row.ip_address.trim() : "";
    if (!net.isIP(ip)) continue;
    const firstSeen = parseAbuseChDate(row.first_seen) ?? new Date();
    const lastSeen = parseAbuseChDate(row.last_online);
    items.push({
      iocType: "ip",
      value: ip,
      ipNet: ip,
      port: typeof row.port === "number" ? row.port : null,
      source: "feodo",
      threatType: "botnet_cc",
      malwareFamily: typeof row.malware === "string" ? row.malware : null,
      confidence: 95,
      tags: ["feodo", "botnet_cc"],
      firstSeen,
      lastSeen,
      expiresAt: new Date(Date.now() + 60 * 86_400 * 1000),
    });
  }
  return items;
}

export async function fetchSpamhausDropCidrs(): Promise<NormalizedIoc[]> {
  const res = await fetch("https://www.spamhaus.org/drop/drop.txt", {
    signal: AbortSignal.timeout(12_000),
  });
  if (!res.ok) {
    throw new Error(`Spamhaus DROP HTTP ${res.status}`);
  }
  const text = await res.text();
  const items: NormalizedIoc[] = [];
  const now = new Date();

  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith(";")) continue;
    const [cidrPart, sblPart] = trimmed.split(";").map((s) => s.trim());
    if (!cidrPart || !isValidCidr(cidrPart)) continue;
    items.push({
      iocType: "cidr",
      value: cidrPart,
      ipNet: cidrPart,
      source: "spamhaus_drop",
      threatType: "hijacked_netblock",
      malwareFamily: sblPart || null,
      confidence: 90,
      tags: ["spamhaus", "drop"],
      firstSeen: now,
      expiresAt: new Date(now.getTime() + 30 * 86_400 * 1000),
    });
  }

  return items;
}
