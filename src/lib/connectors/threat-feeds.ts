import "server-only";
import net from "node:net";
import { incrementQuota } from "@/lib/cache/redis";
import { analyzeHostWithPsl, isValidCidr } from "@/lib/security/ip-guard";
import type { IocMetadata } from "@/db/schema";

export interface NormalizedIoc {
  iocType: "ip" | "cidr" | "domain" | "hostname" | "url" | "sha256" | "sha1" | "md5";
  value: string;
  rawValue?: string;
  port?: number | null;
  ipNet?: string | null;
  source:
    | "threatfox"
    | "urlhaus"
    | "feodo"
    | "spamhaus_drop"
    | "malwarebazaar"
    | "openphish"
    | "phishing_army"
    | "blocklist_de"
    | "cinsscore";
  threatType: string;
  malwareFamily?: string | null;
  confidence: number;
  tags: string[];
  referenceUrl?: string | null;
  metadata?: IocMetadata;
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

function parseCsvLine(line: string): string[] {
  const cols: string[] = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        cur += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === "," && !inQuotes) {
      cols.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  cols.push(cur.trim());
  return cols;
}

export async function fetchThreatFoxIocs(
  days = 7,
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
  for (const row of json.data.slice(0, 2000)) {
    const rawIoc = String(row.ioc ?? "").trim();
    const rawType = String(row.ioc_type ?? "").toLowerCase();
    if (!rawIoc) continue;

    const firstSeen = parseAbuseChDate(row.first_seen) ?? new Date();
    const lastSeen = parseAbuseChDate(row.last_seen);
    const expiresAt = new Date(firstSeen.getTime() + 180 * 86_400 * 1000);
    const malware =
      typeof row.malware_printable === "string"
        ? row.malware_printable
        : typeof row.malware === "string"
        ? row.malware
        : null;
    const threatType = String(row.threat_type ?? "botnet_cc");
    const ref = typeof row.reference === "string" ? row.reference : null;
    const tags = Array.isArray(row.tags) ? row.tags.map(String).slice(0, 10) : [];

    if (rawType === "ip:port" || rawType === "ip") {
      const parsed = splitIpPort(rawIoc);
      if (!parsed) continue;
      items.push({
        iocType: "ip",
        value: parsed.ip,
        rawValue: rawIoc,
        port: parsed.port,
        ipNet: parsed.ip,
        source: "threatfox",
        threatType,
        malwareFamily: malware,
        confidence: Number(row.confidence_level ?? 50),
        tags,
        referenceUrl: ref,
        metadata: { description: `${malware || threatType} C2` },
        firstSeen,
        lastSeen,
        expiresAt,
      });
    } else if (rawType === "domain") {
      const psl = analyzeHostWithPsl(rawIoc);
      if (!psl.valid || !psl.classification || psl.isSharedHostingRoot) continue;
      items.push({
        iocType: psl.classification,
        value: psl.host,
        rawValue: rawIoc,
        source: "threatfox",
        threatType,
        malwareFamily: malware,
        confidence: Number(row.confidence_level ?? 50),
        tags,
        referenceUrl: ref,
        metadata: {
          description: psl.isSharedHostingSubdomain
            ? `${malware || threatType} (shared host: ${psl.rootDomain})`
            : `${malware || threatType}`,
        },
        firstSeen,
        lastSeen,
        expiresAt,
      });
    } else if (rawType === "url") {
      items.push({
        iocType: "url",
        value: rawIoc,
        rawValue: rawIoc,
        source: "threatfox",
        threatType,
        malwareFamily: malware,
        confidence: Number(row.confidence_level ?? 50),
        tags,
        referenceUrl: ref,
        metadata: { description: `${malware || threatType}` },
        firstSeen,
        lastSeen,
        expiresAt,
      });
    } else if (rawType === "sha256_hash" || rawType === "md5_hash") {
      const hash = rawIoc.toLowerCase();
      const isSha256 = rawType === "sha256_hash";
      items.push({
        iocType: isSha256 ? "sha256" : "md5",
        value: hash,
        rawValue: rawIoc,
        source: "threatfox",
        threatType,
        malwareFamily: malware,
        confidence: Number(row.confidence_level ?? 50),
        tags,
        referenceUrl: ref,
        metadata: {
          sha256: isSha256 ? hash : null,
          md5: !isSha256 ? hash : null,
          description: `${malware || threatType}`,
        },
        firstSeen,
        lastSeen,
        expiresAt,
      });
    }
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
  const res = await fetch("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/800/", {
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
    const ref = typeof row.urlhaus_reference === "string" ? row.urlhaus_reference : null;
    const conf = row.url_status === "online" ? 85 : 65;
    const threatType = String(row.threat ?? "malware_download");
    const family = tags[0] ?? threatType;

    items.push({
      iocType: "url",
      value: urlStr,
      rawValue: urlStr,
      source: "urlhaus",
      threatType,
      malwareFamily: family,
      confidence: conf,
      tags,
      referenceUrl: ref,
      metadata: { description: `URLhaus ${family}` },
      firstSeen,
      expiresAt: new Date(firstSeen.getTime() + 90 * 86_400 * 1000),
    });

    try {
      const host = new URL(urlStr).hostname.toLowerCase();
      if (net.isIPv4(host)) {
        items.push({
          iocType: "ip",
          value: host,
          rawValue: urlStr,
          ipNet: host,
          source: "urlhaus",
          threatType,
          malwareFamily: family,
          confidence: conf,
          tags,
          referenceUrl: ref,
          metadata: { description: `Malware payload host (${family})` },
          firstSeen,
          expiresAt: new Date(firstSeen.getTime() + 30 * 86_400 * 1000),
        });
      } else {
        const psl = analyzeHostWithPsl(host);
        if (psl.valid && psl.classification && !psl.isSharedHostingRoot) {
          items.push({
            iocType: psl.classification,
            value: psl.host,
            rawValue: urlStr,
            source: "urlhaus",
            threatType,
            malwareFamily: family,
            confidence: conf,
            tags,
            referenceUrl: ref,
            metadata: {
              description: psl.isSharedHostingSubdomain
                ? `Malware payload ${psl.classification} (${family} · shared host: ${psl.rootDomain})`
                : `Malware payload ${psl.classification} (${family})`,
            },
            firstSeen,
            expiresAt: new Date(firstSeen.getTime() + 30 * 86_400 * 1000),
          });
        }
      }
    } catch {
      // ignore invalid URLs
    }
  }

  return items;
}

export async function fetchMalwareBazaarHashes(
  authKeyOverride?: string | null
): Promise<NormalizedIoc[]> {
  const authKey = authKeyOverride?.trim() || process.env.ABUSECH_AUTH_KEY?.trim();
  if (!authKey || authKey === "your-abuse-ch-auth-key") {
    return [];
  }

  await incrementQuota("abusech");

  // Prefer recent CSV export (contains hundreds/thousands of samples with MD5, SHA1, SHA256, file_name, signature)
  try {
    const csvRes = await fetch("https://bazaar.abuse.ch/export/csv/recent/", {
      headers: { "Auth-Key": authKey },
      signal: AbortSignal.timeout(15_000),
    });
    if (csvRes.ok) {
      const text = await csvRes.text();
      const items: NormalizedIoc[] = [];
      for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith("#")) continue;
        const cols = parseCsvLine(line);
        // Header: 0=first_seen_utc, 1=sha256_hash, 2=md5_hash, 3=sha1_hash, 4=reporter, 5=file_name, 6=file_type_guess, 7=mime_type, 8=signature
        const sha256 = (cols[1] || "").toLowerCase();
        if (!/^[a-f0-9]{64}$/.test(sha256)) continue;
        const md5 = (cols[2] || "").toLowerCase();
        const sha1 = (cols[3] || "").toLowerCase();
        const fileName = cols[5] || "unknown";
        const fileType = cols[6] && cols[6] !== "n/a" ? cols[6].trim().toLowerCase() : null;
        const signature = cols[8] && cols[8] !== "n/a" ? cols[8].trim() : null;
        const firstSeen = parseAbuseChDate(cols[0]) ?? new Date();
        const desc = signature || "Unclassified Malware";

        items.push({
          iocType: "sha256",
          value: sha256,
          source: "malwarebazaar",
          threatType: "malware_sample",
          malwareFamily: signature,
          confidence: 90,
          tags: signature ? [signature] : ["malwarebazaar"],
          referenceUrl: `https://bazaar.abuse.ch/sample/${sha256}/`,
          metadata: {
            md5: /^[a-f0-9]{32}$/.test(md5) ? md5 : null,
            sha1: /^[a-f0-9]{40}$/.test(sha1) ? sha1 : null,
            sha256,
            fileName,
            fileType,
            description: desc,
          },
          firstSeen,
          expiresAt: new Date(firstSeen.getTime() + 180 * 86_400 * 1000),
        });
        if (items.length >= 650) break;
      }
      if (items.length > 0) return items;
    }
  } catch {
    // fallback to API
  }

  // Fallback to MalwareBazaar REST API get_recent (100 samples)
  const apiRes = await fetch("https://mb-api.abuse.ch/api/v1/", {
    method: "POST",
    headers: {
      "Auth-Key": authKey,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: "query=get_recent&selector=100",
    signal: AbortSignal.timeout(15_000),
  });

  if (!apiRes.ok) return [];
  const json = (await apiRes.json()) as {
    query_status?: string;
    data?: Array<Record<string, unknown>>;
  };
  if (json.query_status !== "ok" || !Array.isArray(json.data)) return [];

  return json.data
    .filter((r) => typeof r.sha256_hash === "string")
    .map((r) => {
      const sha256 = String(r.sha256_hash).toLowerCase();
      const rawSig = typeof r.signature === "string" && r.signature !== "n/a" ? r.signature.trim() : null;
      const fileType = typeof r.file_type === "string" && r.file_type !== "n/a" ? r.file_type.trim().toLowerCase() : null;
      return {
        iocType: "sha256" as const,
        value: sha256,
        source: "malwarebazaar" as const,
        threatType: "malware_sample",
        malwareFamily: rawSig,
        confidence: 90,
        tags: Array.isArray(r.tags) ? r.tags.map(String).slice(0, 6) : [],
        referenceUrl: `https://bazaar.abuse.ch/sample/${sha256}/`,
        metadata: {
          md5: typeof r.md5_hash === "string" ? r.md5_hash.toLowerCase() : null,
          sha1: typeof r.sha1_hash === "string" ? r.sha1_hash.toLowerCase() : null,
          sha256,
          fileName: typeof r.file_name === "string" ? r.file_name : "unknown",
          fileType,
          description: rawSig || "Unclassified Malware",
        },
        firstSeen: parseAbuseChDate(r.first_seen) ?? new Date(),
        expiresAt: new Date(Date.now() + 180 * 86_400 * 1000),
      };
    });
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
  for (const row of rows.slice(0, 800)) {
    const ip = typeof row.ip_address === "string" ? row.ip_address.trim() : "";
    if (!net.isIP(ip)) continue;
    const firstSeen = parseAbuseChDate(row.first_seen) ?? new Date();
    const lastSeen = parseAbuseChDate(row.last_online);
    const malware = typeof row.malware === "string" ? row.malware : null;
    items.push({
      iocType: "ip",
      value: ip,
      ipNet: ip,
      port: typeof row.port === "number" ? row.port : null,
      source: "feodo",
      threatType: "botnet_cc",
      malwareFamily: malware,
      confidence: 95,
      tags: ["feodo", "botnet_cc"],
      metadata: { description: `Feodo Tracker ${malware || "Botnet"} C2` },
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
      metadata: { description: `Spamhaus DROP ${sblPart || "Netblock"}` },
      firstSeen: now,
      expiresAt: new Date(now.getTime() + 30 * 86_400 * 1000),
    });
  }

  return items;
}

export async function fetchBlocklistDeSshIps(): Promise<NormalizedIoc[]> {
  const res = await fetch("https://lists.blocklist.de/lists/ssh.txt", {
    signal: AbortSignal.timeout(12_000),
  });
  if (!res.ok) throw new Error(`Blocklist.de HTTP ${res.status}`);
  const text = await res.text();
  const now = new Date();
  const items: NormalizedIoc[] = [];

  for (const line of text.split(/\r?\n/)) {
    const ip = line.trim();
    if (!net.isIPv4(ip)) continue;
    items.push({
      iocType: "ip",
      value: ip,
      ipNet: ip,
      source: "blocklist_de",
      threatType: "ssh_bruteforce",
      malwareFamily: "SSH Brute-Force",
      confidence: 80,
      tags: ["ssh", "bruteforce", "blocklist_de"],
      metadata: { description: "SSH brute-force / auth attacker" },
      firstSeen: now,
      expiresAt: new Date(now.getTime() + 14 * 86_400 * 1000),
    });
    if (items.length >= 600) break;
  }
  return items;
}

export async function fetchCinsScoreIps(): Promise<NormalizedIoc[]> {
  const res = await fetch("https://cinsscore.com/list/ci-badguys.txt", {
    signal: AbortSignal.timeout(12_000),
  });
  if (!res.ok) throw new Error(`CINSscore HTTP ${res.status}`);
  const text = await res.text();
  const now = new Date();
  const items: NormalizedIoc[] = [];

  for (const line of text.split(/\r?\n/)) {
    const ip = line.trim();
    if (!ip || ip.startsWith("#") || !net.isIPv4(ip)) continue;
    items.push({
      iocType: "ip",
      value: ip,
      ipNet: ip,
      source: "cinsscore",
      threatType: "malicious_scanner",
      malwareFamily: "CINS Badguys",
      confidence: 85,
      tags: ["cinsscore", "attacker"],
      metadata: { description: "CINS Army active threat IP" },
      firstSeen: now,
      expiresAt: new Date(now.getTime() + 14 * 86_400 * 1000),
    });
    if (items.length >= 600) break;
  }
  return items;
}

export async function fetchOpenPhishHosts(): Promise<NormalizedIoc[]> {
  const res = await fetch("https://openphish.com/feed.txt", {
    signal: AbortSignal.timeout(12_000),
  });
  if (!res.ok) throw new Error(`OpenPhish HTTP ${res.status}`);
  const text = await res.text();
  const now = new Date();
  const items: NormalizedIoc[] = [];

  for (const line of text.split(/\r?\n/)) {
    const urlStr = line.trim();
    if (!urlStr) continue;
    try {
      const host = new URL(urlStr).hostname.toLowerCase();
      const psl = analyzeHostWithPsl(host);
      if (!psl.valid || !psl.classification || psl.isSharedHostingRoot) continue;
      items.push({
        iocType: psl.classification,
        value: psl.host,
        rawValue: urlStr,
        source: "openphish",
        threatType: "phishing",
        malwareFamily: "Phishing",
        confidence: 85,
        tags: ["phishing", "openphish"],
        referenceUrl: urlStr,
        metadata: {
          description: psl.isSharedHostingSubdomain
            ? `Active phishing ${psl.classification} (shared host: ${psl.rootDomain})`
            : `Active phishing ${psl.classification}`,
        },
        firstSeen: now,
        expiresAt: new Date(now.getTime() + 30 * 86_400 * 1000),
      });
      if (items.length >= 650) break;
    } catch {
      // skip invalid url
    }
  }
  return items;
}

export async function fetchPhishingArmyHosts(): Promise<NormalizedIoc[]> {
  const res = await fetch("https://phishing.army/download/phishing_army_blocklist.txt", {
    signal: AbortSignal.timeout(12_000),
  });
  if (!res.ok) throw new Error(`Phishing Army HTTP ${res.status}`);
  const text = await res.text();
  const now = new Date();
  const items: NormalizedIoc[] = [];
  let domainCount = 0;
  let hostCount = 0;

  for (const line of text.split(/\r?\n/)) {
    const rawHost = line.trim().toLowerCase();
    if (!rawHost || rawHost.startsWith("#")) continue;
    const psl = analyzeHostWithPsl(rawHost);
    if (!psl.valid || !psl.classification || psl.isSharedHostingRoot) continue;
    const kind = psl.classification;
    if (kind === "domain" && domainCount >= 550) continue;
    if (kind === "hostname" && hostCount >= 550) continue;

    if (kind === "domain") domainCount += 1;
    else hostCount += 1;

    items.push({
      iocType: kind,
      value: psl.host,
      source: "phishing_army",
      threatType: "phishing",
      malwareFamily: "Phishing Army",
      confidence: 80,
      tags: ["phishing"],
      metadata: {
        description: psl.isSharedHostingSubdomain
          ? `Phishing blocklist ${kind} (shared host: ${psl.rootDomain})`
          : `Phishing blocklist ${kind}`,
      },
      firstSeen: now,
      expiresAt: new Date(now.getTime() + 30 * 86_400 * 1000),
    });

    if (domainCount >= 550 && hostCount >= 550) break;
  }
  return items;
}
