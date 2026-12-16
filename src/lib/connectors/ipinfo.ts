import "server-only";
import dns from "node:dns";
import { cacheGet, cacheSet } from "@/lib/cache/redis";

export interface IpGeoRdapResult {
  // Core Basic Properties
  network: string | null;
  asn: string | null;
  asLabel: string | null;
  rir: string | null;
  country: string | null;
  countryCode: string | null;
  continent: string | null;
  continentCode: string | null;

  // Extended Geo & Network
  region: string | null;
  city: string | null;
  postal: string | null;
  timezone: string | null;
  coordinates: string | null;
  isp: string | null;
  orgDomain: string | null;
  bgpAnnounced: boolean | null;
  ptrRecords: string[];

  // RDAP / WHOIS Registration
  cidr: string | null;
  networkName: string | null;
  netHandle: string | null;
  netRange: string | null;
  ipStatus: string[];
  registrationDate: string | null;
  lastChangedDate: string | null;
  abuseContact: string | null;
}

function extractAbuseEmail(entities: unknown[]): string | null {
  for (const entity of entities) {
    if (!entity || typeof entity !== "object") continue;
    const e = entity as Record<string, unknown>;
    const roles = Array.isArray(e.roles) ? e.roles.map(String) : [];
    const vcard = Array.isArray(e.vcardArray) ? e.vcardArray[1] : null;
    if (roles.includes("abuse") && Array.isArray(vcard)) {
      for (const item of vcard) {
        if (Array.isArray(item) && item[0] === "email" && typeof item[3] === "string") {
          return item[3];
        }
      }
    }
    if (Array.isArray(e.entities)) {
      const nested = extractAbuseEmail(e.entities);
      if (nested) return nested;
    }
  }
  return null;
}

function inferRirFromRdap(d: Record<string, unknown>): string | null {
  const port43 = typeof d.port43 === "string" ? d.port43.toLowerCase() : "";
  const links = Array.isArray(d.links)
    ? d.links.map((l) => String((l as Record<string, unknown>)?.href ?? "").toLowerCase()).join(" ")
    : "";
  const combined = `${port43} ${links}`;
  if (combined.includes("arin")) return "ARIN";
  if (combined.includes("ripe")) return "RIPE NCC";
  if (combined.includes("apnic")) return "APNIC";
  if (combined.includes("lacnic")) return "LACNIC";
  if (combined.includes("afrinic")) return "AFRINIC";
  return null;
}

export async function lookupGeoAndRdap(
  ip: string,
  ipinfoTokenOverride?: string | null
): Promise<IpGeoRdapResult> {
  const cacheKey = `cache:geordap:v3:${ip}`;
  const cached = await cacheGet<IpGeoRdapResult>(cacheKey);
  if (cached) return cached;

  const result: IpGeoRdapResult = {
    network: null,
    asn: null,
    asLabel: null,
    rir: null,
    country: null,
    countryCode: null,
    continent: null,
    continentCode: null,
    region: null,
    city: null,
    postal: null,
    timezone: null,
    coordinates: null,
    isp: null,
    orgDomain: null,
    bgpAnnounced: null,
    ptrRecords: [],
    cidr: null,
    networkName: null,
    netHandle: null,
    netRange: null,
    ipStatus: [],
    registrationDate: null,
    lastChangedDate: null,
    abuseContact: null,
  };

  const ipinfoToken = ipinfoTokenOverride?.trim() || process.env.IPINFO_TOKEN?.trim();
  const tasks: Promise<void>[] = [];

  // 1. ipwho.is (keyless: continent, country, city, timezone, coords, ASN, ISP, domain)
  tasks.push(
    fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(5500),
    })
      .then(async (res) => {
        if (!res.ok) return;
        const d = (await res.json()) as Record<string, unknown>;
        if (d.success === false) return;
        if (typeof d.continent === "string") result.continent = d.continent;
        if (typeof d.continent_code === "string") result.continentCode = d.continent_code;
        if (typeof d.country === "string") result.country = d.country;
        if (typeof d.country_code === "string") result.countryCode = d.country_code;
        if (typeof d.region === "string") result.region = d.region;
        if (typeof d.city === "string") result.city = d.city;
        if (typeof d.postal === "string" && d.postal) result.postal = d.postal;
        if (typeof d.latitude === "number" && typeof d.longitude === "number") {
          result.coordinates = `${d.latitude.toFixed(4)}, ${d.longitude.toFixed(4)}`;
        }
        const tz = d.timezone as Record<string, unknown> | undefined;
        if (typeof tz?.id === "string") result.timezone = tz.id;

        const conn = d.connection as Record<string, unknown> | undefined;
        if (conn) {
          if (typeof conn.asn === "number" && !result.asn) {
            result.asn = `AS${conn.asn}`;
          }
          if (typeof conn.org === "string" && conn.org && !result.asLabel) {
            result.asLabel = conn.org;
          }
          if (typeof conn.isp === "string" && conn.isp) {
            result.isp = conn.isp;
          }
          if (typeof conn.domain === "string" && conn.domain) {
            result.orgDomain = conn.domain;
          }
        }
      })
      .catch(() => {})
  );

  // 2. RIPEstat network-info (keyless: exact BGP announced prefix & ASN)
  tasks.push(
    fetch(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(5500),
    })
      .then(async (res) => {
        if (!res.ok) return;
        const json = (await res.json()) as { data?: { prefix?: string; asns?: string[] } };
        const prefix = json.data?.prefix;
        const asns = json.data?.asns;
        if (typeof prefix === "string" && prefix) {
          result.network = prefix;
          result.bgpAnnounced = true;
        } else {
          result.bgpAnnounced = false;
        }
        if (Array.isArray(asns) && asns[0]) {
          result.asn = asns[0].startsWith("AS") ? asns[0] : `AS${asns[0]}`;
        }
      })
      .catch(() => {})
  );

  // 3. RIPEstat RIR lookup (keyless: official Regional Internet Registry)
  tasks.push(
    fetch(`https://stat.ripe.net/data/rir/data.json?resource=${encodeURIComponent(ip)}`, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(5500),
    })
      .then(async (res) => {
        if (!res.ok) return;
        const json = (await res.json()) as { data?: { rirs?: Array<{ rir?: string }> } };
        const rir = json.data?.rirs?.[0]?.rir;
        if (typeof rir === "string" && rir) {
          result.rir = rir.toUpperCase();
        }
      })
      .catch(() => {})
  );

  // 4. RDAP authoritative registry metadata + RIPEstat WHOIS fallback
  tasks.push(
    fetch(`https://rdap.org/ip/${encodeURIComponent(ip)}`, {
      headers: { Accept: "application/rdap+json, application/json" },
      redirect: "follow",
      signal: AbortSignal.timeout(7000),
    })
      .then(async (res) => {
        if (!res.ok) return;
        const d = (await res.json()) as Record<string, unknown>;
        if (typeof d.name === "string" && !result.networkName) result.networkName = d.name;
        if (typeof d.handle === "string" && !result.netHandle) result.netHandle = d.handle;
        if (typeof d.startAddress === "string" && typeof d.endAddress === "string" && !result.netRange) {
          result.netRange = `${d.startAddress} - ${d.endAddress}`;
        }
        if (Array.isArray(d.status)) {
          result.ipStatus = d.status.map(String);
        }
        if (!result.countryCode && typeof d.country === "string") {
          result.countryCode = d.country;
        }
        if (!result.rir) {
          result.rir = inferRirFromRdap(d);
        }

        const cidrs = Array.isArray(d.cidr0_cidrs) ? d.cidr0_cidrs : [];
        if (cidrs[0] && typeof cidrs[0] === "object") {
          const c = cidrs[0] as Record<string, unknown>;
          const prefix = c.v4prefix ?? c.v6prefix;
          const len = c.length;
          if (prefix && len !== undefined) {
            result.cidr = `${prefix}/${len}`;
            if (!result.network) result.network = result.cidr;
          }
        } else if (typeof d.handle === "string" && d.handle.includes("/")) {
          result.cidr = d.handle;
          if (!result.network) result.network = result.cidr;
        }

        if (Array.isArray(d.events)) {
          for (const ev of d.events as Array<Record<string, unknown>>) {
            if (ev.eventAction === "registration" && typeof ev.eventDate === "string" && !result.registrationDate) {
              result.registrationDate = ev.eventDate.slice(0, 10);
            }
            if (ev.eventAction === "last changed" && typeof ev.eventDate === "string" && !result.lastChangedDate) {
              result.lastChangedDate = ev.eventDate.slice(0, 10);
            }
          }
        }

        if (Array.isArray(d.entities) && !result.abuseContact) {
          result.abuseContact = extractAbuseEmail(d.entities);
        }
      })
      .catch(() => {})
  );

  // 4b. RIPEstat WHOIS fallback (fast & reliable across ARIN/RIPE/APNIC/LACNIC/AFRINIC)
  tasks.push(
    fetch(`https://stat.ripe.net/data/whois/data.json?resource=${encodeURIComponent(ip)}`, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(6000),
    })
      .then(async (res) => {
        if (!res.ok) return;
        const json = (await res.json()) as {
          data?: {
            records?: Array<Array<{ key?: string; value?: string }>>;
          };
        };
        const groups = json.data?.records ?? [];
        for (const group of groups) {
          for (const row of group) {
            const k = (row.key || "").toLowerCase();
            const v = (row.value || "").trim();
            if (!v) continue;
            if ((k === "netname" || k === "network:network-name") && !result.networkName) {
              result.networkName = v;
            } else if ((k === "nethandle" || k === "inetnum" || k === "netnum") && !result.netHandle && k === "nethandle") {
              result.netHandle = v;
            } else if ((k === "netrange" || k === "inetnum") && !result.netRange) {
              result.netRange = v;
            } else if ((k === "regdate" || k === "created") && !result.registrationDate) {
              result.registrationDate = v.slice(0, 10);
            } else if ((k === "updated" || k === "last-modified") && !result.lastChangedDate) {
              result.lastChangedDate = v.slice(0, 10);
            } else if (
              (k === "orgabuseemail" || k === "abuse-mailbox" || k === "e-mail") &&
              v.includes("@") &&
              !result.abuseContact
            ) {
              result.abuseContact = v;
            }
          }
        }
      })
      .catch(() => {})
  );

  // 5. Optional IPinfo Lite token enrichment
  if (ipinfoToken) {
    tasks.push(
      fetch(
        `https://api.ipinfo.io/lite/${encodeURIComponent(ip)}?token=${encodeURIComponent(ipinfoToken)}`,
        { signal: AbortSignal.timeout(5000) }
      )
        .then(async (res) => {
          if (!res.ok) return;
          const d = (await res.json()) as Record<string, unknown>;
          if (typeof d.country === "string") result.country = d.country;
          if (typeof d.country_code === "string") result.countryCode = d.country_code;
          if (typeof d.continent === "string") result.continent = d.continent;
          if (typeof d.continent_code === "string") result.continentCode = d.continent_code;
          if (typeof d.asn === "string") result.asn = d.asn;
          if (typeof d.as_name === "string") result.asLabel = d.as_name;
        })
        .catch(() => {})
    );
  }

  // 6. Reverse DNS (PTR) lookup via Node DNS
  tasks.push(
    Promise.race([
      dns.promises.reverse(ip).then((hosts) => {
        result.ptrRecords = hosts.slice(0, 8);
      }),
      new Promise<void>((resolve) => setTimeout(resolve, 2500)),
    ]).catch(() => {})
  );

  await Promise.allSettled(tasks);
  await cacheSet(cacheKey, result, 7 * 86_400);
  return result;
}
