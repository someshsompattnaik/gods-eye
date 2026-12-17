import net from "node:net";
import { parse as parseDomain } from "tldts";

export interface IpValidationResult {
  valid: boolean;
  normalized: string;
  version: 4 | 6 | null;
  isPrivateOrReserved: boolean;
  reason?: string;
}

function ipv4ToUint32(ip: string): number {
  const parts = ip.split(".").map((p) => Number.parseInt(p, 10));
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

const RESERVED_V4_CIDRS: Array<{ base: number; mask: number; label: string }> = [
  { base: ipv4ToUint32("0.0.0.0"), mask: 0xff000000, label: "This host / RFC1122" },
  { base: ipv4ToUint32("10.0.0.0"), mask: 0xff000000, label: "RFC1918 Private (10.0.0.0/8)" },
  { base: ipv4ToUint32("100.64.0.0"), mask: 0xffc00000, label: "CGNAT (100.64.0.0/10)" },
  { base: ipv4ToUint32("127.0.0.0"), mask: 0xff000000, label: "Loopback (127.0.0.0/8)" },
  { base: ipv4ToUint32("169.254.0.0"), mask: 0xffff0000, label: "Link-Local / Cloud Metadata (169.254.0.0/16)" },
  { base: ipv4ToUint32("172.16.0.0"), mask: 0xfff00000, label: "RFC1918 Private (172.16.0.0/12)" },
  { base: ipv4ToUint32("192.0.0.0"), mask: 0xffffff00, label: "IETF Protocol Assignments" },
  { base: ipv4ToUint32("192.0.2.0"), mask: 0xffffff00, label: "TEST-NET-1 Documentation" },
  { base: ipv4ToUint32("192.168.0.0"), mask: 0xffff0000, label: "RFC1918 Private (192.168.0.0/16)" },
  { base: ipv4ToUint32("198.18.0.0"), mask: 0xfffe0000, label: "Benchmarking (198.18.0.0/15)" },
  { base: ipv4ToUint32("198.51.100.0"), mask: 0xffffff00, label: "TEST-NET-2 Documentation" },
  { base: ipv4ToUint32("203.0.113.0"), mask: 0xffffff00, label: "TEST-NET-3 Documentation" },
  { base: ipv4ToUint32("224.0.0.0"), mask: 0xf0000000, label: "Multicast (224.0.0.0/4)" },
  { base: ipv4ToUint32("240.0.0.0"), mask: 0xf0000000, label: "Reserved / Broadcast (240.0.0.0/4)" },
];

function checkIpv4Reserved(ip: string): string | null {
  const num = ipv4ToUint32(ip);
  for (const cidr of RESERVED_V4_CIDRS) {
    if (((num & cidr.mask) >>> 0) === (cidr.base >>> 0)) {
      return cidr.label;
    }
  }
  return null;
}

function checkIpv6Reserved(ip: string): string | null {
  const lower = ip.toLowerCase();
  if (lower === "::1" || lower === "0:0:0:0:0:0:0:1") return "IPv6 Loopback (::1)";
  if (lower === "::" || lower === "0:0:0:0:0:0:0:0") return "IPv6 Unspecified (::)";
  if (lower.startsWith("fe8") || lower.startsWith("fe9") || lower.startsWith("fea") || lower.startsWith("feb")) {
    return "IPv6 Link-Local (fe80::/10)";
  }
  if (lower.startsWith("fc") || lower.startsWith("fd")) {
    return "IPv6 Unique Local (fc00::/7)";
  }
  if (lower.startsWith("ff")) {
    return "IPv6 Multicast (ff00::/8)";
  }
  if (lower.startsWith("::ffff:")) {
    const mappedV4 = lower.slice(7);
    if (net.isIPv4(mappedV4)) {
      return checkIpv4Reserved(mappedV4);
    }
  }
  return null;
}

export function validateAndClassifyIp(rawInput: string): IpValidationResult {
  const trimmed = rawInput.trim().replace(/^\[|\]$/g, "");
  // Strip optional :port for IPv4 inputs like 1.2.3.4:443
  const v4PortMatch = trimmed.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/);
  const candidate = v4PortMatch ? v4PortMatch[1] : trimmed;

  const ipVersion = net.isIP(candidate);
  if (ipVersion === 0) {
    return {
      valid: false,
      normalized: candidate,
      version: null,
      isPrivateOrReserved: false,
      reason: "Invalid IPv4 or IPv6 address",
    };
  }

  if (ipVersion === 4) {
    const reservedReason = checkIpv4Reserved(candidate);
    return {
      valid: true,
      normalized: candidate,
      version: 4,
      isPrivateOrReserved: Boolean(reservedReason),
      reason: reservedReason ?? undefined,
    };
  }

  const reservedV6 = checkIpv6Reserved(candidate);
  return {
    valid: true,
    normalized: candidate.toLowerCase(),
    version: 6,
    isPrivateOrReserved: Boolean(reservedV6),
    reason: reservedV6 ?? undefined,
  };
}

export function extractUniqueIps(rawText: string, maxCount = 25): string[] {
  const v4Matches = rawText.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
  const tokens = rawText
    .split(/[\s,;|\n\r]+/)
    .map((t) => t.trim())
    .filter(Boolean);

  const unique = new Set<string>();
  for (const candidate of [...v4Matches, ...tokens]) {
    const res = validateAndClassifyIp(candidate);
    if (res.valid) {
      unique.add(res.normalized);
      if (unique.size >= maxCount) break;
    }
  }
  return Array.from(unique);
}

export function isValidCidr(input: string): boolean {
  const [ipPart, prefixPart] = input.trim().split("/");
  if (!ipPart || !prefixPart) return false;
  const ver = net.isIP(ipPart);
  if (ver === 0) return false;
  const prefix = Number(prefixPart);
  if (!Number.isInteger(prefix)) return false;
  return ver === 4 ? prefix >= 0 && prefix <= 32 : prefix >= 0 && prefix <= 128;
}

// Multi-tenant hosting, dynamic DNS, and URL-shortener roots that must never
// be exported into blanket root-domain blocklists.
const SHARED_HOSTING_ROOTS = new Set([
  "weebly.com",
  "blogspot.com",
  "wordpress.com",
  "wixsite.com",
  "webflow.io",
  "pages.dev",
  "workers.dev",
  "github.io",
  "gitlab.io",
  "gitbook.io",
  "herokuapp.com",
  "vercel.app",
  "netlify.app",
  "appspot.com",
  "firebaseapp.com",
  "firebaseio.com",
  "web.app",
  "duckdns.org",
  "ddns.net",
  "no-ip.org",
  "zapto.org",
  "b-cdn.net",
  "glitch.me",
  "pantheonsite.io",
  "000webhostapp.com",
  "repl.co",
  "fly.dev",
  "azurewebsites.net",
  "cloudfront.net",
  "amazonaws.com",
  "googleusercontent.com",
  "ngrok.io",
  "ngrok-free.app",
  "trycloudflare.com",
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "docs.google.com",
  "sites.google.com",
  "drive.google.com",
  "google.com",
  "microsoft.com",
  "github.com",
]);

export interface HostPslAnalysis {
  valid: boolean;
  host: string;
  classification: "domain" | "hostname" | null;
  rootDomain: string | null;
  publicSuffix: string | null;
  isSharedHostingRoot: boolean;
  isSharedHostingSubdomain: boolean;
  safeForDomainBlocklist: boolean;
}

export function analyzeHostWithPsl(rawHost: string): HostPslAnalysis {
  const host = rawHost.trim().toLowerCase().replaceAll("[.]", ".").replace(/\.$/, "");
  if (
    !host ||
    net.isIP(host) !== 0 ||
    host === "localhost" ||
    host.endsWith(".local") ||
    (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(host) && !host.includes("xn--"))
  ) {
    return {
      valid: false,
      host,
      classification: null,
      rootDomain: null,
      publicSuffix: null,
      isSharedHostingRoot: false,
      isSharedHostingSubdomain: false,
      safeForDomainBlocklist: false,
    };
  }

  // ICANN Public Suffix List separates true registrable domains (e.g. evil.co.uk)
  // from subdomains/hostnames on shared hosts (e.g. xfinityecure.weebly.com -> root weebly.com).
  const icann = parseDomain(host, { allowPrivateDomains: false });
  if (!icann.isIcann || !icann.domain) {
    return {
      valid: false,
      host,
      classification: null,
      rootDomain: null,
      publicSuffix: icann.publicSuffix ?? null,
      isSharedHostingRoot: false,
      isSharedHostingSubdomain: false,
      safeForDomainBlocklist: false,
    };
  }

  // Also check PSL private suffixes (blogspot.com, pages.dev, github.io, etc.)
  const priv = parseDomain(host, { allowPrivateDomains: true });
  const rootDomain = icann.domain;
  const hasSubdomain = Boolean(icann.subdomain && icann.subdomain.length > 0);
  const rootIsPrivateSuffix =
    Boolean(priv.isPrivate) ||
    SHARED_HOSTING_ROOTS.has(rootDomain) ||
    SHARED_HOSTING_ROOTS.has(host);

  const classification: "domain" | "hostname" = hasSubdomain ? "hostname" : "domain";
  const isSharedHostingRoot = !hasSubdomain && rootIsPrivateSuffix;
  const isSharedHostingSubdomain = hasSubdomain && rootIsPrivateSuffix;

  return {
    valid: true,
    host,
    classification,
    rootDomain,
    publicSuffix: icann.publicSuffix ?? null,
    isSharedHostingRoot,
    isSharedHostingSubdomain,
    safeForDomainBlocklist: classification === "domain" && !isSharedHostingRoot,
  };
}

export function classifyDomainOrHostname(rawHost: string): "domain" | "hostname" | null {
  return analyzeHostWithPsl(rawHost).classification;
}

export function isSharedHostingDomain(rawHost: string): boolean {
  const analysis = analyzeHostWithPsl(rawHost);
  return analysis.isSharedHostingRoot || analysis.isSharedHostingSubdomain;
}
