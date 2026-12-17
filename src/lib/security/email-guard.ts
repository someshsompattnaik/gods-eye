import dns from "node:dns";
import net from "node:net";
import { parse as parseDomain } from "tldts";

const RESERVED_FAKE_DOMAINS = new Set([
  "admin.com",
  "example.com",
  "example.org",
  "example.net",
  "test.com",
  "testing.com",
  "fake.com",
  "fakeemail.com",
  "noemail.com",
  "noreply.com",
  "domain.com",
  "email.com",
  "localhost",
  "localhost.localdomain",
  "godseye.local",
  "godseye.demo",
]);

const RESERVED_FAKE_SUFFIXES = [".local", ".localhost", ".invalid", ".test", ".example", ".arpa", ".internal"];

const DISPOSABLE_EMAIL_DOMAINS = new Set([
  "mailinator.com",
  "guerrillamail.com",
  "guerrillamail.net",
  "guerrillamail.org",
  "sharklasers.com",
  "grr.la",
  "10minutemail.com",
  "10minutemail.net",
  "temp-mail.org",
  "tempmail.com",
  "tempmail.net",
  "yopmail.com",
  "yopmail.fr",
  "throwawaymail.com",
  "trashmail.com",
  "trashmail.net",
  "dispostable.com",
  "getnada.com",
  "mohmal.com",
  "maildrop.cc",
  "fakeinbox.com",
  "burnermail.io",
  "mintemail.com",
  "emailondeck.com",
  "spamgourmet.com",
  "mailnesia.com",
  "incognitomail.org",
  "mytemp.email",
  "tempr.email",
  "dropmail.me",
]);

const DOMAIN_TYPO_SUGGESTIONS: Record<string, string> = {
  "gmial.com": "gmail.com",
  "gmal.com": "gmail.com",
  "gmai.com": "gmail.com",
  "gnail.com": "gmail.com",
  "gamil.com": "gmail.com",
  "yahooo.com": "yahoo.com",
  "yaho.com": "yahoo.com",
  "hotmal.com": "hotmail.com",
  "hotmial.com": "hotmail.com",
  "outlok.com": "outlook.com",
  "outllok.com": "outlook.com",
};

export interface EmailValidationResult {
  valid: boolean;
  normalized: string;
  reason?: string;
}

function isBogusMxExchange(exchange: string): boolean {
  const clean = exchange.trim().toLowerCase().replace(/\.$/, "");
  if (!clean) return true; // RFC 7505 Null-MX (".")
  if (clean === "localhost" || clean.startsWith("localhost.")) return true;
  if (RESERVED_FAKE_SUFFIXES.some((suffix) => clean.endsWith(suffix))) return true;
  if (net.isIP(clean) !== 0) {
    return (
      clean === "0.0.0.0" ||
      clean.startsWith("127.") ||
      clean.startsWith("10.") ||
      clean.startsWith("192.168.") ||
      clean === "::1"
    );
  }
  return false;
}

async function resolveMxWithTimeout(domain: string, timeoutMs = 4000) {
  return Promise.race([
    dns.promises.resolveMx(domain),
    new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error("DNS_TIMEOUT")), timeoutMs)
    ),
  ]);
}

/**
 * Validate that an account email uses a real, non-disposable, mail-capable public domain.
 */
export async function validateRegistrableEmail(
  rawEmail: string,
  options?: { checkDns?: boolean }
): Promise<EmailValidationResult> {
  const normalized = rawEmail.trim().toLowerCase();
  const parts = normalized.split("@");
  if (parts.length !== 2) {
    return { valid: false, normalized, reason: "Enter a valid email address." };
  }

  const [localPart, domainPart] = parts;
  if (
    !localPart ||
    localPart.length > 64 ||
    localPart.startsWith(".") ||
    localPart.endsWith(".") ||
    localPart.includes("..")
  ) {
    return { valid: false, normalized, reason: "Enter a valid email username." };
  }

  const domain = domainPart.replace(/\.$/, "");
  if (!domain || domain.length > 253 || net.isIP(domain) !== 0) {
    return { valid: false, normalized, reason: "Use a valid public domain name for your email." };
  }

  const psl = parseDomain(domain, { allowPrivateDomains: false });
  if (!psl.isIcann || !psl.domain) {
    return {
      valid: false,
      normalized,
      reason: "Invalid or non-public email domain.",
    };
  }

  const rootDomain = psl.domain.toLowerCase();

  if (
    RESERVED_FAKE_DOMAINS.has(domain) ||
    RESERVED_FAKE_DOMAINS.has(rootDomain) ||
    RESERVED_FAKE_SUFFIXES.some((s) => domain.endsWith(s))
  ) {
    return {
      valid: false,
      normalized,
      reason: `Please use a valid personal or work email address (${rootDomain} cannot be used).`,
    };
  }

  if (DISPOSABLE_EMAIL_DOMAINS.has(domain) || DISPOSABLE_EMAIL_DOMAINS.has(rootDomain)) {
    return {
      valid: false,
      normalized,
      reason: "Disposable or temporary email domains are not allowed.",
    };
  }

  if (DOMAIN_TYPO_SUGGESTIONS[domain]) {
    return {
      valid: false,
      normalized,
      reason: `Did you mean ${localPart}@${DOMAIN_TYPO_SUGGESTIONS[domain]}?`,
    };
  }

  if (options?.checkDns === false) {
    return { valid: true, normalized };
  }

  try {
    const mxRecords = await resolveMxWithTimeout(domain);
    const hasValidMx =
      Array.isArray(mxRecords) &&
      mxRecords.some((rec) => !isBogusMxExchange(rec.exchange || ""));

    if (!hasValidMx) {
      return {
        valid: false,
        normalized,
        reason: `Domain "${domain}" does not have a valid mail server (MX record).`,
      };
    }
    return { valid: true, normalized };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    const msg = err instanceof Error ? err.message : "";
    if (
      code === "ENOTFOUND" ||
      code === "ENODATA" ||
      code === "ENOTIMP" ||
      code === "ESERVFAIL" ||
      msg === "DNS_TIMEOUT"
    ) {
      return {
        valid: false,
        normalized,
        reason: `Could not verify a mail server (MX record) for "${domain}". Please use a real email address.`,
      };
    }
    return {
      valid: false,
      normalized,
      reason: `Unable to verify email domain "${domain}".`,
    };
  }
}
