import dns from "node:dns";
import { NextResponse } from "next/server";
import { and, eq, or, sql } from "drizzle-orm";
import { z } from "zod";
import { getDb, iocs, isDatabaseConfigured } from "@/db";
import { requireApiSession } from "@/lib/security/auth-helpers";
import { resolveAllKeysForUser } from "@/lib/storage/user-store";
import { getQuotaUsage, incrementQuota } from "@/lib/cache/redis";
import { analyzeHostWithPsl } from "@/lib/security/ip-guard";

const IocLookupSchema = z.object({
  kind: z.enum(["domain", "hostname", "hashes"]),
  value: z.string().trim().min(3).max(255),
});

function normalizeHost(raw: string): string | null {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replaceAll("[.]", ".")
    .replace(/^https?:\/\//, "")
    .split("/")[0]
    .split(":")[0]
    .replace(/\.$/, "");

  if (
    !cleaned ||
    cleaned === "localhost" ||
    cleaned.endsWith(".local") ||
    !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(cleaned)
  ) {
    return null;
  }
  return cleaned;
}

function normalizeHash(raw: string): { hash: string; type: "md5" | "sha1" | "sha256" } | null {
  const h = raw.trim().toLowerCase();
  if (/^[a-f0-9]{32}$/.test(h)) return { hash: h, type: "md5" };
  if (/^[a-f0-9]{40}$/.test(h)) return { hash: h, type: "sha1" };
  if (/^[a-f0-9]{64}$/.test(h)) return { hash: h, type: "sha256" };
  return null;
}

export async function POST(request: Request) {
  const session = await requireApiSession();
  if (!session.ok) return session.response;

  const body = await request.json().catch(() => null);
  const parsed = IocLookupSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid lookup payload" }, { status: 400 });
  }

  const keys = session.isGuest
    ? ({} as Awaited<ReturnType<typeof resolveAllKeysForUser>>)
    : await resolveAllKeysForUser(session.userId);

  if (parsed.data.kind === "domain" || parsed.data.kind === "hostname") {
    const host = normalizeHost(parsed.data.value);
    if (!host) {
      return NextResponse.json(
        { error: "Enter a valid public domain or hostname (e.g. example.com)" },
        { status: 400 }
      );
    }

    const [aRes, aaaaRes, mxRes, nsRes, txtRes, localHits, threatFoxRes, vtRes] =
      await Promise.all([
        dns.promises.resolve4(host).catch(() => [] as string[]),
        dns.promises.resolve6(host).catch(() => [] as string[]),
        dns.promises.resolveMx(host).catch(() => []),
        dns.promises.resolveNs(host).catch(() => [] as string[]),
        dns.promises.resolveTxt(host).catch(() => [] as string[][]),
        isDatabaseConfigured()
          ? getDb()
              .select()
              .from(iocs)
              .where(and(eq(iocs.isActive, true), eq(iocs.value, host)))
              .limit(10)
              .catch(() => [])
          : Promise.resolve([]),
        keys.abusech
          ? fetch("https://threatfox-api.abuse.ch/api/v1/", {
              method: "POST",
              headers: {
                "Auth-Key": keys.abusech,
                "Content-Type": "application/json",
              },
              body: JSON.stringify({ query: "search_ioc", search_term: host, exact_match: true }),
              signal: AbortSignal.timeout(6000),
            })
              .then(async (r) => (r.ok ? await r.json() : null))
              .catch(() => null)
          : Promise.resolve(null),
        keys.virustotal
          ? (async () => {
              const q = await getQuotaUsage("virustotal");
              if (q.remaining <= 0) return { error: "VirusTotal daily quota reached" };
              await incrementQuota("virustotal");
              const r = await fetch(
                `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(host)}`,
                {
                  headers: { "x-apikey": keys.virustotal! },
                  signal: AbortSignal.timeout(6000),
                }
              );
              if (!r.ok) return { error: `VirusTotal HTTP ${r.status}` };
              const json = (await r.json()) as { data?: { attributes?: Record<string, unknown> } };
              const attr = json.data?.attributes ?? {};
              return {
                stats: attr.last_analysis_stats ?? null,
                reputation: attr.reputation ?? 0,
                registrar: attr.registrar ?? null,
                categories: attr.categories ?? null,
              };
            })().catch(() => null)
          : Promise.resolve(null),
      ]);

    const psl = analyzeHostWithPsl(host);

    return NextResponse.json({
      ok: true,
      kind: parsed.data.kind,
      value: host,
      psl,
      dns: {
        a: aRes,
        aaaa: aaaaRes,
        mx: mxRes.map((m) => `${m.exchange} (prio ${m.priority})`),
        ns: nsRes,
        txt: txtRes.slice(0, 5).map((t) => t.join("")),
      },
      localHits,
      threatFox:
        threatFoxRes?.query_status === "ok" && Array.isArray(threatFoxRes.data)
          ? threatFoxRes.data.slice(0, 5)
          : [],
      virusTotal: vtRes,
    });
  }

  // Hash lookup (MD5, SHA1, SHA256)
  const parsedHash = normalizeHash(parsed.data.value);
  if (!parsedHash) {
    return NextResponse.json(
      { error: "Enter a valid MD5 (32), SHA1 (40), or SHA256 (64) hex hash" },
      { status: 400 }
    );
  }

  const [localHits, mbRes, vtRes] = await Promise.all([
    isDatabaseConfigured()
      ? getDb()
          .select()
          .from(iocs)
          .where(
            and(
              eq(iocs.isActive, true),
              or(
                eq(iocs.value, parsedHash.hash),
                sql`${iocs.metadata}->>'md5' = ${parsedHash.hash}`,
                sql`${iocs.metadata}->>'sha1' = ${parsedHash.hash}`,
                sql`${iocs.metadata}->>'sha256' = ${parsedHash.hash}`
              )
            )
          )
          .limit(10)
          .catch(() => [])
      : Promise.resolve([]),
    keys.abusech
      ? fetch("https://mb-api.abuse.ch/api/v1/", {
          method: "POST",
          headers: {
            "Auth-Key": keys.abusech,
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: `query=get_info&hash=${encodeURIComponent(parsedHash.hash)}`,
          signal: AbortSignal.timeout(7000),
        })
          .then(async (r) => (r.ok ? await r.json() : null))
          .catch(() => null)
      : Promise.resolve(null),
    keys.virustotal
      ? (async () => {
          const q = await getQuotaUsage("virustotal");
          if (q.remaining <= 0) return { error: "VirusTotal daily quota reached" };
          await incrementQuota("virustotal");
          const r = await fetch(
            `https://www.virustotal.com/api/v3/files/${encodeURIComponent(parsedHash.hash)}`,
            {
              headers: { "x-apikey": keys.virustotal! },
              signal: AbortSignal.timeout(7000),
            }
          );
          if (!r.ok) return { error: `VirusTotal HTTP ${r.status}` };
          const json = (await r.json()) as { data?: { attributes?: Record<string, unknown> } };
          const attr = json.data?.attributes ?? {};
          return {
            stats: attr.last_analysis_stats ?? null,
            meaningfulName: attr.meaningful_name ?? null,
            typeDescription: attr.type_description ?? null,
            size: attr.size ?? null,
            md5: attr.md5 ?? null,
            sha1: attr.sha1 ?? null,
            sha256: attr.sha256 ?? null,
          };
        })().catch(() => null)
      : Promise.resolve(null),
  ]);

  return NextResponse.json({
    ok: true,
    kind: "hashes",
    hashType: parsedHash.type,
    value: parsedHash.hash,
    localHits,
    malwareBazaar:
      mbRes?.query_status === "ok" && Array.isArray(mbRes.data) ? mbRes.data[0] ?? null : null,
    virusTotal: vtRes,
  });
}
