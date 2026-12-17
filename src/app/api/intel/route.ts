import { NextResponse } from "next/server";
import { and, desc, eq, gte, ilike, inArray, or, sql } from "drizzle-orm";
import { z } from "zod";
import { getDb, iocs, isDatabaseConfigured } from "@/db";
import { requireApiSession, requireNonGuestSession } from "@/lib/security/auth-helpers";
import { analyzeHostWithPsl, isValidCidr, validateAndClassifyIp } from "@/lib/security/ip-guard";

const ManualIocSchema = z.object({
  iocType: z.enum(["ip", "cidr", "domain", "hostname", "url", "sha256", "sha1", "md5"]),
  value: z.string().min(2).max(500),
  threatType: z.string().min(2).max(80).default("manual_block"),
  malwareFamily: z.string().max(100).optional(),
  confidence: z.number().int().min(1).max(100).default(90),
  tags: z.array(z.string()).max(10).default([]),
});

export async function GET(request: Request) {
  const session = await requireApiSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({
      items: [],
      total: 0,
      sectionCounts: { ip: 0, domain: 0, hostname: 0, hashes: 0, url: 0, cidr: 0, totalActive: 0 },
      dbConfigured: false,
    });
  }

  const url = new URL(request.url);
  const q = url.searchParams.get("q")?.trim() || "";
  const type = url.searchParams.get("type")?.trim() || "";
  const source = url.searchParams.get("source")?.trim() || "";
  const minConf = Number.parseInt(url.searchParams.get("minConfidence") || "0", 10) || 0;
  const page = Math.max(1, Number.parseInt(url.searchParams.get("page") || "1", 10) || 1);
  const limit = 30;
  const offset = (page - 1) * limit;

  const conditions = [eq(iocs.isActive, true)];
  if (q) {
    const like = `%${q}%`;
    conditions.push(
      or(
        ilike(iocs.value, like),
        ilike(iocs.malwareFamily, like),
        sql`${iocs.tags}::text ILIKE ${like}`
      )!
    );
  }
  if (type === "hashes") {
    conditions.push(inArray(iocs.iocType, ["sha256", "sha1", "md5"]));
  } else if (type && type !== "all") {
    conditions.push(eq(iocs.iocType, type));
  }
  if (source && source !== "all") {
    conditions.push(eq(iocs.source, source));
  }
  if (minConf > 0) {
    conditions.push(gte(iocs.confidence, minConf));
  }

  const whereClause = and(...conditions);
  const db = getDb();

  const [items, countRows, groupedCounts] = await Promise.all([
    db
      .select()
      .from(iocs)
      .where(whereClause)
      .orderBy(desc(iocs.firstSeen))
      .limit(limit)
      .offset(offset),
    db
      .select({ count: sql<number>`count(*)::int` })
      .from(iocs)
      .where(whereClause),
    db
      .select({
        iocType: iocs.iocType,
        count: sql<number>`count(*)::int`,
      })
      .from(iocs)
      .where(eq(iocs.isActive, true))
      .groupBy(iocs.iocType),
  ]);

  const byType = Object.fromEntries(groupedCounts.map((r) => [r.iocType, r.count]));
  const totalActive = groupedCounts.reduce((sum, r) => sum + r.count, 0);
  const sectionCounts = {
    ip: byType.ip ?? 0,
    domain: byType.domain ?? 0,
    hostname: byType.hostname ?? 0,
    hashes: (byType.sha256 ?? 0) + (byType.sha1 ?? 0) + (byType.md5 ?? 0),
    url: byType.url ?? 0,
    cidr: byType.cidr ?? 0,
    totalActive,
  };

  return NextResponse.json({
    items,
    total: countRows[0]?.count ?? 0,
    sectionCounts,
    page,
    pageSize: limit,
    dbConfigured: true,
  });
}

export async function POST(request: Request) {
  const session = await requireNonGuestSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ error: "Database not configured" }, { status: 503 });
  }

  const body = await request.json();
  const parsed = ManualIocSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid IOC", issues: parsed.error.issues }, { status: 400 });
  }

  let normalizedType = parsed.data.iocType;
  let normalizedValue = parsed.data.value.trim();
  let ipNet: string | null = null;

  if (parsed.data.iocType === "ip") {
    const check = validateAndClassifyIp(normalizedValue);
    if (!check.valid) {
      return NextResponse.json({ error: check.reason || "Invalid IP" }, { status: 400 });
    }
    normalizedValue = check.normalized;
    ipNet = check.normalized;
  } else if (parsed.data.iocType === "cidr") {
    if (!isValidCidr(normalizedValue)) {
      return NextResponse.json({ error: "Invalid CIDR block" }, { status: 400 });
    }
    ipNet = normalizedValue;
  } else if (parsed.data.iocType === "domain" || parsed.data.iocType === "hostname") {
    const psl = analyzeHostWithPsl(normalizedValue);
    if (!psl.valid || !psl.classification) {
      return NextResponse.json({ error: "Enter a valid domain or hostname" }, { status: 400 });
    }
    if (psl.isSharedHostingRoot) {
      return NextResponse.json(
        { error: `${psl.host} is a shared-hosting platform root; block the specific subdomain/URL instead.` },
        { status: 400 }
      );
    }
    normalizedType = psl.classification;
    normalizedValue = psl.host;
  } else if (
    parsed.data.iocType === "sha256" ||
    parsed.data.iocType === "sha1" ||
    parsed.data.iocType === "md5"
  ) {
    normalizedValue = normalizedValue.toLowerCase();
  }

  const db = getDb();
  const [inserted] = await db
    .insert(iocs)
    .values({
      iocType: normalizedType,
      value: normalizedValue,
      ipNet,
      source: "manual",
      threatType: parsed.data.threatType,
      malwareFamily: parsed.data.malwareFamily ?? null,
      confidence: parsed.data.confidence,
      tags: parsed.data.tags,
      metadata: {
        description: parsed.data.malwareFamily || parsed.data.threatType,
        ...(normalizedType === "sha256" ? { sha256: normalizedValue } : {}),
        ...(normalizedType === "sha1" ? { sha1: normalizedValue } : {}),
        ...(normalizedType === "md5" ? { md5: normalizedValue } : {}),
      },
      firstSeen: new Date(),
      isActive: true,
      updatedAt: new Date(),
    })
    .onConflictDoUpdate({
      target: [iocs.iocType, iocs.value, iocs.source],
      set: {
        confidence: parsed.data.confidence,
        malwareFamily: parsed.data.malwareFamily ?? null,
        tags: parsed.data.tags,
        isActive: true,
        updatedAt: new Date(),
      },
    })
    .returning();

  return NextResponse.json({ ok: true, item: inserted }, { status: 201 });
}
