import { NextResponse } from "next/server";
import { and, desc, eq, gte, ilike, or, sql } from "drizzle-orm";
import { z } from "zod";
import { getDb, iocs, isDatabaseConfigured } from "@/db";
import { requireApiSession } from "@/lib/security/auth-helpers";
import { isValidCidr, validateAndClassifyIp } from "@/lib/security/ip-guard";

const ManualIocSchema = z.object({
  iocType: z.enum(["ip", "cidr", "domain", "url", "sha256", "md5"]),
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
    return NextResponse.json({ items: [], total: 0, dbConfigured: false });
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
  if (type && type !== "all") {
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

  const [items, countRows] = await Promise.all([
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
  ]);

  return NextResponse.json({
    items,
    total: countRows[0]?.count ?? 0,
    page,
    pageSize: limit,
    dbConfigured: true,
  });
}

export async function POST(request: Request) {
  const session = await requireApiSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ error: "Database not configured" }, { status: 503 });
  }

  const body = await request.json();
  const parsed = ManualIocSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid IOC", issues: parsed.error.issues }, { status: 400 });
  }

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
  } else if (parsed.data.iocType === "domain" || parsed.data.iocType === "sha256" || parsed.data.iocType === "md5") {
    normalizedValue = normalizedValue.toLowerCase();
  }

  const db = getDb();
  const [inserted] = await db
    .insert(iocs)
    .values({
      iocType: parsed.data.iocType,
      value: normalizedValue,
      ipNet,
      source: "manual",
      threatType: parsed.data.threatType,
      malwareFamily: parsed.data.malwareFamily ?? null,
      confidence: parsed.data.confidence,
      tags: parsed.data.tags,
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
