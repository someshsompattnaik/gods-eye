import { NextResponse } from "next/server";
import { and, desc, eq, gte, ilike, or, sql } from "drizzle-orm";
import { z } from "zod";
import { getDb, cves, auditLogs, isDatabaseConfigured } from "@/db";
import { requireApiSession, requireNonGuestSession } from "@/lib/security/auth-helpers";

const PatchCveSchema = z.object({
  cveId: z.string().regex(/^CVE-\d{4}-\d{4,}$/i),
  triageStatus: z.enum(["new", "investigating", "acknowledged", "false_positive"]),
  triageNotes: z.string().max(2000).optional(),
});

export async function GET(request: Request) {
  const session = await requireApiSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ items: [], total: 0, dbConfigured: false });
  }

  const url = new URL(request.url);
  const q = url.searchParams.get("q")?.trim() || "";
  const severity = url.searchParams.get("severity")?.trim().toUpperCase() || "";
  const kevOnly = url.searchParams.get("kevOnly") === "true";
  const minEpss = Number.parseFloat(url.searchParams.get("minEpss") || "0");
  const status = url.searchParams.get("status")?.trim() || "";
  const sort = url.searchParams.get("sort") || "priority";
  const page = Math.max(1, Number.parseInt(url.searchParams.get("page") || "1", 10) || 1);
  const limit = 25;
  const offset = (page - 1) * limit;

  const conditions = [];
  if (q) {
    const likePattern = `%${q}%`;
    conditions.push(
      or(
        ilike(cves.cveId, likePattern),
        ilike(cves.description, likePattern),
        sql`${cves.vendors}::text ILIKE ${likePattern}`,
        sql`${cves.products}::text ILIKE ${likePattern}`
      )
    );
  }
  if (severity && severity !== "ALL") {
    conditions.push(eq(cves.severity, severity));
  }
  if (kevOnly) {
    conditions.push(eq(cves.isKev, true));
  }
  if (!Number.isNaN(minEpss) && minEpss > 0) {
    conditions.push(gte(cves.epssScore, minEpss));
  }
  if (status && status !== "all") {
    conditions.push(eq(cves.triageStatus, status));
  }

  const whereClause = conditions.length > 0 ? and(...conditions) : undefined;
  const db = getDb();

  const orderBy =
    sort === "published"
      ? desc(cves.publishedAt)
      : sort === "cvss"
      ? desc(sql`COALESCE(${cves.cvssV4Score}, ${cves.cvssV3Score}, 0)`)
      : desc(cves.priorityScore);

  const [items, countRows] = await Promise.all([
    db
      .select()
      .from(cves)
      .where(whereClause)
      .orderBy(orderBy, desc(cves.publishedAt))
      .limit(limit)
      .offset(offset),
    db
      .select({ count: sql<number>`count(*)::int` })
      .from(cves)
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

export async function PATCH(request: Request) {
  const session = await requireNonGuestSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ error: "Database not configured" }, { status: 503 });
  }

  const body = await request.json();
  const parsed = PatchCveSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid payload", issues: parsed.error.issues },
      { status: 400 }
    );
  }

  const db = getDb();
  const [updated] = await db
    .update(cves)
    .set({
      triageStatus: parsed.data.triageStatus,
      triageNotes: parsed.data.triageNotes ?? null,
      updatedAt: new Date(),
    })
    .where(eq(cves.cveId, parsed.data.cveId.toUpperCase()))
    .returning();

  if (!updated) {
    return NextResponse.json({ error: "CVE not found" }, { status: 404 });
  }

  await db
    .insert(auditLogs)
    .values({
      userId: session.userId,
      actor: session.actor,
      action: "cve_triage_update",
      target: updated.cveId,
      details: { status: parsed.data.triageStatus },
    })
    .catch(() => {});

  return NextResponse.json({ ok: true, item: updated });
}
