import { NextResponse } from "next/server";
import { and, desc, eq, ilike, or } from "drizzle-orm";
import { z } from "zod";
import { auditLogs, getDb, iocs, isDatabaseConfigured } from "@/db";
import { requireAdminSession } from "@/lib/security/auth-helpers";

const PatchIocSchema = z.object({
  id: z.string().uuid(),
  isActive: z.boolean(),
});

export async function GET(request: Request) {
  const session = await requireAdminSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ ok: true, items: [] });
  }

  const url = new URL(request.url);
  const q = url.searchParams.get("q")?.trim() || "";
  const status = url.searchParams.get("status") || "all";
  const source = url.searchParams.get("source") || "all";
  const limit = Math.min(100, Math.max(10, Number(url.searchParams.get("limit") || 40)));

  const conditions = [];
  if (status === "active") conditions.push(eq(iocs.isActive, true));
  if (status === "inactive") conditions.push(eq(iocs.isActive, false));
  if (source !== "all") conditions.push(eq(iocs.source, source));
  if (q) {
    const like = `%${q}%`;
    conditions.push(
      or(
        ilike(iocs.value, like),
        ilike(iocs.malwareFamily, like),
        ilike(iocs.source, like)
      )
    );
  }

  const db = getDb();
  const rows = await db
    .select({
      id: iocs.id,
      iocType: iocs.iocType,
      value: iocs.value,
      source: iocs.source,
      threatType: iocs.threatType,
      malwareFamily: iocs.malwareFamily,
      confidence: iocs.confidence,
      isActive: iocs.isActive,
      updatedAt: iocs.updatedAt,
    })
    .from(iocs)
    .where(conditions.length > 0 ? and(...conditions) : undefined)
    .orderBy(desc(iocs.updatedAt))
    .limit(limit);

  return NextResponse.json({
    ok: true,
    items: rows.map((r) => ({
      ...r,
      updatedAt: r.updatedAt.toISOString(),
    })),
  });
}

export async function PATCH(request: Request) {
  const session = await requireAdminSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ error: "DATABASE_URL is not configured" }, { status: 503 });
  }

  try {
    const body = await request.json();
    const parsed = PatchIocSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json({ error: "Invalid IOC toggle payload" }, { status: 400 });
    }

    const db = getDb();
    const [updated] = await db
      .update(iocs)
      .set({ isActive: parsed.data.isActive, updatedAt: new Date() })
      .where(eq(iocs.id, parsed.data.id))
      .returning({
        id: iocs.id,
        value: iocs.value,
        isActive: iocs.isActive,
      });

    if (!updated) {
      return NextResponse.json({ error: "IOC not found" }, { status: 404 });
    }

    await db
      .insert(auditLogs)
      .values({
        userId: session.userId,
        actor: session.actor,
        action: "admin_ioc_toggle",
        target: updated.value,
        details: { id: updated.id, isActive: updated.isActive },
      })
      .catch(() => {});

    return NextResponse.json({ ok: true, item: updated });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to update IOC" },
      { status: 500 }
    );
  }
}

export async function DELETE(request: Request) {
  const session = await requireAdminSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ error: "DATABASE_URL is not configured" }, { status: 503 });
  }

  const url = new URL(request.url);
  const mode = url.searchParams.get("mode");
  const id = url.searchParams.get("id");
  const db = getDb();

  if (mode === "inactive") {
    const deleted = await db
      .delete(iocs)
      .where(eq(iocs.isActive, false))
      .returning({ id: iocs.id });
    await db
      .insert(auditLogs)
      .values({
        userId: session.userId,
        actor: session.actor,
        action: "admin_ioc_purge_inactive",
        target: "iocs",
        details: { deletedCount: deleted.length },
      })
      .catch(() => {});
    return NextResponse.json({ ok: true, deletedCount: deleted.length });
  }

  if (!id) {
    return NextResponse.json({ error: "IOC id or mode=inactive required" }, { status: 400 });
  }

  const [deleted] = await db
    .delete(iocs)
    .where(eq(iocs.id, id))
    .returning({ id: iocs.id, value: iocs.value });

  if (!deleted) {
    return NextResponse.json({ error: "IOC not found" }, { status: 404 });
  }

  await db
    .insert(auditLogs)
    .values({
      userId: session.userId,
      actor: session.actor,
      action: "admin_ioc_delete",
      target: deleted.value,
      details: { id: deleted.id },
    })
    .catch(() => {});

  return NextResponse.json({ ok: true, deleted });
}
