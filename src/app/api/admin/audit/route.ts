import { NextResponse } from "next/server";
import { and, desc, eq, ilike, or } from "drizzle-orm";
import { auditLogs, getDb, isDatabaseConfigured } from "@/db";
import { requireAdminSession } from "@/lib/security/auth-helpers";

export async function GET(request: Request) {
  const session = await requireAdminSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ ok: true, items: [], actions: [] });
  }

  const url = new URL(request.url);
  const q = url.searchParams.get("q")?.trim() || "";
  const action = url.searchParams.get("action")?.trim() || "all";
  const limit = Math.min(200, Math.max(10, Number(url.searchParams.get("limit") || 60)));

  const db = getDb();
  const conditions = [];
  if (action && action !== "all") {
    conditions.push(eq(auditLogs.action, action));
  }
  if (q) {
    const like = `%${q}%`;
    conditions.push(
      or(
        ilike(auditLogs.actor, like),
        ilike(auditLogs.action, like),
        ilike(auditLogs.target, like)
      )
    );
  }

  const [items, actionRows] = await Promise.all([
    db
      .select()
      .from(auditLogs)
      .where(conditions.length > 0 ? and(...conditions) : undefined)
      .orderBy(desc(auditLogs.createdAt))
      .limit(limit),
    db
      .selectDistinct({ action: auditLogs.action })
      .from(auditLogs)
      .orderBy(auditLogs.action),
  ]);

  return NextResponse.json({
    ok: true,
    items: items.map((row) => ({
      ...row,
      createdAt: row.createdAt.toISOString(),
    })),
    actions: actionRows.map((r) => r.action),
  });
}
