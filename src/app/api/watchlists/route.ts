import { NextResponse } from "next/server";
import { and, desc, eq } from "drizzle-orm";
import { z } from "zod";
import { getDb, watchlists, cveAlerts, cves, isDatabaseConfigured } from "@/db";
import { requireApiSession, requireNonGuestSession } from "@/lib/security/auth-helpers";

const CreateWatchlistSchema = z.object({
  name: z.string().min(2).max(100),
  matchType: z.enum(["vendor", "product", "cpe", "keyword"]),
  pattern: z.string().min(2).max(150),
  minCvss: z.number().min(0).max(10).default(7.0),
  kevOnly: z.boolean().default(false),
  notifyEmail: z.boolean().default(true),
});

const ToggleWatchlistSchema = z.object({
  id: z.string().uuid(),
  enabled: z.boolean().optional(),
  alertId: z.string().uuid().optional(),
  alertStatus: z.enum(["new", "triaged", "acknowledged", "false_positive"]).optional(),
});

export async function GET() {
  const session = await requireApiSession();
  if (!session.ok) return session.response;

  if (session.isGuest) {
    return NextResponse.json({ rules: [], alerts: [], isGuest: true, dbConfigured: isDatabaseConfigured() });
  }

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ rules: [], alerts: [], dbConfigured: false });
  }

  const db = getDb();
  const [rules, alerts] = await Promise.all([
    db
      .select()
      .from(watchlists)
      .where(eq(watchlists.userId, session.userId))
      .orderBy(desc(watchlists.createdAt)),
    db
      .select({
        id: cveAlerts.id,
        cveId: cveAlerts.cveId,
        watchlistId: cveAlerts.watchlistId,
        status: cveAlerts.status,
        createdAt: cveAlerts.createdAt,
        severity: cves.severity,
        priorityScore: cves.priorityScore,
        isKev: cves.isKev,
        description: cves.description,
      })
      .from(cveAlerts)
      .innerJoin(watchlists, eq(cveAlerts.watchlistId, watchlists.id))
      .innerJoin(cves, eq(cveAlerts.cveId, cves.cveId))
      .where(eq(watchlists.userId, session.userId))
      .orderBy(desc(cveAlerts.createdAt))
      .limit(50),
  ]);

  return NextResponse.json({ rules, alerts, dbConfigured: true });
}

export async function POST(request: Request) {
  const session = await requireNonGuestSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ error: "Database not configured" }, { status: 503 });
  }

  const body = await request.json();
  const parsed = CreateWatchlistSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid rule", issues: parsed.error.issues }, { status: 400 });
  }

  const db = getDb();
  const [created] = await db
    .insert(watchlists)
    .values({ ...parsed.data, userId: session.userId })
    .returning();
  return NextResponse.json({ ok: true, rule: created }, { status: 201 });
}

export async function PATCH(request: Request) {
  const session = await requireNonGuestSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ error: "Database not configured" }, { status: 503 });
  }

  const body = await request.json();
  const parsed = ToggleWatchlistSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }

  const db = getDb();
  if (parsed.data.alertId && parsed.data.alertStatus) {
    const [ownedAlert] = await db
      .select({ id: cveAlerts.id })
      .from(cveAlerts)
      .innerJoin(watchlists, eq(cveAlerts.watchlistId, watchlists.id))
      .where(
        and(
          eq(cveAlerts.id, parsed.data.alertId),
          eq(watchlists.userId, session.userId)
        )
      )
      .limit(1);

    if (!ownedAlert) {
      return NextResponse.json({ error: "Alert not found" }, { status: 404 });
    }

    await db
      .update(cveAlerts)
      .set({ status: parsed.data.alertStatus })
      .where(eq(cveAlerts.id, ownedAlert.id));
    return NextResponse.json({ ok: true });
  }

  if (parsed.data.enabled !== undefined) {
    const [updated] = await db
      .update(watchlists)
      .set({ enabled: parsed.data.enabled })
      .where(and(eq(watchlists.id, parsed.data.id), eq(watchlists.userId, session.userId)))
      .returning();
    if (!updated) {
      return NextResponse.json({ error: "Watchlist rule not found" }, { status: 404 });
    }
    return NextResponse.json({ ok: true, rule: updated });
  }

  return NextResponse.json({ error: "No update field provided" }, { status: 400 });
}

export async function DELETE(request: Request) {
  const session = await requireNonGuestSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ error: "Database not configured" }, { status: 503 });
  }

  const url = new URL(request.url);
  const id = url.searchParams.get("id");
  if (!id) {
    return NextResponse.json({ error: "Missing id" }, { status: 400 });
  }

  const db = getDb();
  await db
    .delete(watchlists)
    .where(and(eq(watchlists.id, id), eq(watchlists.userId, session.userId)));
  return NextResponse.json({ ok: true });
}
