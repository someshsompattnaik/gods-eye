import { NextResponse } from "next/server";
import { desc, eq, sql } from "drizzle-orm";
import { z } from "zod";
import {
  auditLogs,
  getDb,
  ipEnrichments,
  isDatabaseConfigured,
  userApiKeys,
  users,
  watchlists,
} from "@/db";
import { sendPasswordResetEmail } from "@/lib/notify/alerts";
import { requireAdminSession } from "@/lib/security/auth-helpers";
import {
  createPasswordResetToken,
  isPrimaryAdminEmail,
  PRIMARY_ADMIN_EMAIL,
} from "@/lib/storage/user-store";

const PatchUserSchema = z.object({
  userId: z.string().uuid(),
  role: z.enum(["admin", "analyst"]),
});

const PostUserActionSchema = z.object({
  action: z.literal("send_reset"),
  userId: z.string().uuid(),
});

export async function GET() {
  const session = await requireAdminSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ ok: true, dbConfigured: false, users: [] });
  }

  const db = getDb();
  const [userRows, keyRows, watchlistCounts, triageCounts] = await Promise.all([
    db
      .select({
        id: users.id,
        name: users.name,
        email: users.email,
        contact: users.contact,
        jobTitle: users.jobTitle,
        role: users.role,
        createdAt: users.createdAt,
      })
      .from(users)
      .orderBy(desc(users.createdAt)),
    db
      .select({
        userId: userApiKeys.userId,
        provider: userApiKeys.provider,
        keyHint: userApiKeys.keyHint,
      })
      .from(userApiKeys),
    db
      .select({
        userId: watchlists.userId,
        count: sql<number>`count(*)::int`,
      })
      .from(watchlists)
      .groupBy(watchlists.userId),
    db
      .select({
        userId: ipEnrichments.userId,
        count: sql<number>`count(*)::int`,
      })
      .from(ipEnrichments)
      .groupBy(ipEnrichments.userId),
  ]);

  const keysByUser = new Map<string, Array<{ provider: string; hint: string }>>();
  for (const k of keyRows) {
    const list = keysByUser.get(k.userId) ?? [];
    list.push({ provider: k.provider, hint: k.keyHint });
    keysByUser.set(k.userId, list);
  }

  const watchByUser = new Map<string, number>();
  for (const w of watchlistCounts) {
    if (w.userId) watchByUser.set(w.userId, w.count);
  }

  const triageByUser = new Map<string, number>();
  for (const t of triageCounts) {
    if (t.userId) triageByUser.set(t.userId, t.count);
  }

  return NextResponse.json({
    ok: true,
    dbConfigured: true,
    currentUserId: session.userId,
    canManageAdminRoles: isPrimaryAdminEmail(session.email),
    primaryAdminEmail: PRIMARY_ADMIN_EMAIL,
    users: userRows.map((u) => ({
      id: u.id,
      name: u.name,
      email: u.email,
      contact: u.contact,
      jobTitle: u.jobTitle,
      role: u.role,
      createdAt: u.createdAt.toISOString(),
      apiKeys: keysByUser.get(u.id) ?? [],
      watchlistCount: watchByUser.get(u.id) ?? 0,
      triageCount: triageByUser.get(u.id) ?? 0,
    })),
  });
}

export async function PATCH(request: Request) {
  const session = await requireAdminSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ error: "DATABASE_URL is not configured" }, { status: 503 });
  }

  if (!isPrimaryAdminEmail(session.email)) {
    return NextResponse.json(
      { error: `Only ${PRIMARY_ADMIN_EMAIL} can assign or revoke admin roles.` },
      { status: 403 }
    );
  }

  try {
    const body = await request.json();
    const parsed = PatchUserSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json({ error: "Invalid user role update" }, { status: 400 });
    }

    if (parsed.data.userId === session.userId && parsed.data.role !== "admin") {
      return NextResponse.json(
        { error: "You cannot demote your own active admin account." },
        { status: 400 }
      );
    }

    const db = getDb();
    const [target] = await db
      .select({ id: users.id, email: users.email, role: users.role })
      .from(users)
      .where(eq(users.id, parsed.data.userId))
      .limit(1);

    if (!target) {
      return NextResponse.json({ error: "User not found" }, { status: 404 });
    }

    if (isPrimaryAdminEmail(target.email) && parsed.data.role !== "admin") {
      return NextResponse.json(
        { error: `Root admin privileges for ${PRIMARY_ADMIN_EMAIL} cannot be revoked.` },
        { status: 400 }
      );
    }

    const [updated] = await db
      .update(users)
      .set({ role: parsed.data.role })
      .where(eq(users.id, parsed.data.userId))
      .returning({
        id: users.id,
        email: users.email,
        role: users.role,
      });

    if (!updated) {
      return NextResponse.json({ error: "User not found" }, { status: 404 });
    }

    await db
      .insert(auditLogs)
      .values({
        userId: session.userId,
        actor: session.actor,
        action: "admin_role_change",
        target: updated.email,
        details: { targetUserId: updated.id, newRole: updated.role },
      })
      .catch(() => {});

    return NextResponse.json({ ok: true, user: updated });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to update role" },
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
  const userId = url.searchParams.get("userId");
  if (!userId) {
    return NextResponse.json({ error: "userId is required" }, { status: 400 });
  }

  if (userId === session.userId) {
    return NextResponse.json(
      { error: "You cannot delete your own active admin account." },
      { status: 400 }
    );
  }

  const db = getDb();
  const [target] = await db
    .select({ id: users.id, email: users.email, role: users.role })
    .from(users)
    .where(eq(users.id, userId))
    .limit(1);

  if (!target) {
    return NextResponse.json({ error: "User not found" }, { status: 404 });
  }

  if (isPrimaryAdminEmail(target.email)) {
    return NextResponse.json(
      { error: `Root admin account (${PRIMARY_ADMIN_EMAIL}) cannot be deleted.` },
      { status: 403 }
    );
  }

  if (target.role === "admin" && !isPrimaryAdminEmail(session.email)) {
    return NextResponse.json(
      { error: `Only ${PRIMARY_ADMIN_EMAIL} can delete admin accounts.` },
      { status: 403 }
    );
  }

  const [deleted] = await db
    .delete(users)
    .where(eq(users.id, userId))
    .returning({ id: users.id, email: users.email });

  if (!deleted) {
    return NextResponse.json({ error: "User not found" }, { status: 404 });
  }

  await db
    .insert(auditLogs)
    .values({
      userId: session.userId,
      actor: session.actor,
      action: "admin_user_delete",
      target: deleted.email,
      details: { deletedUserId: deleted.id },
    })
    .catch(() => {});

  return NextResponse.json({ ok: true, deleted });
}

export async function POST(request: Request) {
  const session = await requireAdminSession();
  if (!session.ok) return session.response;

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ error: "DATABASE_URL is not configured" }, { status: 503 });
  }

  try {
    const body = await request.json();
    const parsed = PostUserActionSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json({ error: "Invalid request payload" }, { status: 400 });
    }

    const db = getDb();
    const [targetUser] = await db
      .select({ id: users.id, email: users.email, name: users.name })
      .from(users)
      .where(eq(users.id, parsed.data.userId))
      .limit(1);

    if (!targetUser) {
      return NextResponse.json({ error: "User not found" }, { status: 404 });
    }

    const tokenRes = await createPasswordResetToken(targetUser.email);
    if (!tokenRes) {
      return NextResponse.json({ error: "Failed to generate reset token" }, { status: 500 });
    }

    const origin =
      process.env.NEXT_PUBLIC_APP_URL?.replace(/\/$/, "") || new URL(request.url).origin;
    const resetUrl = `${origin}/reset-password?token=${encodeURIComponent(tokenRes.rawToken)}`;

    const emailRes = await sendPasswordResetEmail({
      to: targetUser.email,
      name: targetUser.name,
      resetUrl,
    });

    await db
      .insert(auditLogs)
      .values({
        userId: session.userId,
        actor: session.actor,
        action: "admin_password_reset",
        target: targetUser.email,
        details: { sent: emailRes.sent },
      })
      .catch(() => {});

    return NextResponse.json({
      ok: true,
      sent: emailRes.sent,
      reason: emailRes.reason,
      resetUrl: emailRes.sent ? undefined : resetUrl,
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to send password reset" },
      { status: 500 }
    );
  }
}
