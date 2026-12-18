import "server-only";
import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { getUserProfile, isConfiguredAdminEmail } from "@/lib/storage/user-store";

function safeCompareToken(provided: string | null | undefined, expected: string | undefined): boolean {
  if (!provided || !expected) return false;
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export async function requireApiSession(): Promise<
  | { ok: true; userId: string; actor: string; email: string; role: string; isGuest: boolean }
  | { ok: false; response: NextResponse }
> {
  const session = await auth();
  const userId = session?.user?.id;
  if (!session?.user || !userId) {
    return {
      ok: false,
      response: NextResponse.json({ error: "Unauthorized" }, { status: 401 }),
    };
  }
  const role =
    (session.user as { role?: string }).role ||
    (userId === "guest-demo" ? "guest" : "analyst");
  return {
    ok: true,
    userId,
    actor: session.user.name || session.user.email || "operator",
    email: session.user.email || "",
    role,
    isGuest: role === "guest" || userId === "guest-demo",
  };
}

export async function requireNonGuestSession() {
  const session = await requireApiSession();
  if (!session.ok) return session;
  if (session.isGuest) {
    return {
      ok: false as const,
      response: NextResponse.json(
        {
          error:
            "Guest demo is read-only. Create a free account to save changes, keys, or syncs.",
        },
        { status: 403 }
      ),
    };
  }
  return session;
}

export async function requireAdminSession() {
  const session = await requireNonGuestSession();
  if (!session.ok) return session;

  // Always check fresh DB role + configured admin emails so demotions/promotions take effect immediately
  let effectiveRole = session.role;
  const profile = await getUserProfile(session.userId).catch(() => null);
  if (profile) {
    effectiveRole = profile.role;
  }
  if (effectiveRole !== "admin" && isConfiguredAdminEmail(profile?.email || session.email)) {
    effectiveRole = "admin";
  }

  if (effectiveRole !== "admin") {
    return {
      ok: false as const,
      response: NextResponse.json(
        { error: "Administrator privileges required" },
        { status: 403 }
      ),
    };
  }

  return {
    ...session,
    email: profile?.email || session.email,
    role: "admin" as const,
  };
}

export function verifyCronBearer(request: Request): boolean {
  const secret = process.env.CRON_SECRET?.trim();
  if (!secret) return false;
  const authHeader = request.headers.get("authorization");
  if (!authHeader?.startsWith("Bearer ")) return false;
  const token = authHeader.slice(7).trim();
  return safeCompareToken(token, secret);
}

export function verifyFeedExportToken(request: Request): boolean {
  const expected = process.env.FEED_EXPORT_TOKEN?.trim();
  if (!expected) return false;
  const authHeader = request.headers.get("authorization");
  const headerKey = request.headers.get("x-api-key");
  const bearer = authHeader?.startsWith("Bearer ") ? authHeader.slice(7).trim() : null;
  return safeCompareToken(bearer || headerKey?.trim(), expected);
}
