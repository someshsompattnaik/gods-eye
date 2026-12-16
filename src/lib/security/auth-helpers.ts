import "server-only";
import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { auth } from "@/auth";

function safeCompareToken(provided: string | null | undefined, expected: string | undefined): boolean {
  if (!provided || !expected) return false;
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export async function requireApiSession(): Promise<
  | { ok: true; userId: string; actor: string; email: string }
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
  return {
    ok: true,
    userId,
    actor: session.user.name || session.user.email || "operator",
    email: session.user.email || "",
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
