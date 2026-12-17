import { NextResponse } from "next/server";
import { z } from "zod";
import { requireApiSession, requireNonGuestSession } from "@/lib/security/auth-helpers";
import {
  API_PROVIDERS,
  deleteUserApiKey,
  listUserApiKeySummaries,
  saveUserApiKey,
  type ApiProvider,
} from "@/lib/storage/user-store";

const SaveKeySchema = z.object({
  provider: z.enum(API_PROVIDERS),
  apiKey: z.string().trim().min(6, "API key is too short").max(512),
});

export async function GET() {
  const session = await requireApiSession();
  if (!session.ok) return session.response;

  if (session.isGuest) {
    return NextResponse.json({
      ok: true,
      isGuest: true,
      keys: API_PROVIDERS.map((provider) => ({
        provider,
        configured: false,
        source: "none" as const,
        hint: null,
        updatedAt: null,
      })),
    });
  }

  const keys = await listUserApiKeySummaries(session.userId);
  return NextResponse.json({ ok: true, keys });
}

export async function POST(request: Request) {
  const session = await requireNonGuestSession();
  if (!session.ok) return session.response;

  try {
    const body = await request.json();
    const parsed = SaveKeySchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: parsed.error.issues[0]?.message || "Invalid key payload" },
        { status: 400 }
      );
    }

    const summary = await saveUserApiKey(
      session.userId,
      parsed.data.provider,
      parsed.data.apiKey
    );
    return NextResponse.json({ ok: true, key: summary });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to save API key" },
      { status: 400 }
    );
  }
}

export async function DELETE(request: Request) {
  const session = await requireNonGuestSession();
  if (!session.ok) return session.response;

  const url = new URL(request.url);
  const provider = url.searchParams.get("provider") as ApiProvider | null;
  if (!provider || !API_PROVIDERS.includes(provider)) {
    return NextResponse.json({ error: "Invalid provider" }, { status: 400 });
  }

  await deleteUserApiKey(session.userId, provider);
  return NextResponse.json({ ok: true });
}
