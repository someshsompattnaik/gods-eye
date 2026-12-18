import { NextResponse } from "next/server";
import { z } from "zod";
import { requireApiSession, requireNonGuestSession } from "@/lib/security/auth-helpers";
import { validateRegistrableEmail } from "@/lib/security/email-guard";
import { isReservedPrivilegeJobTitle } from "@/lib/constants/job-roles";
import {
  changeUserPassword,
  getUserProfile,
  isConfiguredAdminEmail,
  listUserApiKeySummaries,
  updateUserProfile,
} from "@/lib/storage/user-store";

const PatchAccountSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("update_profile"),
    name: z.string().trim().min(2).max(80),
    email: z.string().trim().email().max(160),
    contact: z.string().trim().max(80).optional().nullable(),
    jobTitle: z.string().trim().max(120).optional().nullable(),
  }),
  z.object({
    action: z.literal("change_password"),
    currentPassword: z.string().min(1),
    newPassword: z.string().min(8).max(128),
  }),
]);

export async function GET() {
  const session = await requireApiSession();
  if (!session.ok) return session.response;

  if (session.isGuest) {
    return NextResponse.json({
      ok: true,
      isGuest: true,
      profile: {
        id: "guest-demo",
        name: session.actor,
        email: session.email,
        contact: null,
        role: "guest",
        createdAt: new Date().toISOString(),
      },
      keys: [],
    });
  }

  const [profile, keys] = await Promise.all([
    getUserProfile(session.userId),
    listUserApiKeySummaries(session.userId, { includeEnvFallback: false }),
  ]);

  if (!profile) {
    return NextResponse.json({ error: "Account not found" }, { status: 404 });
  }

  const effectiveProfile = isConfiguredAdminEmail(profile.email)
    ? { ...profile, role: "admin" }
    : profile;

  return NextResponse.json({
    ok: true,
    profile: effectiveProfile,
    keys: keys.filter((k) => k.provider !== "resend"),
  });
}

export async function PATCH(request: Request) {
  const session = await requireNonGuestSession();
  if (!session.ok) return session.response;

  try {
    const body = await request.json();
    const parsed = PatchAccountSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: parsed.error.issues[0]?.message || "Invalid account update" },
        { status: 400 }
      );
    }

    if (parsed.data.action === "update_profile") {
      if (parsed.data.jobTitle && isReservedPrivilegeJobTitle(parsed.data.jobTitle)) {
        return NextResponse.json(
          { error: "Restricted privilege terms like Admin cannot be used as a job role." },
          { status: 400 }
        );
      }

      const emailCheck = await validateRegistrableEmail(parsed.data.email);
      if (!emailCheck.valid) {
        return NextResponse.json(
          { error: emailCheck.reason || "Email domain cannot receive mail" },
          { status: 400 }
        );
      }

      const updated = await updateUserProfile(session.userId, {
        name: parsed.data.name,
        email: emailCheck.normalized,
        contact: parsed.data.contact,
        jobTitle: parsed.data.jobTitle,
      });
      return NextResponse.json({ ok: true, profile: updated });
    }

    await changeUserPassword(
      session.userId,
      parsed.data.currentPassword,
      parsed.data.newPassword
    );
    return NextResponse.json({ ok: true });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to update account" },
      { status: 400 }
    );
  }
}
