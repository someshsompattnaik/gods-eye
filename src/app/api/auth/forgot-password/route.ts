import { NextResponse } from "next/server";
import { z } from "zod";
import { createPasswordResetToken, resolveUserProviderKey } from "@/lib/storage/user-store";
import { sendPasswordResetEmail } from "@/lib/notify/alerts";

const ForgotSchema = z.object({
  email: z.string().trim().email("Enter a valid email address"),
});

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const parsed = ForgotSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: parsed.error.issues[0]?.message || "Invalid email" },
        { status: 400 }
      );
    }

    const created = await createPasswordResetToken(parsed.data.email);
    if (!created) {
      // Do not reveal account existence
      return NextResponse.json({
        ok: true,
        message: "If an account exists for that email, a reset link has been sent.",
      });
    }

    const origin = new URL(request.url).origin;
    const resetUrl = `${origin}/reset-password?token=${encodeURIComponent(created.rawToken)}`;
    const userResendKey = await resolveUserProviderKey(created.user.id, "resend");
    const emailRes = await sendPasswordResetEmail({
      to: created.user.email,
      name: created.user.name,
      resetUrl,
      resendApiKey: userResendKey,
    });

    const isMissingKey = emailRes.reason?.includes("not configured");
    return NextResponse.json({
      ok: true,
      emailSent: emailRes.sent,
      message: emailRes.sent
        ? "Password reset link sent to your email."
        : isMissingKey
        ? "Reset link generated (Resend email key is not configured yet)."
        : `Reset link generated, but Resend could not send email: ${emailRes.reason || "Unknown error"}`,
      ...(process.env.NODE_ENV !== "production" && !emailRes.sent
        ? { devResetUrl: resetUrl }
        : {}),
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to initiate password reset" },
      { status: 500 }
    );
  }
}
