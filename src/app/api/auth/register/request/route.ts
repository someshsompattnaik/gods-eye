import { NextResponse } from "next/server";
import { z } from "zod";
import { sendSignupVerificationEmail } from "@/lib/notify/alerts";
import { createSignupToken } from "@/lib/security/crypto";
import { validateRegistrableEmail } from "@/lib/security/email-guard";
import { userExistsByEmail } from "@/lib/storage/user-store";

const RequestSchema = z.object({
  email: z.string().trim().email("Enter a valid email address").max(160),
});

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const parsed = RequestSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: parsed.error.issues[0]?.message || "Enter a valid email address." },
        { status: 400 }
      );
    }

    const emailCheck = await validateRegistrableEmail(parsed.data.email);
    if (!emailCheck.valid) {
      return NextResponse.json(
        { error: emailCheck.reason || "Email domain cannot receive mail." },
        { status: 400 }
      );
    }

    const alreadyExists = await userExistsByEmail(emailCheck.normalized);
    if (alreadyExists) {
      return NextResponse.json(
        { error: "An account with this email already exists. Please log in instead." },
        { status: 409 }
      );
    }

    const origin =
      process.env.NEXT_PUBLIC_APP_URL?.trim().replace(/\/+$/, "") ||
      new URL(request.url).origin;
    const token = createSignupToken(emailCheck.normalized, 30);
    const signupUrl = `${origin}/register/complete?token=${encodeURIComponent(token)}`;

    const emailRes = await sendSignupVerificationEmail({
      to: emailCheck.normalized,
      signupUrl,
    });

    if (!emailRes.sent) {
      if (process.env.NODE_ENV !== "production") {
        return NextResponse.json({
          ok: true,
          email: emailCheck.normalized,
          emailSent: false,
          reason: emailRes.reason,
          devSignupUrl: signupUrl,
        });
      }
      return NextResponse.json(
        {
          error:
            emailRes.reason ||
            "Could not deliver the verification email right now. Please try again later.",
        },
        { status: 503 }
      );
    }

    return NextResponse.json({
      ok: true,
      email: emailCheck.normalized,
      emailSent: true,
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to send signup verification link." },
      { status: 400 }
    );
  }
}
