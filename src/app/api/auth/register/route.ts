import { NextResponse } from "next/server";
import { z } from "zod";
import { createUserAccount } from "@/lib/storage/user-store";
import { isReservedPrivilegeJobTitle } from "@/lib/constants/job-roles";
import { sendNewUserAdminNotification, sendWelcomeEmail } from "@/lib/notify/alerts";
import { verifySignupToken } from "@/lib/security/crypto";

const CompleteRegisterSchema = z.object({
  token: z.string().trim().min(10, "Verification token is required"),
  name: z.string().trim().min(2, "Name must be at least 2 characters").max(80),
  contact: z.string().trim().max(80).optional(),
  jobTitle: z.string().trim().max(120).optional(),
  password: z.string().min(8, "Password must be at least 8 characters").max(128),
});

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const parsed = CompleteRegisterSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: parsed.error.issues[0]?.message || "Invalid registration details" },
        { status: 400 }
      );
    }

    const tokenCheck = verifySignupToken(parsed.data.token);
    if (!tokenCheck.valid) {
      return NextResponse.json(
        { error: tokenCheck.reason },
        { status: 400 }
      );
    }

    if (parsed.data.jobTitle && isReservedPrivilegeJobTitle(parsed.data.jobTitle)) {
      return NextResponse.json(
        { error: "Restricted privilege terms like Admin cannot be used as a job role." },
        { status: 400 }
      );
    }

    const user = await createUserAccount({
      name: parsed.data.name,
      email: tokenCheck.email,
      contact: parsed.data.contact,
      jobTitle: parsed.data.jobTitle,
      password: parsed.data.password,
    });
    const origin =
      process.env.NEXT_PUBLIC_APP_URL?.trim().replace(/\/+$/, "") ||
      new URL(request.url).origin;

    const [welcomeRes, adminRes] = await Promise.all([
      sendWelcomeEmail({
        to: user.email,
        name: user.name,
        appUrl: origin,
      }),
      sendNewUserAdminNotification({
        userName: user.name,
        userEmail: user.email,
        userContact: parsed.data.contact,
        jobTitle: user.jobTitle,
        role: user.role,
        appUrl: origin,
      }),
    ]);

    return NextResponse.json(
      {
        ok: true,
        user,
        welcomeEmailSent: welcomeRes.sent,
        welcomeEmailReason: welcomeRes.reason,
        adminAlertSent: adminRes.sent,
        adminAlertReason: adminRes.reason,
      },
      { status: 201 }
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : "Registration failed";
    const status = message.includes("already exists") ? 409 : 400;
    return NextResponse.json({ error: message }, { status });
  }
}
