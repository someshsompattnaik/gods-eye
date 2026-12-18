import { NextResponse } from "next/server";
import { verifySignupToken } from "@/lib/security/crypto";
import { userExistsByEmail } from "@/lib/storage/user-store";

export async function GET(request: Request) {
  const token = new URL(request.url).searchParams.get("token") || "";
  const verified = verifySignupToken(token);
  if (!verified.valid) {
    return NextResponse.json(
      { valid: false, error: verified.reason },
      { status: 400 }
    );
  }

  const exists = await userExistsByEmail(verified.email);
  if (exists) {
    return NextResponse.json(
      {
        valid: false,
        error: "An account for this email has already been created. Please log in instead.",
      },
      { status: 409 }
    );
  }

  return NextResponse.json({ valid: true, email: verified.email });
}
