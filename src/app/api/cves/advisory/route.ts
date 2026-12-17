import { NextResponse } from "next/server";
import { requireApiSession } from "@/lib/security/auth-helpers";
import { getCveAdvisoryById } from "@/lib/advisory/cve-advisory";

export async function GET(request: Request) {
  const session = await requireApiSession();
  if (!session.ok) return session.response;

  const url = new URL(request.url);
  const cveId = url.searchParams.get("cveId") || "";
  if (!cveId) {
    return NextResponse.json({ error: "Missing cveId query parameter" }, { status: 400 });
  }

  const advisory = await getCveAdvisoryById(cveId);
  if (!advisory) {
    return NextResponse.json({ error: `CVE advisory not found for ${cveId}` }, { status: 404 });
  }

  return NextResponse.json({ ok: true, advisory });
}
