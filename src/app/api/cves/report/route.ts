import { NextResponse } from "next/server";
import { requireApiSession } from "@/lib/security/auth-helpers";
import { getCveAdvisoryById } from "@/lib/advisory/cve-advisory";
import { buildCveAdvisoryPdfBuffer } from "@/lib/export/pdf";
import { buildCveAdvisoryDocxBuffer } from "@/lib/export/word";

export async function GET(request: Request) {
  const session = await requireApiSession();
  if (!session.ok) return session.response;

  const url = new URL(request.url);
  const cveId = url.searchParams.get("cveId") || "";
  const format = (url.searchParams.get("format") || "pdf").toLowerCase();
  if (!cveId) {
    return NextResponse.json({ error: "Missing cveId query parameter" }, { status: 400 });
  }

  const advisory = await getCveAdvisoryById(cveId);
  if (!advisory) {
    return NextResponse.json({ error: `CVE advisory not found for ${cveId}` }, { status: 404 });
  }

  const safeName = advisory.cveId.replace(/[^A-Z0-9-]/gi, "");

  if (format === "docx") {
    const buffer = await buildCveAdvisoryDocxBuffer(advisory);
    return new NextResponse(new Uint8Array(buffer), {
      headers: {
        "Content-Type":
          "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "Content-Disposition": `attachment; filename="${safeName}-advisory-report.docx"`,
      },
    });
  }

  const pdfBuffer = await buildCveAdvisoryPdfBuffer(advisory);
  return new NextResponse(new Uint8Array(pdfBuffer), {
    headers: {
      "Content-Type": "application/pdf",
      "Content-Disposition": `attachment; filename="${safeName}-advisory-report.pdf"`,
    },
  });
}
