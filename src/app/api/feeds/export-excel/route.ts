import { NextResponse } from "next/server";
import { and, desc, eq, inArray } from "drizzle-orm";
import { getDb, iocs, isDatabaseConfigured } from "@/db";
import { requireApiSession, verifyFeedExportToken } from "@/lib/security/auth-helpers";
import { analyzeHostWithPsl } from "@/lib/security/ip-guard";
import { buildIocsExcelBuffer, type ExcelSection } from "@/lib/export/excel";

export async function GET(request: Request) {
  const hasToken = verifyFeedExportToken(request);
  if (!hasToken) {
    const session = await requireApiSession();
    if (!session.ok) return session.response;
  }

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ error: "Database not configured" }, { status: 503 });
  }

  const url = new URL(request.url);
  const rawSection = (url.searchParams.get("section") || "all").toLowerCase();
  const section: ExcelSection =
    rawSection === "ipv4" ||
    rawSection === "domain" ||
    rawSection === "hostname" ||
    rawSection === "hashes"
      ? rawSection
      : "all";
  const limit = Math.min(2000, Math.max(1, Number.parseInt(url.searchParams.get("limit") || "500", 10) || 500));
  const defang = url.searchParams.get("defang") !== "false";

  const db = getDb();

  const selectCols = {
    iocType: iocs.iocType,
    value: iocs.value,
    source: iocs.source,
    threatType: iocs.threatType,
    malwareFamily: iocs.malwareFamily,
    referenceUrl: iocs.referenceUrl,
    metadata: iocs.metadata,
  };

  const [ipv4Rows, domainRows, hostnameRows, hashRows] = await Promise.all([
    section === "all" || section === "ipv4"
      ? db
          .select(selectCols)
          .from(iocs)
          .where(and(eq(iocs.isActive, true), eq(iocs.iocType, "ip")))
          .orderBy(desc(iocs.confidence), desc(iocs.firstSeen))
          .limit(limit)
      : Promise.resolve([]),
    section === "all" || section === "domain"
      ? db
          .select(selectCols)
          .from(iocs)
          .where(and(eq(iocs.isActive, true), eq(iocs.iocType, "domain")))
          .orderBy(desc(iocs.confidence), desc(iocs.firstSeen))
          .limit(Math.min(2000, limit * 2))
      : Promise.resolve([]),
    section === "all" || section === "hostname"
      ? db
          .select(selectCols)
          .from(iocs)
          .where(and(eq(iocs.isActive, true), eq(iocs.iocType, "hostname")))
          .orderBy(desc(iocs.confidence), desc(iocs.firstSeen))
          .limit(limit)
      : Promise.resolve([]),
    section === "all" || section === "hashes"
      ? db
          .select(selectCols)
          .from(iocs)
          .where(
            and(
              eq(iocs.isActive, true),
              inArray(iocs.iocType, ["sha256", "sha1", "md5"])
            )
          )
          .orderBy(desc(iocs.confidence), desc(iocs.firstSeen))
          .limit(limit)
      : Promise.resolve([]),
  ]);

  // Prevent shared-hosting platforms (e.g. weebly.com, pages.dev) or misclassified
  // subdomains from appearing in the root-domain export sheet.
  const safeDomainRows = domainRows
    .filter((r) => analyzeHostWithPsl(r.value).safeForDomainBlocklist)
    .slice(0, limit);

  const buffer = await buildIocsExcelBuffer({
    section,
    defang,
    ipv4Rows,
    domainRows: safeDomainRows,
    hostnameRows,
    hashRows,
  });

  const filename =
    section === "all"
      ? `gods-eye-iocs-${limit}-all-sections.xlsx`
      : `gods-eye-iocs-${section}-${limit}.xlsx`;

  return new NextResponse(new Uint8Array(buffer), {
    headers: {
      "Content-Type":
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      "Content-Disposition": `attachment; filename="${filename}"`,
    },
  });
}
