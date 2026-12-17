import { NextResponse } from "next/server";
import { and, desc, eq, gte } from "drizzle-orm";
import { getDb, iocs, isDatabaseConfigured } from "@/db";
import { requireApiSession, verifyFeedExportToken } from "@/lib/security/auth-helpers";
import { analyzeHostWithPsl } from "@/lib/security/ip-guard";

export async function GET(request: Request) {
  // Allow either machine-to-machine FEED_EXPORT_TOKEN or authenticated analyst session
  const hasToken = verifyFeedExportToken(request);
  if (!hasToken) {
    const session = await requireApiSession();
    if (!session.ok) return session.response;
  }

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ error: "Database not configured" }, { status: 503 });
  }

  const url = new URL(request.url);
  const type = url.searchParams.get("type") || "ip";
  const format = url.searchParams.get("format") || "txt";
  const minConfidence = Number.parseInt(url.searchParams.get("minConfidence") || "70", 10) || 70;

  const db = getDb();
  const rawRows = await db
    .select({
      iocType: iocs.iocType,
      value: iocs.value,
      source: iocs.source,
      threatType: iocs.threatType,
      malwareFamily: iocs.malwareFamily,
      confidence: iocs.confidence,
      firstSeen: iocs.firstSeen,
    })
    .from(iocs)
    .where(
      and(
        eq(iocs.isActive, true),
        gte(iocs.confidence, minConfidence),
        type === "all" ? undefined : eq(iocs.iocType, type)
      )
    )
    .orderBy(desc(iocs.confidence), desc(iocs.firstSeen))
    .limit(5000);

  const rows = rawRows.filter(
    (r) => r.iocType !== "domain" || analyzeHostWithPsl(r.value).safeForDomainBlocklist
  );

  if (format === "json") {
    return NextResponse.json({
      generatedAt: new Date().toISOString(),
      count: rows.length,
      items: rows,
    });
  }

  if (format === "csv") {
    const header = "ioc_type,value,source,threat_type,malware_family,confidence,first_seen";
    const lines = rows.map((r) =>
      [
        r.iocType,
        JSON.stringify(r.value),
        r.source,
        r.threatType,
        JSON.stringify(r.malwareFamily ?? ""),
        r.confidence,
        r.firstSeen.toISOString(),
      ].join(",")
    );
    return new NextResponse([header, ...lines].join("\n"), {
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="gods-eye-${type}-blocklist.csv"`,
      },
    });
  }

  // Default plain text blocklist (Suricata / Pi-hole / firewall compatible)
  const header = `# GOD'S Eye Blocklist (${type}, confidence >= ${minConfidence}, generated ${new Date().toISOString()})`;
  const body = [header, ...Array.from(new Set(rows.map((r) => r.value)))].join("\n");
  return new NextResponse(body, {
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Content-Disposition": `attachment; filename="gods-eye-${type}-blocklist.txt"`,
    },
  });
}
