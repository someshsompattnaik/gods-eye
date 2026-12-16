import fs from "node:fs";
import path from "node:path";
import { NextResponse } from "next/server";
import { sql } from "drizzle-orm";
import {
  auditLogs,
  cveAlerts,
  cves,
  getDb,
  iocs,
  ipEnrichments,
  isDatabaseConfigured,
  passwordResetTokens,
  syncRuns,
  userApiKeys,
  users,
  watchlists,
} from "@/db";
import { requireApiSession } from "@/lib/security/auth-helpers";

export async function GET() {
  const session = await requireApiSession();
  if (!session.ok) return session.response;

  const dbConfigured = isDatabaseConfigured();
  const tableDescriptions: Array<{
    name: string;
    purpose: string;
    scope: string;
    rows: number | null;
  }> = [
    { name: "users", purpose: "User accounts (name, email, contact, scrypt password hash)", scope: "Per User", rows: null },
    { name: "user_api_keys", purpose: "AES-256-GCM encrypted API keys per user", scope: "Per User", rows: null },
    { name: "password_reset_tokens", purpose: "Expiring SHA-256 password reset tokens", scope: "Per User", rows: null },
    { name: "cves", purpose: "NVD 2.0 CVEs + CISA KEV + FIRST EPSS scores", scope: "Global", rows: null },
    { name: "watchlists", purpose: "Custom vendor/product/CPE monitoring rules", scope: "Per User", rows: null },
    { name: "cve_alerts", purpose: "Triggered watchlist CVE matches", scope: "Per User", rows: null },
    { name: "iocs", purpose: "Aggregated ThreatFox, URLhaus, Feodo & Spamhaus DROP IOCs", scope: "Global", rows: null },
    { name: "ip_enrichments", purpose: "Cached Tier-1 & Tier-2 IP triage reports", scope: "Per User", rows: null },
    { name: "sync_runs", purpose: "Incremental cron sync cursors & logs", scope: "System", rows: null },
    { name: "audit_logs", purpose: "User action history & triage audit trail", scope: "Per User", rows: null },
  ];

  if (!dbConfigured) {
    let devUsers = 0;
    let devKeys = 0;
    let devResets = 0;
    try {
      const devPath = path.join(process.cwd(), ".godseye-dev.json");
      if (fs.existsSync(devPath)) {
        const parsed = JSON.parse(fs.readFileSync(devPath, "utf8")) as {
          users?: unknown[];
          apiKeys?: unknown[];
          resetTokens?: unknown[];
        };
        devUsers = parsed.users?.length ?? 0;
        devKeys = parsed.apiKeys?.length ?? 0;
        devResets = parsed.resetTokens?.length ?? 0;
      }
    } catch {
      // ignore
    }

    tableDescriptions[0].rows = devUsers;
    tableDescriptions[1].rows = devKeys;
    tableDescriptions[2].rows = devResets;

    return NextResponse.json({
      ok: true,
      mode: "local_dev_fallback",
      connected: false,
      tables: tableDescriptions,
    });
  }

  try {
    const db = getDb();
    await db.execute(sql`SELECT 1`);
    const counts = await Promise.all([
      db.select({ c: sql<number>`count(*)::int` }).from(users),
      db.select({ c: sql<number>`count(*)::int` }).from(userApiKeys),
      db.select({ c: sql<number>`count(*)::int` }).from(passwordResetTokens),
      db.select({ c: sql<number>`count(*)::int` }).from(cves),
      db.select({ c: sql<number>`count(*)::int` }).from(watchlists),
      db.select({ c: sql<number>`count(*)::int` }).from(cveAlerts),
      db.select({ c: sql<number>`count(*)::int` }).from(iocs),
      db.select({ c: sql<number>`count(*)::int` }).from(ipEnrichments),
      db.select({ c: sql<number>`count(*)::int` }).from(syncRuns),
      db.select({ c: sql<number>`count(*)::int` }).from(auditLogs),
    ]);

    counts.forEach((res, idx) => {
      tableDescriptions[idx].rows = res[0]?.c ?? 0;
    });

    return NextResponse.json({
      ok: true,
      mode: "neon_postgres",
      connected: true,
      tables: tableDescriptions,
    });
  } catch (err) {
    return NextResponse.json(
      {
        ok: false,
        mode: "neon_postgres",
        connected: false,
        error: err instanceof Error ? err.message : "Database connection failed",
        tables: tableDescriptions,
      },
      { status: 500 }
    );
  }
}
