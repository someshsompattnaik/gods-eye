import dotenv from "dotenv";
dotenv.config({ path: ".env.local" });
dotenv.config();
import { runCveSync } from "../src/lib/jobs/sync-cves";

async function main() {
  const daysArg = process.argv.find((a) => a.startsWith("--days="));
  const days = daysArg ? Number.parseInt(daysArg.split("=")[1], 10) : 14;
  const lookbackHours = Math.max(24, Math.min(115 * 24, (Number.isNaN(days) ? 14 : days) * 24));

  console.log(`Starting historical CVE backfill (${days} days / ${lookbackHours}h)...`);
  const result = await runCveSync({ lookbackHours, maxPages: 12 });
  console.log("Seed complete:", JSON.stringify(result, null, 2));
}

main().catch((err) => {
  console.error("Seed failed:", err);
  process.exit(1);
});
