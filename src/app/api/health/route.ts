import { NextResponse } from "next/server";
import { isDatabaseConfigured } from "@/db";
import { getAllQuotaUsages, isRedisConfigured } from "@/lib/cache/redis";

export async function GET() {
  const quotas = await getAllQuotaUsages();

  return NextResponse.json({
    ok: true,
    services: {
      database: isDatabaseConfigured(),
      redis: isRedisConfigured(),
      nvdKey: Boolean(process.env.NVD_API_KEY && !process.env.NVD_API_KEY.includes("your-")),
      abuseIpDbKey: Boolean(
        process.env.ABUSEIPDB_API_KEY && !process.env.ABUSEIPDB_API_KEY.includes("your-")
      ),
      abuseChKey: Boolean(
        process.env.ABUSECH_AUTH_KEY && !process.env.ABUSECH_AUTH_KEY.includes("your-")
      ),
      virusTotalKey: Boolean(
        process.env.VIRUSTOTAL_API_KEY && !process.env.VIRUSTOTAL_API_KEY.includes("your-")
      ),
      greyNoiseKey: Boolean(process.env.GREYNOISE_API_KEY?.trim()),
      otxKey: Boolean(process.env.OTX_API_KEY?.trim()),
      ipinfoToken: Boolean(process.env.IPINFO_TOKEN?.trim()),
      resendEmail: Boolean(
        process.env.RESEND_API_KEY?.trim() &&
          process.env.ALERT_FROM_EMAIL?.trim() &&
          process.env.ALERT_TO_EMAIL?.trim()
      ),
    },
    quotas,
  });
}
