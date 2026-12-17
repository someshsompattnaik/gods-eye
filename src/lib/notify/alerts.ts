import "server-only";
import { Resend } from "resend";

export interface CveAlertDigestItem {
  cveId: string;
  severity: string;
  priorityScore: number;
  isKev: boolean;
  watchlistName?: string;
  description: string;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function resolveResendConfig(overrideKey?: string | null) {
  const apiKey = overrideKey?.trim().replace(/^["']+|["']+$/g, "") || process.env.RESEND_API_KEY?.trim().replace(/^["']+|["']+$/g, "");
  const cleanedFrom = process.env.ALERT_FROM_EMAIL?.trim().replace(/^["']+|["']+$/g, "");
  const from = cleanedFrom || "Gods Eye <onboarding@resend.dev>";
  return { apiKey, from };
}

export async function sendWelcomeEmail(options: {
  to: string;
  name: string;
  appUrl?: string;
}): Promise<{ sent: boolean; reason?: string }> {
  const { apiKey, from } = resolveResendConfig();
  if (!apiKey) {
    return { sent: false, reason: "RESEND_API_KEY is not configured" };
  }

  const resend = new Resend(apiKey);
  const consoleUrl = `${options.appUrl || process.env.NEXT_PUBLIC_APP_URL || "http://localhost:3000"}/console`;

  const html = `
    <div style="font-family:system-ui,sans-serif;background:#090d16;color:#e5e7eb;padding:28px;border-radius:10px;">
      <h2 style="margin:0 0 12px;color:#38bdf8;">Welcome to GOD'S Eye, ${escapeHtml(options.name)}</h2>
      <p style="margin:0 0 14px;color:#cbd5e1;line-height:1.6;">
        Your account has been created successfully. You can now sign in, add your threat intelligence API keys in Settings, and start monitoring daily CVEs and IP reputation.
      </p>
      <a href="${escapeHtml(consoleUrl)}" style="display:inline-block;background:#38bdf8;color:#020617;font-weight:700;padding:10px 18px;border-radius:8px;text-decoration:none;">
        Open GOD'S Eye
      </a>
      <p style="margin:24px 0 0;font-size:12px;color:#64748b;">Made With Love By Somesh Som Pattnaik</p>
    </div>
  `;

  const { error } = await resend.emails.send({
    from,
    to: [options.to],
    subject: "Welcome to GOD'S Eye — Account Created",
    html,
  });

  if (error) return { sent: false, reason: error.message };
  return { sent: true };
}

export async function sendPasswordResetEmail(options: {
  to: string;
  name: string;
  resetUrl: string;
  resendApiKey?: string | null;
}): Promise<{ sent: boolean; reason?: string }> {
  const { apiKey, from } = resolveResendConfig(options.resendApiKey);
  if (!apiKey) {
    return { sent: false, reason: "RESEND_API_KEY is not configured" };
  }

  const resend = new Resend(apiKey);
  const html = `
    <div style="font-family:system-ui,sans-serif;background:#090d16;color:#e5e7eb;padding:28px;border-radius:10px;">
      <h2 style="margin:0 0 12px;color:#38bdf8;">GOD'S Eye — Password Reset</h2>
      <p style="margin:0 0 14px;color:#cbd5e1;line-height:1.6;">
        Hi ${escapeHtml(options.name)}, we received a request to reset your password. This link expires in 30 minutes.
      </p>
      <a href="${escapeHtml(options.resetUrl)}" style="display:inline-block;background:#38bdf8;color:#020617;font-weight:700;padding:10px 18px;border-radius:8px;text-decoration:none;">
        Reset Password
      </a>
      <p style="margin:16px 0 0;font-size:12px;color:#94a3b8;">
        If you did not request this, you can safely ignore this email.
      </p>
      <p style="margin:16px 0 0;font-size:12px;color:#64748b;">Made With Love By Somesh Som Pattnaik</p>
    </div>
  `;

  const { error } = await resend.emails.send({
    from,
    to: [options.to],
    subject: "GOD'S Eye — Reset Your Password",
    html,
  });

  if (error) return { sent: false, reason: error.message };
  return { sent: true };
}

export async function sendCveDigestEmail(
  items: CveAlertDigestItem[],
  options?: { resendApiKey?: string | null; toEmail?: string | null }
): Promise<{
  sent: boolean;
  reason?: string;
}> {
  const { apiKey, from } = resolveResendConfig(options?.resendApiKey);
  const to = options?.toEmail?.trim() || process.env.ALERT_TO_EMAIL?.trim();

  if (!apiKey || !to) {
    return {
      sent: false,
      reason: "Resend API key (in Settings) and recipient email are required",
    };
  }
  if (items.length === 0) {
    return { sent: false, reason: "No new alerts to send" };
  }

  const resend = new Resend(apiKey);
  const kevCount = items.filter((i) => i.isKev).length;
  const subject = `[GOD'S Eye] ${items.length} Critical/Watchlist CVE Alert${
    items.length > 1 ? "s" : ""
  }${kevCount > 0 ? ` (${kevCount} CISA KEV)` : ""}`;

  const rowsHtml = items
    .slice(0, 25)
    .map(
      (item) => `
      <tr>
        <td style="padding:8px;border-bottom:1px solid #1f2937;font-family:monospace;font-weight:bold;">
          ${escapeHtml(item.cveId)}
        </td>
        <td style="padding:8px;border-bottom:1px solid #1f2937;">
          ${escapeHtml(item.severity)} ${item.isKev ? "<strong>[KEV]</strong>" : ""}
        </td>
        <td style="padding:8px;border-bottom:1px solid #1f2937;">${item.priorityScore}/100</td>
        <td style="padding:8px;border-bottom:1px solid #1f2937;">${escapeHtml(
          item.watchlistName || "Critical Threshold"
        )}</td>
        <td style="padding:8px;border-bottom:1px solid #1f2937;">${escapeHtml(
          item.description.slice(0, 160)
        )}...</td>
      </tr>`
    )
    .join("");

  const html = `
    <div style="font-family:system-ui,sans-serif;background:#0b1120;color:#e5e7eb;padding:24px;border-radius:8px;">
      <h2 style="margin:0 0 8px;color:#38bdf8;">GOD'S Eye — Daily CVE Briefing</h2>
      <p style="margin:0 0 16px;color:#9ca3af;">
        ${items.length} newly matched vulnerability alert(s) detected during the automated sync.
      </p>
      <table style="width:100%;border-collapse:collapse;font-size:13px;background:#111827;">
        <thead>
          <tr style="text-align:left;background:#1f2937;color:#f3f4f6;">
            <th style="padding:8px;">CVE</th>
            <th style="padding:8px;">Severity</th>
            <th style="padding:8px;">Priority</th>
            <th style="padding:8px;">Rule</th>
            <th style="padding:8px;">Summary</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
      <p style="margin:20px 0 0;font-size:12px;color:#64748b;">Made With Love By Somesh Som Pattnaik</p>
    </div>
  `;

  const { error } = await resend.emails.send({
    from,
    to: to.split(",").map((e) => e.trim()),
    subject,
    html,
  });

  if (error) {
    return { sent: false, reason: error.message };
  }
  return { sent: true };
}
