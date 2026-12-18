import "server-only";
import nodemailer from "nodemailer";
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

function cleanEnv(raw: string | undefined | null): string | undefined {
  const val = raw?.trim().replace(/^["']+|["']+$/g, "");
  return val || undefined;
}

function resolveResendConfig(overrideKey?: string | null) {
  const apiKey = cleanEnv(overrideKey) || cleanEnv(process.env.RESEND_API_KEY);
  const from = cleanEnv(process.env.ALERT_FROM_EMAIL) || "GOD'S Eye <onboarding@resend.dev>";
  return { apiKey, from };
}

function resolveGmailSmtpConfig() {
  const user = cleanEnv(process.env.GMAIL_USER);
  const passRaw = cleanEnv(process.env.GMAIL_APP_PASSWORD);
  const pass = passRaw?.replace(/\s+/g, "");
  if (!user || !pass) return null;
  return { user, pass };
}

async function sendViaGmailSmtp(options: {
  user: string;
  pass: string;
  to: string[];
  subject: string;
  text: string;
  html: string;
}): Promise<{ sent: boolean; reason?: string }> {
  try {
    const transporter = nodemailer.createTransport({
      host: "smtp.gmail.com",
      port: 465,
      secure: true,
      auth: {
        user: options.user,
        pass: options.pass,
      },
    });
    await transporter.sendMail({
      from: `Gods Eye <${options.user}>`,
      replyTo: options.user,
      to: options.to.join(", "),
      subject: options.subject,
      text: options.text,
      html: options.html,
    });
    return { sent: true };
  } catch (err) {
    return {
      sent: false,
      reason: err instanceof Error ? err.message : "Gmail SMTP delivery failed",
    };
  }
}

function htmlToPlainText(html: string): string {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, "")
    .replace(/<a[^>]*href="([^"]*)"[^>]*>([\s\S]*?)<\/a>/gi, "$2 ($1)")
    .replace(/<\/(p|div|h1|h2|h3|tr|li)>/gi, "\n")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

export async function deliverEmail(options: {
  to: string[];
  subject: string;
  html: string;
  text?: string;
  overrideResendKey?: string | null;
}): Promise<{ sent: boolean; reason?: string; provider?: "gmail" | "resend" }> {
  const recipients = options.to.map((e) => e.trim()).filter(Boolean);
  if (recipients.length === 0) {
    return { sent: false, reason: "No recipient email address provided" };
  }

  const plainText = options.text || htmlToPlainText(options.html);
  const gmail = resolveGmailSmtpConfig();
  const { apiKey, from } = resolveResendConfig(options.overrideResendKey);
  const isResendSandbox = from.toLowerCase().includes("resend.dev");

  // Prefer Gmail SMTP when configured and Resend is either unconfigured or in sandbox mode
  if (gmail && (!apiKey || (isResendSandbox && !cleanEnv(options.overrideResendKey)))) {
    const gmailRes = await sendViaGmailSmtp({
      user: gmail.user,
      pass: gmail.pass,
      to: recipients,
      subject: options.subject,
      text: plainText,
      html: options.html,
    });
    if (gmailRes.sent) return { sent: true, provider: "gmail" };
    if (!apiKey) return gmailRes;
  }

  if (apiKey) {
    try {
      const resend = new Resend(apiKey);
      const { error } = await resend.emails.send({
        from,
        to: recipients,
        subject: options.subject,
        text: plainText,
        html: options.html,
      });
      if (!error) return { sent: true, provider: "resend" };

      // Fallback to Gmail SMTP if Resend failed (e.g. sandbox domain limitation)
      if (gmail) {
        const gmailRes = await sendViaGmailSmtp({
          user: gmail.user,
          pass: gmail.pass,
          to: recipients,
          subject: options.subject,
          text: plainText,
          html: options.html,
        });
        if (gmailRes.sent) return { sent: true, provider: "gmail" };
      }

      return { sent: false, reason: error.message };
    } catch (err) {
      if (gmail) {
        const gmailRes = await sendViaGmailSmtp({
          user: gmail.user,
          pass: gmail.pass,
          to: recipients,
          subject: options.subject,
          text: plainText,
          html: options.html,
        });
        if (gmailRes.sent) return { sent: true, provider: "gmail" };
      }
      return {
        sent: false,
        reason: err instanceof Error ? err.message : "Failed to send email via Resend",
      };
    }
  }

  if (gmail) {
    const gmailRes = await sendViaGmailSmtp({
      user: gmail.user,
      pass: gmail.pass,
      to: recipients,
      subject: options.subject,
      text: plainText,
      html: options.html,
    });
    return gmailRes.sent ? { sent: true, provider: "gmail" } : gmailRes;
  }

  return {
    sent: false,
    reason:
      "Email sender is not configured yet (set GMAIL_USER + GMAIL_APP_PASSWORD or RESEND_API_KEY).",
  };
}

export async function sendSignupVerificationEmail(options: {
  to: string;
  signupUrl: string;
}): Promise<{ sent: boolean; reason?: string }> {
  const html = `
    <div style="font-family:system-ui,-apple-system,sans-serif;background:#ffffff;color:#0f172a;padding:24px;border:1px solid #e2e8f0;border-radius:10px;max-width:560px;">
      <h2 style="margin:0 0 12px;color:#0284c7;font-size:18px;">Complete your Gods Eye registration</h2>
      <p style="margin:0 0 16px;color:#334155;line-height:1.6;font-size:14px;">
        You requested a new operator account for <strong>${escapeHtml(options.to)}</strong>.
        Use the link below to open your registration page and set your name and password:
      </p>
      <p style="margin:0 0 16px;">
        <a href="${escapeHtml(options.signupUrl)}" style="display:inline-block;background:#0284c7;color:#ffffff;font-weight:600;padding:11px 18px;border-radius:8px;text-decoration:none;font-size:14px;">
          Create My Account
        </a>
      </p>
      <p style="margin:0 0 12px;font-size:12px;color:#475569;word-break:break-all;">
        Direct link: <a href="${escapeHtml(options.signupUrl)}" style="color:#0284c7;">${escapeHtml(options.signupUrl)}</a>
      </p>
      <p style="margin:0;font-size:12px;color:#64748b;line-height:1.5;">
        This link expires in 30 minutes and can only be used once. If you didn&apos;t request this, you can safely ignore this message.
      </p>
    </div>
  `;

  const text = [
    "Complete your Gods Eye registration",
    "",
    `You requested a new operator account for ${options.to}.`,
    "Open this link to finish setting up your profile and password (expires in 30 minutes):",
    options.signupUrl,
    "",
    "If you didn't request this, you can safely ignore this email.",
  ].join("\n");

  return deliverEmail({
    to: [options.to],
    subject: "Complete your Gods Eye account setup",
    text,
    html,
  });
}

export async function sendWelcomeEmail(options: {
  to: string;
  name: string;
  appUrl?: string;
}): Promise<{ sent: boolean; reason?: string }> {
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
    </div>
  `;

  return deliverEmail({
    to: [options.to],
    subject: "Welcome to GOD'S Eye — Account Created",
    html,
  });
}

export async function sendNewUserAdminNotification(options: {
  userName: string;
  userEmail: string;
  userContact?: string | null;
  jobTitle?: string | null;
  role: string;
  appUrl?: string;
}): Promise<{ sent: boolean; reason?: string }> {
  const adminTo = cleanEnv(process.env.ADMIN_ALERT_EMAIL) || cleanEnv(process.env.ALERT_TO_EMAIL);
  if (!adminTo) {
    return {
      sent: false,
      reason: "ADMIN_ALERT_EMAIL (or ALERT_TO_EMAIL) is not configured",
    };
  }

  const createdAt = `${new Date().toISOString().replace("T", " ").slice(0, 19)} UTC`;
  const adminUrl = `${options.appUrl || process.env.NEXT_PUBLIC_APP_URL || "http://localhost:3000"}/console`;

  const html = `
    <div style="font-family:system-ui,sans-serif;background:#090d16;color:#e5e7eb;padding:28px;border-radius:10px;">
      <h2 style="margin:0 0 12px;color:#38bdf8;">GOD'S Eye — New User Account Created</h2>
      <p style="margin:0 0 16px;color:#cbd5e1;line-height:1.6;">
        A new verified operator account was just registered on GOD'S Eye.
      </p>
      <table style="width:100%;border-collapse:collapse;font-size:13px;background:#111827;border-radius:8px;overflow:hidden;">
        <tbody>
          <tr>
            <td style="padding:10px 12px;border-bottom:1px solid #1f2937;color:#94a3b8;width:130px;">Name</td>
            <td style="padding:10px 12px;border-bottom:1px solid #1f2937;color:#f8fafc;font-weight:600;">${escapeHtml(options.userName)}</td>
          </tr>
          <tr>
            <td style="padding:10px 12px;border-bottom:1px solid #1f2937;color:#94a3b8;">Email</td>
            <td style="padding:10px 12px;border-bottom:1px solid #1f2937;color:#38bdf8;font-family:monospace;">${escapeHtml(options.userEmail)}</td>
          </tr>
          <tr>
            <td style="padding:10px 12px;border-bottom:1px solid #1f2937;color:#94a3b8;">Contact</td>
            <td style="padding:10px 12px;border-bottom:1px solid #1f2937;color:#e2e8f0;">${escapeHtml(options.userContact || "Not provided")}</td>
          </tr>
          <tr>
            <td style="padding:10px 12px;border-bottom:1px solid #1f2937;color:#94a3b8;">Job Role</td>
            <td style="padding:10px 12px;border-bottom:1px solid #1f2937;color:#e2e8f0;">${escapeHtml(options.jobTitle || "Not specified")}</td>
          </tr>
          <tr>
            <td style="padding:10px 12px;border-bottom:1px solid #1f2937;color:#94a3b8;">Access Role</td>
            <td style="padding:10px 12px;border-bottom:1px solid #1f2937;color:#e2e8f0;">${escapeHtml(options.role)}</td>
          </tr>
          <tr>
            <td style="padding:10px 12px;color:#94a3b8;">Created At</td>
            <td style="padding:10px 12px;color:#e2e8f0;font-family:monospace;">${escapeHtml(createdAt)}</td>
          </tr>
        </tbody>
      </table>
      <div style="margin-top:18px;">
        <a href="${escapeHtml(adminUrl)}" style="display:inline-block;background:#38bdf8;color:#020617;font-weight:700;padding:10px 18px;border-radius:8px;text-decoration:none;">
          Open GOD'S Eye Console
        </a>
      </div>
    </div>
  `;

  return deliverEmail({
    to: adminTo.split(","),
    subject: `[GOD'S Eye] New User Registered: ${options.userName} (${options.userEmail})`,
    html,
  });
}

export async function sendPasswordResetEmail(options: {
  to: string;
  name: string;
  resetUrl: string;
  resendApiKey?: string | null;
}): Promise<{ sent: boolean; reason?: string }> {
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
    </div>
  `;

  return deliverEmail({
    to: [options.to],
    subject: "GOD'S Eye — Reset Your Password",
    html,
    overrideResendKey: options.resendApiKey,
  });
}

export async function sendCveDigestEmail(
  items: CveAlertDigestItem[],
  options?: { resendApiKey?: string | null; toEmail?: string | null }
): Promise<{
  sent: boolean;
  reason?: string;
}> {
  const to = cleanEnv(options?.toEmail) || cleanEnv(process.env.ALERT_TO_EMAIL);
  if (!to) {
    return {
      sent: false,
      reason: "Recipient email is required",
    };
  }
  if (items.length === 0) {
    return { sent: false, reason: "No new alerts to send" };
  }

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
    </div>
  `;

  return deliverEmail({
    to: to.split(","),
    subject,
    html,
    overrideResendKey: options?.resendApiKey,
  });
}
