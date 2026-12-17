import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatRelativeDate(input: string | Date | null | undefined): string {
  if (!input) return "—";
  const date = typeof input === "string" ? new Date(input) : input;
  if (Number.isNaN(date.getTime())) return "—";
  const diffMs = Date.now() - date.getTime();
  const mins = Math.floor(diffMs / 60_000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  if (days < 30) return `${days}d ago`;
  return date.toISOString().slice(0, 10);
}

/** Defang URLs, domains, hostnames, and IPs for safe SOC display and export. */
export function defangIndicator(value: string): string {
  return value
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replaceAll(".", "[.]");
}

const BARE_FILE_EXTENSIONS = new Set([
  "exe",
  "dll",
  "zip",
  "rar",
  "7z",
  "apk",
  "elf",
  "ps1",
  "bat",
  "cmd",
  "vbs",
  "js",
  "jar",
  "msi",
  "iso",
  "img",
  "doc",
  "docx",
  "xls",
  "xlsx",
  "pdf",
  "lnk",
  "sh",
  "py",
  "bin",
  "gz",
  "tar",
  "cab",
  "hta",
  "scr",
  "macho",
  "pe",
  "pe32",
]);

function extractExtensionFromName(fileName: string | null | undefined): string | null {
  if (!fileName) return null;
  const match = fileName.trim().toLowerCase().match(/\.([a-z0-9]{2,6})$/);
  return match ? match[1] : null;
}

/**
 * Separate malware family/description from bare file-type strings (e.g. "exe", "zip")
 * so hash tables and Excel exports put file types in their own column.
 */
export function resolveHashPresentation(input: {
  malwareFamily?: string | null;
  threatType?: string | null;
  metadata?: {
    description?: string | null;
    fileType?: string | null;
    fileName?: string | null;
  } | null;
}): { malwareLabel: string; fileType: string } {
  const rawMetaDesc = input.metadata?.description?.trim() || "";
  const rawFamily = input.malwareFamily?.trim() || "";

  // Check if description was written like "LummaStealer (exe)" or "Malware sample (zip)"
  const parenMatch = rawMetaDesc.match(/^(.+?)\s*\(([a-z0-9]{2,8})\)$/i);
  const parsedPrefix = parenMatch ? parenMatch[1].trim() : rawMetaDesc;
  const parsedExt = parenMatch ? parenMatch[2].toLowerCase() : null;

  const isBareType = (val: string) =>
    BARE_FILE_EXTENSIONS.has(val.trim().toLowerCase());

  const cleanFamily =
    rawFamily && !isBareType(rawFamily) && rawFamily.toLowerCase() !== "n/a"
      ? rawFamily
      : null;

  const cleanDesc =
    parsedPrefix &&
    !isBareType(parsedPrefix) &&
    !parsedPrefix.toLowerCase().startsWith("malware sample")
      ? parsedPrefix
      : null;

  const fallbackThreat =
    input.threatType &&
    input.threatType !== "malware_sample" &&
    !isBareType(input.threatType)
      ? input.threatType
      : "Unclassified Malware";

  const malwareLabel = cleanFamily || cleanDesc || fallbackThreat;

  const inferredFileType =
    input.metadata?.fileType?.trim().toLowerCase() ||
    (isBareType(rawMetaDesc) ? rawMetaDesc.toLowerCase() : null) ||
    (isBareType(rawFamily) ? rawFamily.toLowerCase() : null) ||
    parsedExt ||
    extractExtensionFromName(input.metadata?.fileName) ||
    "—";

  return {
    malwareLabel,
    fileType: inferredFileType,
  };
}
