import ExcelJS from "exceljs";
import type { IocMetadata } from "@/db/schema";
import { defangIndicator, resolveHashPresentation } from "@/lib/utils";

export { defangIndicator };
export type ExcelSection = "all" | "ipv4" | "domain" | "hostname" | "hashes";

export interface ExportableIocRow {
  iocType: string;
  value: string;
  source: string;
  threatType: string;
  malwareFamily: string | null;
  referenceUrl: string | null;
  metadata: IocMetadata;
}

function styleHeaderRow(row: ExcelJS.Row) {
  row.eachCell((cell) => {
    cell.font = { bold: true, color: { argb: "FFFFFFFF" }, size: 11 };
    cell.fill = {
      type: "pattern",
      pattern: "solid",
      fgColor: { argb: "FF0F172A" },
    };
    cell.border = {
      bottom: { style: "thin", color: { argb: "FF38BDF8" } },
    };
  });
}

function addIndicatorSheet(
  wb: ExcelJS.Workbook,
  sheetName: string,
  typeLabel: "IPv4" | "Domain" | "Hostname",
  rows: ExportableIocRow[],
  defang: boolean
) {
  const sheet = wb.addWorksheet(sheetName, {
    views: [{ state: "frozen", ySplit: 1 }],
  });

  sheet.columns = [
    { header: "Type", key: "type", width: 12 },
    { header: "Indicator", key: "indicator", width: 42 },
    { header: "Description", key: "description", width: 38 },
    { header: "Source", key: "source", width: 18 },
  ];
  styleHeaderRow(sheet.getRow(1));

  for (const r of rows) {
    const desc =
      r.metadata?.description ||
      r.malwareFamily ||
      r.threatType ||
      "Threat Indicator";
    sheet.addRow({
      type: typeLabel,
      indicator: defang ? defangIndicator(r.value) : r.value,
      description: desc,
      source: r.source,
    });
  }
}

function addHashesSheet(wb: ExcelJS.Workbook, rows: ExportableIocRow[]) {
  const sheet = wb.addWorksheet("Hashes", {
    views: [{ state: "frozen", ySplit: 1 }],
  });

  sheet.columns = [
    { header: "Malware Family / Description", key: "description", width: 34 },
    { header: "File Type", key: "fileType", width: 14 },
    { header: "MD5", key: "md5", width: 36 },
    { header: "SHA1", key: "sha1", width: 44 },
    { header: "SHA256", key: "sha256", width: 68 },
    { header: "Reference Link", key: "reference", width: 52 },
    { header: "File Name", key: "fileName", width: 30 },
  ];
  styleHeaderRow(sheet.getRow(1));

  for (const r of rows) {
    const meta = r.metadata ?? {};
    const sha256 =
      meta.sha256 || (r.iocType === "sha256" ? r.value : "");
    const md5 = meta.md5 || (r.iocType === "md5" ? r.value : "");
    const sha1 = meta.sha1 || (r.iocType === "sha1" ? r.value : "");
    const { malwareLabel, fileType } = resolveHashPresentation({
      malwareFamily: r.malwareFamily,
      threatType: r.threatType,
      metadata: meta,
    });

    sheet.addRow({
      description: malwareLabel,
      fileType: fileType === "—" ? "" : fileType,
      md5,
      sha1,
      sha256,
      reference: r.referenceUrl || "",
      fileName: meta.fileName || "",
    });
  }
}

export async function buildIocsExcelBuffer(options: {
  section: ExcelSection;
  defang: boolean;
  ipv4Rows: ExportableIocRow[];
  domainRows: ExportableIocRow[];
  hostnameRows: ExportableIocRow[];
  hashRows: ExportableIocRow[];
}): Promise<Buffer> {
  const wb = new ExcelJS.Workbook();
  wb.creator = "GOD'S Eye";
  wb.created = new Date();

  if (options.section === "all" || options.section === "ipv4") {
    addIndicatorSheet(wb, "IPv4", "IPv4", options.ipv4Rows, options.defang);
  }
  if (options.section === "all" || options.section === "domain") {
    addIndicatorSheet(wb, "Domain", "Domain", options.domainRows, options.defang);
  }
  if (options.section === "all" || options.section === "hostname") {
    addIndicatorSheet(wb, "Hostname", "Hostname", options.hostnameRows, options.defang);
  }
  if (options.section === "all" || options.section === "hashes") {
    addHashesSheet(wb, options.hashRows);
  }

  const arrayBuffer = await wb.xlsx.writeBuffer();
  return Buffer.from(arrayBuffer);
}
