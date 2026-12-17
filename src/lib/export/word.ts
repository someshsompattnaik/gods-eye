import {
  AlignmentType,
  BorderStyle,
  Document,
  ExternalHyperlink,
  HeadingLevel,
  Packer,
  Paragraph,
  ShadingType,
  Table,
  TableCell,
  TableRow,
  TextRun,
  WidthType,
} from "docx";
import type { CveAdvisoryReport } from "@/lib/advisory/cve-advisory";

const BORDER_COLOR = "CBD5E1";
const HEADER_FILL = "0F172A";
const ACCENT_BLUE = "0284C7";

function sectionHeading(text: string): Paragraph {
  return new Paragraph({
    heading: HeadingLevel.HEADING_2,
    spacing: { before: 260, after: 100 },
    border: {
      bottom: { style: BorderStyle.SINGLE, size: 6, color: ACCENT_BLUE },
    },
    children: [
      new TextRun({
        text,
        bold: true,
        color: "0F172A",
        size: 26,
      }),
    ],
  });
}

function subHeading(text: string): Paragraph {
  return new Paragraph({
    spacing: { before: 160, after: 60 },
    children: [
      new TextRun({
        text,
        bold: true,
        color: "1E293B",
        size: 22,
      }),
    ],
  });
}

function bodyParagraph(text: string): Paragraph {
  return new Paragraph({
    spacing: { before: 40, after: 100 },
    children: [
      new TextRun({
        text,
        color: "1E293B",
        size: 21,
      }),
    ],
  });
}

function bulletParagraph(text: string, boldPrefix?: string): Paragraph {
  const runs: TextRun[] = [];
  if (boldPrefix) {
    runs.push(
      new TextRun({
        text: `${boldPrefix}: `,
        bold: true,
        color: "0F172A",
        size: 21,
      })
    );
  }
  runs.push(
    new TextRun({
      text,
      color: "1E293B",
      size: 21,
    })
  );
  return new Paragraph({
    bullet: { level: 0 },
    spacing: { before: 30, after: 60 },
    children: runs,
  });
}

function styledCell(
  text: string,
  options?: { header?: boolean; bold?: boolean; widthPct?: number }
): TableCell {
  return new TableCell({
    width: options?.widthPct
      ? { size: options.widthPct, type: WidthType.PERCENTAGE }
      : undefined,
    shading: options?.header
      ? { type: ShadingType.CLEAR, fill: HEADER_FILL, color: "auto" }
      : undefined,
    margins: { top: 90, bottom: 90, left: 120, right: 120 },
    borders: {
      top: { style: BorderStyle.SINGLE, size: 4, color: BORDER_COLOR },
      bottom: { style: BorderStyle.SINGLE, size: 4, color: BORDER_COLOR },
      left: { style: BorderStyle.SINGLE, size: 4, color: BORDER_COLOR },
      right: { style: BorderStyle.SINGLE, size: 4, color: BORDER_COLOR },
    },
    children: [
      new Paragraph({
        children: [
          new TextRun({
            text: text || "—",
            bold: Boolean(options?.header || options?.bold),
            color: options?.header ? "FFFFFF" : "0F172A",
            size: 19,
          }),
        ],
      }),
    ],
  });
}

export async function buildCveAdvisoryDocxBuffer(report: CveAdvisoryReport): Promise<Buffer> {
  const vulnTable = new Table({
    width: { size: 100, type: WidthType.PERCENTAGE },
    rows: [
      new TableRow({
        children: [
          styledCell("CVE", { header: true, widthPct: 18 }),
          styledCell("Name / Advisory Title", { header: true, widthPct: 26 }),
          styledCell("Component", { header: true, widthPct: 26 }),
          styledCell("Notes / Status", { header: true, widthPct: 30 }),
        ],
      }),
      new TableRow({
        children: [
          styledCell(report.vulnerabilityInfo.cve, { bold: true }),
          styledCell(report.vulnerabilityInfo.name),
          styledCell(report.vulnerabilityInfo.component),
          styledCell(report.vulnerabilityInfo.notes),
        ],
      }),
    ],
  });

  const affectedRows =
    report.affectedVersions.length > 0
      ? report.affectedVersions
      : [
          {
            productName: report.vulnerabilityInfo.component,
            affectedVersion: "See NVD / Vendor advisory details",
            securityUpdate: report.patchedSummary,
          },
        ];

  const affectedTable = new Table({
    width: { size: 100, type: WidthType.PERCENTAGE },
    rows: [
      new TableRow({
        children: [
          styledCell("Product Name", { header: true, widthPct: 36 }),
          styledCell("Affected Version", { header: true, widthPct: 32 }),
          styledCell("Security Update / Patched", { header: true, widthPct: 32 }),
        ],
      }),
      ...affectedRows.map(
        (row) =>
          new TableRow({
            children: [
              styledCell(row.productName, { bold: true }),
              styledCell(row.affectedVersion),
              styledCell(row.securityUpdate),
            ],
          })
      ),
    ],
  });

  const doc = new Document({
    creator: "GOD'S Eye — Made With Love By Somesh Som Pattnaik",
    title: `${report.cveId} Security Advisory Report`,
    description: report.title,
    sections: [
      {
        children: [
          new Paragraph({
            alignment: AlignmentType.LEFT,
            spacing: { after: 60 },
            children: [
              new TextRun({
                text: "GOD'S EYE SECURITY ADVISORY REPORT",
                bold: true,
                color: ACCENT_BLUE,
                size: 20,
              }),
            ],
          }),
          new Paragraph({
            heading: HeadingLevel.HEADING_1,
            spacing: { after: 80 },
            children: [
              new TextRun({
                text: `${report.cveId}: ${report.title}`,
                bold: true,
                color: "0F172A",
                size: 32,
              }),
            ],
          }),
          new Paragraph({
            spacing: { after: 180 },
            children: [
              new TextRun({
                text: `Severity: ${report.severity}  |  CVSS: ${
                  report.cvssScore !== null ? report.cvssScore.toFixed(1) : "N/A"
                }  |  EPSS: ${
                  report.epssScore !== null ? `${(report.epssScore * 100).toFixed(2)}%` : "N/A"
                }  |  Priority Score: ${report.priorityScore.toFixed(1)}  |  Published: ${report.publishedAt.slice(
                  0,
                  10
                )}`,
                color: "475569",
                size: 19,
              }),
            ],
          }),

          // Overview
          sectionHeading("Overview"),
          bodyParagraph(report.overview),
          new Paragraph({
            spacing: { before: 40, after: 120 },
            children: [
              new TextRun({
                text: "Target Audience: ",
                bold: true,
                color: "0F172A",
                size: 21,
              }),
              new TextRun({
                text: report.targetAudience,
                color: "1E293B",
                size: 21,
              }),
            ],
          }),

          // Vulnerability Information
          sectionHeading("Vulnerability Information"),
          vulnTable,
          new Paragraph({
            spacing: { before: 100, after: 60 },
            children: [
              new TextRun({
                text: "Weakness / Attack Vector: ",
                bold: true,
                color: "0F172A",
                size: 20,
              }),
              new TextRun({
                text: `${report.vulnerabilityInfo.cweSummary} · ${report.vulnerabilityInfo.attackSurface}${
                  report.cvssVector ? ` (${report.cvssVector})` : ""
                }`,
                color: "334155",
                size: 20,
              }),
            ],
          }),

          // Impacted Areas
          sectionHeading("Impacted Areas"),
          ...report.impactedAreas.map((area) => bulletParagraph(area)),

          // Risk Involved
          sectionHeading("Risk Involved"),
          ...report.risksInvolved.map((risk) => bulletParagraph(risk)),

          // Affected and Patched Versions
          sectionHeading("Affected and Patched Versions"),
          subHeading("Software Affected"),
          affectedTable,
          subHeading("Patched Versions"),
          bodyParagraph(report.patchedSummary),

          // Threat Description
          sectionHeading("Threat Description"),
          bodyParagraph(report.threatDescription.summary),
          subHeading("Reconnaissance and Credential Harvesting"),
          bodyParagraph(report.threatDescription.reconAndHarvesting),
          subHeading("Malicious Payload Deployment and Persistence"),
          bodyParagraph(report.threatDescription.payloadAndPersistence),

          // Remediation Steps
          sectionHeading("Remediation Steps"),
          ...report.remediationSteps.map((step) =>
            bulletParagraph(step.detail, step.title)
          ),

          // Reference Links
          sectionHeading("References"),
          ...(report.references.length > 0
            ? report.references.map(
                (ref) =>
                  new Paragraph({
                    spacing: { before: 20, after: 40 },
                    children: [
                      new ExternalHyperlink({
                        link: ref.url,
                        children: [
                          new TextRun({
                            text: ref.url,
                            style: "Hyperlink",
                            color: ACCENT_BLUE,
                            size: 19,
                          }),
                        ],
                      }),
                    ],
                  })
              )
            : [bodyParagraph("No external reference URLs recorded.")]),

          new Paragraph({
            alignment: AlignmentType.CENTER,
            spacing: { before: 320 },
            children: [
              new TextRun({
                text: `Generated by GOD'S Eye (${report.enrichmentSources.join(
                  ", "
                )}) — Made With Love By Somesh Som Pattnaik`,
                italics: true,
                color: "64748B",
                size: 17,
              }),
            ],
          }),
        ],
      },
    ],
  });

  return Buffer.from(await Packer.toBuffer(doc));
}
