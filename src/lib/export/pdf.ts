import PDFDocument from "pdfkit";
import type { CveAdvisoryReport } from "@/lib/advisory/cve-advisory";

const PAGE_W = 595.28; // A4 width in pt
const PAGE_H = 841.89; // A4 height in pt
const MARGIN = 42;
const CONTENT_W = PAGE_W - MARGIN * 2;
const TOP_CONT_Y = 62;
const BOTTOM_LIMIT = PAGE_H - 54;

const PALETTE = {
  navyBg: "#040A17",
  navyCard: "#08142B",
  slate900: "#0F172A",
  slate800: "#1E293B",
  slate600: "#475569",
  slate500: "#64748B",
  border: "#CBD5E1",
  borderSoft: "#E2E8F0",
  surfaceSoft: "#F8FAFC",
  cyan: "#38BDF8",
  cyanBright: "#22D3EE",
  cyanDeep: "#0284C7",
  ice: "#7DD3FC",
  white: "#FFFFFF",
};

function severityStyle(severity: string): { fill: string; text: string; bgSoft: string; border: string } {
  switch (severity.toUpperCase()) {
    case "CRITICAL":
      return { fill: "#DC2626", text: "#FFFFFF", bgSoft: "#FEF2F2", border: "#FECACA" };
    case "HIGH":
      return { fill: "#EA580C", text: "#FFFFFF", bgSoft: "#FFF7ED", border: "#FED7AA" };
    case "MEDIUM":
      return { fill: "#D97706", text: "#FFFFFF", bgSoft: "#FFFBEB", border: "#FDE68A" };
    case "LOW":
      return { fill: "#059669", text: "#FFFFFF", bgSoft: "#ECFDF5", border: "#A7F3D0" };
    default:
      return { fill: "#475569", text: "#FFFFFF", bgSoft: "#F1F5F9", border: "#CBD5E1" };
  }
}

/** Draw the GOD'S Eye vector emblem matching GodsEyeLogo.tsx cleanly at (x, y). */
function drawGodsEyeMark(doc: PDFKit.PDFDocument, x: number, y: number, size: number) {
  const s = size / 64;
  doc.save();
  doc.translate(x, y);
  doc.scale(s);

  // Outer hexagonal shield
  doc
    .moveTo(32, 4)
    .lineTo(55, 17.25)
    .lineTo(55, 46.75)
    .lineTo(32, 60)
    .lineTo(9, 46.75)
    .lineTo(9, 17.25)
    .closePath()
    .fillAndStroke("#071429", "#38BDF8");

  // Top chevron
  doc
    .moveTo(22, 14.5)
    .lineTo(32, 9)
    .lineTo(42, 14.5)
    .lineWidth(2.4)
    .lineCap("round")
    .lineJoin("round")
    .stroke("#0EA5E9");

  // Bottom chevron
  doc
    .moveTo(22, 49.5)
    .lineTo(32, 55)
    .lineTo(42, 49.5)
    .lineWidth(2.4)
    .lineCap("round")
    .lineJoin("round")
    .stroke("#0EA5E9");

  // Eye almond contour
  doc
    .moveTo(12.5, 32)
    .bezierCurveTo(17.8, 22.8, 24.5, 19.2, 32, 19.2)
    .bezierCurveTo(39.5, 19.2, 46.2, 22.8, 51.5, 32)
    .bezierCurveTo(46.2, 41.2, 39.5, 44.8, 32, 44.8)
    .bezierCurveTo(24.5, 44.8, 17.8, 41.2, 12.5, 32)
    .closePath()
    .lineWidth(2.6)
    .lineJoin("round")
    .stroke("#38BDF8");

  // Dashed HUD targeting ring
  doc
    .circle(32, 32, 10.2)
    .lineWidth(1.4)
    .dash(6, { space: 3 })
    .stroke("#7DD3FC")
    .undash();

  // Iris & glowing core
  doc.circle(32, 32, 5.8).lineWidth(2.5).stroke("#38BDF8");
  doc.circle(32, 32, 2.2).fill("#E0F2FE");

  doc.restore();
}

function sanitizeText(raw: string | null | undefined): string {
  return (raw ?? "")
    .replace(/\u2013/g, "-")
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201c\u201d]/g, '"')
    .replace(/[^\x09\x0A\x0D\x20-\x7E\u00A0-\u00FF\u2014]/g, "")
    .trim();
}

export async function buildCveAdvisoryPdfBuffer(report: CveAdvisoryReport): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const doc = new PDFDocument({
      size: "A4",
      margin: 0,
      bufferPages: true,
      info: {
        Title: `${report.cveId} Security Advisory — GOD'S Eye`,
        Author: "GOD'S Eye Threat Intelligence",
        Subject: report.title,
        Creator: "GOD'S Eye Threat Intelligence Platform",
      },
    });

    const chunks: Buffer[] = [];
    doc.on("data", (chunk: Buffer) => chunks.push(chunk));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", (err) => reject(err));

    let y = 0;

    function addContinuationPage() {
      doc.addPage({ size: "A4", margin: 0 });
      y = TOP_CONT_Y;
    }

    function ensureSpace(neededHeight: number) {
      if (y + neededHeight > BOTTOM_LIMIT) {
        addContinuationPage();
      }
    }

    function drawSectionHeading(num: string, title: string, extraNeed = 54) {
      ensureSpace(32 + extraNeed);
      y += 8;

      // Numbered cyan tag pill
      doc
        .roundedRect(MARGIN, y, 22, 16, 3)
        .fill(PALETTE.navyCard);
      doc
        .font("Helvetica-Bold")
        .fontSize(8)
        .fillColor(PALETTE.cyanBright)
        .text(num, MARGIN, y + 4.5, { width: 22, align: "center", lineBreak: false });

      doc
        .font("Helvetica-Bold")
        .fontSize(12)
        .fillColor(PALETTE.slate900)
        .text(title.toUpperCase(), MARGIN + 29, y + 2.5, {
          width: CONTENT_W - 30,
          lineBreak: false,
        });

      y += 20;
      doc
        .moveTo(MARGIN, y)
        .lineTo(MARGIN + CONTENT_W, y)
        .lineWidth(1.2)
        .stroke(PALETTE.cyanDeep);
      y += 10;
    }

    function drawSubHeading(text: string, extraNeed = 36) {
      ensureSpace(24 + extraNeed);
      doc
        .font("Helvetica-Bold")
        .fontSize(10)
        .fillColor(PALETTE.slate900)
        .text(sanitizeText(text), MARGIN, y, { width: CONTENT_W });
      y = doc.y + 4;
    }

    function drawBodyParagraph(text: string, options?: { boldPrefix?: string; fontSize?: number; color?: string }) {
      const clean = sanitizeText(text);
      if (!clean) return;
      const fontSize = options?.fontSize ?? 9.5;
      doc.font("Helvetica").fontSize(fontSize);
      const fullText = options?.boldPrefix ? `${sanitizeText(options.boldPrefix)}: ${clean}` : clean;
      const h = doc.heightOfString(fullText, { width: CONTENT_W, lineGap: 2.5 });
      ensureSpace(h + 8);

      if (options?.boldPrefix) {
        doc
          .font("Helvetica-Bold")
          .fontSize(fontSize)
          .fillColor(PALETTE.slate900)
          .text(`${sanitizeText(options.boldPrefix)}: `, MARGIN, y, {
            width: CONTENT_W,
            continued: true,
            lineGap: 2.5,
          });
        doc
          .font("Helvetica")
          .fontSize(fontSize)
          .fillColor(options?.color ?? PALETTE.slate800)
          .text(clean, { width: CONTENT_W, lineGap: 2.5 });
      } else {
        doc
          .font("Helvetica")
          .fontSize(fontSize)
          .fillColor(options?.color ?? PALETTE.slate800)
          .text(clean, MARGIN, y, { width: CONTENT_W, lineGap: 2.5 });
      }
      y = doc.y + 7;
    }

    function drawBulletList(items: string[]) {
      for (const item of items) {
        const clean = sanitizeText(item);
        if (!clean) continue;
        doc.font("Helvetica").fontSize(9.5);
        const h = doc.heightOfString(clean, { width: CONTENT_W - 16, lineGap: 2.5 });
        ensureSpace(h + 6);

        doc.circle(MARGIN + 5, y + 5, 2.1).fill(PALETTE.cyanDeep);
        doc
          .font("Helvetica")
          .fontSize(9.5)
          .fillColor(PALETTE.slate800)
          .text(clean, MARGIN + 15, y, { width: CONTENT_W - 15, lineGap: 2.5 });
        y = doc.y + 5;
      }
      y += 4;
    }

    function drawTable(
      headers: string[],
      colWidths: number[],
      rows: Array<{ cells: string[]; boldFirst?: boolean }>
    ) {
      const padX = 8;
      const padY = 6;
      const headerH = 24;

      const drawHeaderRow = () => {
        let cx = MARGIN;
        doc.rect(MARGIN, y, CONTENT_W, headerH).fill(PALETTE.slate900);
        for (let i = 0; i < headers.length; i++) {
          doc
            .font("Helvetica-Bold")
            .fontSize(8.5)
            .fillColor(PALETTE.white)
            .text(headers[i], cx + padX, y + 7, {
              width: colWidths[i] - padX * 2,
              lineBreak: false,
            });
          cx += colWidths[i];
        }
        y += headerH;
      };

      ensureSpace(headerH + 28);
      drawHeaderRow();

      rows.forEach((row, rIdx) => {
        let maxH = 18;
        for (let i = 0; i < row.cells.length; i++) {
          const isBold = Boolean(row.boldFirst && i === 0);
          doc.font(isBold ? "Helvetica-Bold" : "Helvetica").fontSize(8.5);
          const cellTxt = sanitizeText(row.cells[i]) || "--";
          const h = doc.heightOfString(cellTxt, {
            width: colWidths[i] - padX * 2,
            lineGap: 2,
          });
          if (h + padY * 2 > maxH) maxH = h + padY * 2;
        }

        if (y + maxH > BOTTOM_LIMIT) {
          addContinuationPage();
          drawHeaderRow();
        }

        const bg = rIdx % 2 === 1 ? PALETTE.surfaceSoft : PALETTE.white;
        doc.rect(MARGIN, y, CONTENT_W, maxH).fill(bg);

        let cx = MARGIN;
        for (let i = 0; i < row.cells.length; i++) {
          const isBold = Boolean(row.boldFirst && i === 0);
          const cellTxt = sanitizeText(row.cells[i]) || "--";
          doc
            .font(isBold ? "Helvetica-Bold" : "Helvetica")
            .fontSize(8.5)
            .fillColor(isBold ? PALETTE.slate900 : PALETTE.slate800)
            .text(cellTxt, cx + padX, y + padY, {
              width: colWidths[i] - padX * 2,
              lineGap: 2,
            });

          // Vertical inner border
          if (i > 0) {
            doc
              .moveTo(cx, y)
              .lineTo(cx, y + maxH)
              .lineWidth(0.5)
              .stroke(PALETTE.border);
          }
          cx += colWidths[i];
        }

        // Row outer box border
        doc
          .rect(MARGIN, y, CONTENT_W, maxH)
          .lineWidth(0.6)
          .stroke(PALETTE.border);

        y += maxH;
      });
      y += 10;
    }

    // =========================================================================
    // PAGE 1 TOP BRANDED MASTHEAD BANNER
    // =========================================================================
    const bannerH = 92;
    doc.rect(0, 0, PAGE_W, bannerH).fill(PALETTE.navyBg);

    // Subtle geometric grid accent in top banner
    doc.save();
    doc.strokeOpacity(0.12);
    for (let gx = 0; gx <= PAGE_W; gx += 28) {
      doc.moveTo(gx, 0).lineTo(gx, bannerH).lineWidth(0.5).stroke(PALETTE.cyan);
    }
    doc.restore();

    // Electric cyan bottom accent stripe on masthead
    doc.rect(0, bannerH - 3, PAGE_W, 3).fill(PALETTE.cyanBright);

    // Vector GOD'S Eye logo
    drawGodsEyeMark(doc, MARGIN, 18, 52);

    // Brand name & tagline
    doc
      .font("Helvetica-Bold")
      .fontSize(18)
      .fillColor(PALETTE.white)
      .text("GOD'S EYE", MARGIN + 64, 21, { lineBreak: false });

    doc
      .font("Helvetica-Bold")
      .fontSize(8)
      .fillColor(PALETTE.cyan)
      .text("ORBITAL THREAT INTELLIGENCE & CVE MONITOR", MARGIN + 64, 43, {
        characterSpacing: 0.8,
        lineBreak: false,
      });

    doc
      .font("Helvetica-Oblique")
      .fontSize(8)
      .fillColor("#94A3B8")
      .text('"I see a suit of armor around the world."', MARGIN + 64, 57, {
        lineBreak: false,
      });

    // Right badge in banner
    const pillW = 148;
    const pillX = PAGE_W - MARGIN - pillW;
    doc
      .roundedRect(pillX, 20, pillW, 20, 4)
      .fillAndStroke("#0B254B", "#38BDF8");
    doc
      .font("Helvetica-Bold")
      .fontSize(8)
      .fillColor(PALETTE.cyanBright)
      .text("SECURITY ADVISORY", pillX, 26, { width: pillW, align: "center", lineBreak: false });

    doc
      .font("Helvetica")
      .fontSize(8)
      .fillColor("#CBD5E1")
      .text(`Published: ${report.publishedAt.slice(0, 10)}`, pillX, 47, {
        width: pillW,
        align: "right",
        lineBreak: false,
      });
    doc
      .font("Helvetica")
      .fontSize(7.5)
      .fillColor("#94A3B8")
      .text(`Updated: ${report.lastModifiedAt.slice(0, 10)}`, pillX, 59, {
        width: pillW,
        align: "right",
        lineBreak: false,
      });

    y = bannerH + 18;

    // =========================================================================
    // ADVISORY HERO TITLE & KPI CARDS
    // =========================================================================
    const sev = severityStyle(report.severity);

    doc
      .font("Helvetica-Bold")
      .fontSize(10)
      .fillColor(PALETTE.cyanDeep)
      .text(sanitizeText(report.cveId), MARGIN, y, { lineBreak: false });
    y += 15;

    const cleanTitle = sanitizeText(report.title) || report.cveId;
    doc.font("Helvetica-Bold").fontSize(16);
    const titleH = doc.heightOfString(cleanTitle, { width: CONTENT_W, lineGap: 2 });
    doc
      .font("Helvetica-Bold")
      .fontSize(16)
      .fillColor(PALETTE.slate900)
      .text(cleanTitle, MARGIN, y, { width: CONTENT_W, lineGap: 2 });
    y += titleH + 12;

    // 4 Executive Metric Boxes
    const cardGap = 8;
    const cardW = (CONTENT_W - cardGap * 3) / 4;
    const cardH = 44;

    const metrics = [
      {
        label: "SEVERITY",
        value: report.severity.toUpperCase(),
        isSev: true,
      },
      {
        label: "CVSS SCORE",
        value: report.cvssScore !== null ? `${report.cvssScore.toFixed(1)} / 10` : "N/A",
        isSev: false,
      },
      {
        label: "EPSS PROBABILITY",
        value: report.epssScore !== null ? `${(report.epssScore * 100).toFixed(2)}%` : "N/A",
        isSev: false,
      },
      {
        label: "PRIORITY SCORE",
        value: `${report.priorityScore.toFixed(1)} / 100`,
        isSev: false,
      },
    ];

    metrics.forEach((m, idx) => {
      const mx = MARGIN + idx * (cardW + cardGap);
      doc
        .roundedRect(mx, y, cardW, cardH, 5)
        .fillAndStroke(m.isSev ? sev.bgSoft : PALETTE.surfaceSoft, m.isSev ? sev.border : PALETTE.borderSoft);

      doc
        .font("Helvetica-Bold")
        .fontSize(7.2)
        .fillColor(PALETTE.slate500)
        .text(m.label, mx + 8, y + 8, { width: cardW - 16, lineBreak: false });

      if (m.isSev) {
        doc
          .roundedRect(mx + 8, y + 20, Math.min(cardW - 16, 82), 16, 3)
          .fill(sev.fill);
        doc
          .font("Helvetica-Bold")
          .fontSize(8.5)
          .fillColor(sev.text)
          .text(m.value, mx + 8, y + 24, {
            width: Math.min(cardW - 16, 82),
            align: "center",
            lineBreak: false,
          });
      } else {
        doc
          .font("Helvetica-Bold")
          .fontSize(12)
          .fillColor(PALETTE.slate900)
          .text(m.value, mx + 8, y + 21, { width: cardW - 16, lineBreak: false });
      }
    });

    y += cardH + 10;

    // CISA KEV Alert Banner if active
    if (report.isKev) {
      const kevSub = `Added: ${report.kevDateAdded || "N/A"}   |   Federal Remediation Due: ${
        report.kevDueDate || "N/A"
      }   |   Known Ransomware Campaign Use: ${report.kevRansomware ? "KNOWN" : "Unknown"}`;
      const kevH = 38;
      doc.roundedRect(MARGIN, y, CONTENT_W, kevH, 4).fillAndStroke("#FEF2F2", "#FCA5A5");
      doc.rect(MARGIN, y, 4, kevH).fill("#DC2626");
      doc
        .font("Helvetica-Bold")
        .fontSize(8.8)
        .fillColor("#991B1B")
        .text("CISA KNOWN EXPLOITED VULNERABILITY (ACTIVE EXPLOITATION)", MARGIN + 12, y + 7, {
          width: CONTENT_W - 20,
          lineBreak: false,
        });
      doc
        .font("Helvetica")
        .fontSize(8)
        .fillColor("#7F1D1D")
        .text(kevSub, MARGIN + 12, y + 21, {
          width: CONTENT_W - 20,
          lineBreak: false,
        });
      y += kevH + 10;
    }

    // =========================================================================
    // SECTIONS
    // =========================================================================
    drawSectionHeading("01", "Overview", 60);
    drawBodyParagraph(report.overview);
    drawBodyParagraph(report.targetAudience, { boldPrefix: "Target Audience" });

    drawSectionHeading("02", "Vulnerability Information", 90);
    drawTable(
      ["CVE ID", "Advisory Title", "Affected Component", "Exploit / Status Notes"],
      [88, 132, 148, CONTENT_W - 88 - 132 - 148],
      [
        {
          boldFirst: true,
          cells: [
            report.vulnerabilityInfo.cve,
            report.vulnerabilityInfo.name,
            report.vulnerabilityInfo.component,
            report.vulnerabilityInfo.notes,
          ],
        },
      ]
    );
    drawBodyParagraph(
      `${report.vulnerabilityInfo.cweSummary} | ${report.vulnerabilityInfo.attackSurface}${
        report.cvssVector ? ` (${report.cvssVector})` : ""
      }`,
      { boldPrefix: "Weakness & Attack Vector", fontSize: 9, color: PALETTE.slate600 }
    );

    drawSectionHeading("03", "Impacted Areas", 50);
    drawBulletList(report.impactedAreas);

    drawSectionHeading("04", "Risk Involved", 50);
    drawBulletList(report.risksInvolved);

    drawSectionHeading("05", "Affected and Patched Versions", 90);
    const affectedRows =
      report.affectedVersions.length > 0
        ? report.affectedVersions
        : [
            {
              productName: report.vulnerabilityInfo.component,
              affectedVersion: "All unpatched releases prior to vendor fix",
              securityUpdate: report.patchedSummary,
            },
          ];

    drawTable(
      ["Product Name", "Affected Version", "Security Update / Patched"],
      [182, 144, CONTENT_W - 182 - 144],
      affectedRows.map((row) => ({
        boldFirst: true,
        cells: [row.productName, row.affectedVersion, row.securityUpdate],
      }))
    );
    drawSubHeading("Patched Versions & Guidance");
    drawBodyParagraph(report.patchedSummary);

    drawSectionHeading("06", "Threat Description", 65);
    drawBodyParagraph(report.threatDescription.summary);
    drawSubHeading("Reconnaissance & Credential Harvesting");
    drawBodyParagraph(report.threatDescription.reconAndHarvesting);
    drawSubHeading("Malicious Payload Deployment & Persistence");
    drawBodyParagraph(report.threatDescription.payloadAndPersistence);

    drawSectionHeading("07", "Remediation Steps", 70);
    report.remediationSteps.forEach((step, idx) => {
      const numStr = String(idx + 1).padStart(2, "0");
      const titleClean = sanitizeText(step.title);
      const detailClean = sanitizeText(step.detail);
      doc.font("Helvetica-Bold").fontSize(9.5);
      const titleH = doc.heightOfString(titleClean, { width: CONTENT_W - 45 });
      doc.font("Helvetica").fontSize(9);
      const detailH = doc.heightOfString(detailClean, { width: CONTENT_W - 45, lineGap: 2 });
      const boxH = Math.max(38, 10 + titleH + 4 + detailH + 8);
      ensureSpace(boxH + 6);

      doc.roundedRect(MARGIN, y, CONTENT_W, boxH, 4).fillAndStroke(PALETTE.surfaceSoft, PALETTE.borderSoft);
      doc.roundedRect(MARGIN + 8, y + 8, 20, 15, 3).fill(PALETTE.navyCard);
      doc
        .font("Helvetica-Bold")
        .fontSize(7.5)
        .fillColor(PALETTE.cyanBright)
        .text(numStr, MARGIN + 8, y + 12, { width: 20, align: "center", lineBreak: false });

      doc
        .font("Helvetica-Bold")
        .fontSize(9.5)
        .fillColor(PALETTE.slate900)
        .text(titleClean, MARGIN + 35, y + 9, { width: CONTENT_W - 45 });

      doc
        .font("Helvetica")
        .fontSize(9)
        .fillColor(PALETTE.slate800)
        .text(detailClean, MARGIN + 35, y + 10 + titleH + 4, { width: CONTENT_W - 45, lineGap: 2 });

      y += boxH + 6;
    });

    drawSectionHeading("08", "References", 48);
    if (report.references.length === 0) {
      drawBodyParagraph("No external reference URLs recorded.");
    } else {
      for (const ref of report.references) {
        const cleanUrl = sanitizeText(ref.url);
        if (!cleanUrl) continue;
        doc.font("Helvetica").fontSize(8.5);
        const h = doc.heightOfString(cleanUrl, { width: CONTENT_W - 14 });
        ensureSpace(h + 5);
        doc.circle(MARGIN + 4, y + 4.5, 1.8).fill(PALETTE.cyanDeep);
        doc
          .font("Helvetica")
          .fontSize(8.5)
          .fillColor(PALETTE.cyanDeep)
          .text(cleanUrl, MARGIN + 12, y, {
            width: CONTENT_W - 12,
            link: ref.url,
            underline: true,
          });
        y = doc.y + 4;
      }
    }

    // End-of-Advisory Sign-off Strip
    ensureSpace(50);
    y += 12;
    doc.roundedRect(MARGIN, y, CONTENT_W, 34, 4).fillAndStroke(PALETTE.navyBg, PALETTE.cyan);
    drawGodsEyeMark(doc, MARGIN + 10, y + 6, 22);
    doc
      .font("Helvetica-Bold")
      .fontSize(8.5)
      .fillColor(PALETTE.white)
      .text("END OF SECURITY ADVISORY  ·  GOD'S EYE THREAT INTELLIGENCE", MARGIN + 40, y + 7, {
        width: CONTENT_W - 50,
        lineBreak: false,
      });
    doc
      .font("Helvetica")
      .fontSize(7.5)
      .fillColor(PALETTE.ice)
      .text("Share this verified PDF directly with SOC, Infrastructure & Patch Management teams.", MARGIN + 40, y + 19, {
        width: CONTENT_W - 50,
        lineBreak: false,
      });

    // =========================================================================
    // RUNNING HEADERS (PAGES 2+) & FOOTERS (ALL PAGES)
    // =========================================================================
    const pageRange = doc.bufferedPageRange();
    const sourcesText = sanitizeText(report.enrichmentSources.join(", ") || "NVD 2.0");

    for (let i = 0; i < pageRange.count; i++) {
      doc.switchToPage(i);

      if (i > 0) {
        doc.rect(0, 0, PAGE_W, 40).fill(PALETTE.navyBg);
        doc.rect(0, 39, PAGE_W, 1.5).fill(PALETTE.cyanBright);
        drawGodsEyeMark(doc, MARGIN, 9, 22);
        doc
          .font("Helvetica-Bold")
          .fontSize(9.5)
          .fillColor(PALETTE.white)
          .text("GOD'S EYE", MARGIN + 28, 12, { lineBreak: false });
        doc
          .font("Helvetica")
          .fontSize(8)
          .fillColor(PALETTE.ice)
          .text("SECURITY ADVISORY REPORT", MARGIN + 84, 13, { lineBreak: false });
        doc
          .font("Helvetica-Bold")
          .fontSize(8.5)
          .fillColor(PALETTE.cyanBright)
          .text(`${sanitizeText(report.cveId)} · ${report.severity.toUpperCase()}`, MARGIN, 13, {
            width: CONTENT_W,
            align: "right",
            lineBreak: false,
          });
      }

      const footY = PAGE_H - 36;
      doc
        .moveTo(MARGIN, footY)
        .lineTo(MARGIN + CONTENT_W, footY)
        .lineWidth(0.6)
        .stroke(PALETTE.border);

      doc
        .font("Helvetica")
        .fontSize(7.5)
        .fillColor(PALETTE.slate500)
        .text(`GOD'S Eye Threat Intelligence (${sourcesText})`, MARGIN, footY + 8, {
          width: CONTENT_W - 80,
          lineBreak: false,
        });

      doc
        .font("Helvetica-Bold")
        .fontSize(7.5)
        .fillColor(PALETTE.slate600)
        .text(`Page ${i + 1} of ${pageRange.count}`, MARGIN, footY + 8, {
          width: CONTENT_W,
          align: "right",
          lineBreak: false,
        });
    }

    doc.end();
  });
}
