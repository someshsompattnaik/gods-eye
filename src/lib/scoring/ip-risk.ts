export type IpVerdict = "malicious" | "suspicious" | "noise" | "benign" | "private" | "unknown";

export interface ScoreBreakdownItem {
  source: string;
  label: string;
  points: number;
  detail: string;
}

export interface IpRiskInput {
  localIocCount: number;
  maxLocalConfidence: number;
  localIocSources?: string[];
  abuseConfidenceScore: number;
  abuseTotalReports: number;
  abuseAvailable?: boolean;
  vtMalicious: number;
  vtSuspicious: number;
  vtChecked?: boolean;
  internetDbVulnCount: number;
  kevMatchedCount: number;
  otxPulseCount: number;
  otxAvailable?: boolean;
  greyNoiseRiot: boolean;
  greyNoiseScanner: boolean;
  greyNoiseChecked?: boolean;
}

export function computeIpRiskVerdict(input: IpRiskInput): {
  riskScore: number;
  verdict: IpVerdict;
  reasons: string[];
  scoreBreakdown: ScoreBreakdownItem[];
} {
  let score = 0;
  const reasons: string[] = [];
  const scoreBreakdown: ScoreBreakdownItem[] = [];

  if (input.localIocCount > 0) {
    const boost = Math.max(45, Math.min(65, Math.round(input.maxLocalConfidence * 0.65)));
    score += boost;
    const srcText =
      input.localIocSources && input.localIocSources.length > 0
        ? ` (${input.localIocSources.join(", ")})`
        : "";
    const detail = `Matched ${input.localIocCount} active feed IOC${input.localIocCount > 1 ? "s" : ""}${srcText}, max confidence ${input.maxLocalConfidence}% (65% weight, 45–65 range)`;
    reasons.push(`Matched ${input.localIocCount} active threat feed IOC(s)${srcText}`);
    scoreBreakdown.push({
      source: "local_feeds",
      label: "Threat Feed IOC Match",
      points: boost,
      detail,
    });
  } else {
    scoreBreakdown.push({
      source: "local_feeds",
      label: "Threat Feed IOC Match",
      points: 0,
      detail: "No match in synced local threat feeds",
    });
  }

  if (input.abuseConfidenceScore > 0) {
    const abusePts = Math.round((input.abuseConfidenceScore / 100) * 40);
    score += abusePts;
    if (input.abuseConfidenceScore >= 25) {
      reasons.push(
        `AbuseIPDB confidence ${input.abuseConfidenceScore}% (${input.abuseTotalReports} reports)`
      );
    }
    scoreBreakdown.push({
      source: "abuseipdb",
      label: "AbuseIPDB",
      points: abusePts,
      detail: `${input.abuseConfidenceScore}% confidence across ${input.abuseTotalReports} report(s) (max +40)`,
    });
  } else if (input.abuseAvailable) {
    scoreBreakdown.push({
      source: "abuseipdb",
      label: "AbuseIPDB",
      points: 0,
      detail: `0% abuse confidence (${input.abuseTotalReports} reports)`,
    });
  }

  if (input.vtMalicious > 0 || input.vtSuspicious > 0) {
    const vtBoost = Math.min(45, input.vtMalicious * 8 + input.vtSuspicious * 3);
    score += vtBoost;
    reasons.push(`VirusTotal flagged by ${input.vtMalicious} malicious / ${input.vtSuspicious} suspicious engines`);
    scoreBreakdown.push({
      source: "virustotal",
      label: "VirusTotal v3",
      points: vtBoost,
      detail: `${input.vtMalicious} malicious (×8) + ${input.vtSuspicious} suspicious (×3) engines (max +45)`,
    });
  } else if (input.vtChecked) {
    scoreBreakdown.push({
      source: "virustotal",
      label: "VirusTotal v3",
      points: 0,
      detail: "0 malicious / 0 suspicious engine detections",
    });
  }

  if (input.kevMatchedCount > 0) {
    score += 25;
    reasons.push(`Host exposes ${input.kevMatchedCount} CISA KEV exploited CVE(s)`);
    scoreBreakdown.push({
      source: "internetdb_kev",
      label: "Exposed CISA KEV CVEs",
      points: 25,
      detail: `${input.kevMatchedCount} CISA KEV exploited CVE(s) detected via InternetDB`,
    });
  } else if (input.internetDbVulnCount > 0) {
    const vulnPts = Math.min(15, input.internetDbVulnCount * 3);
    score += vulnPts;
    reasons.push(`Shodan InternetDB lists ${input.internetDbVulnCount} known CVE(s)`);
    scoreBreakdown.push({
      source: "internetdb",
      label: "Shodan InternetDB CVEs",
      points: vulnPts,
      detail: `${input.internetDbVulnCount} exposed CVE(s) (×3, max +15)`,
    });
  }

  if (input.otxPulseCount > 0) {
    const otxPts = Math.min(15, input.otxPulseCount * 3);
    score += otxPts;
    reasons.push(`Referenced in ${input.otxPulseCount} AlienVault OTX pulse(s)`);
    scoreBreakdown.push({
      source: "otx",
      label: "AlienVault OTX",
      points: otxPts,
      detail: `Referenced in ${input.otxPulseCount} pulse(s) (×3, max +15)`,
    });
  } else if (input.otxAvailable) {
    scoreBreakdown.push({
      source: "otx",
      label: "AlienVault OTX",
      points: 0,
      detail: "0 threat pulses found",
    });
  }

  if (input.greyNoiseRiot && input.localIocCount === 0 && input.vtMalicious === 0) {
    const before = score;
    score = Math.max(0, score - 25);
    reasons.push("GreyNoise RIOT: Known benign service provider");
    scoreBreakdown.push({
      source: "greynoise",
      label: "GreyNoise RIOT",
      points: score - before,
      detail: "Known benign service provider mitigation (-25)",
    });
  } else if (input.greyNoiseScanner) {
    reasons.push("GreyNoise: Mass internet background scanner");
    scoreBreakdown.push({
      source: "greynoise",
      label: "GreyNoise Scanner",
      points: 0,
      detail: "Mass internet background noise scanner (flagged as noise)",
    });
  }

  const clamped = Math.max(0, Math.min(100, score));

  let verdict: IpVerdict = "unknown";
  if (clamped >= 65 || input.localIocCount > 0 || input.vtMalicious >= 3) {
    verdict = "malicious";
  } else if (clamped >= 25) {
    verdict = "suspicious";
  } else if (input.greyNoiseScanner) {
    verdict = "noise";
  } else if (input.greyNoiseRiot || (clamped === 0 && reasons.length === 0)) {
    verdict = input.greyNoiseRiot ? "benign" : "unknown";
  }

  return { riskScore: clamped, verdict, reasons, scoreBreakdown };
}
