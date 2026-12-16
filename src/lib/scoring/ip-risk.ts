export type IpVerdict = "malicious" | "suspicious" | "noise" | "benign" | "private" | "unknown";

export interface IpRiskInput {
  localIocCount: number;
  maxLocalConfidence: number;
  abuseConfidenceScore: number;
  abuseTotalReports: number;
  vtMalicious: number;
  vtSuspicious: number;
  internetDbVulnCount: number;
  kevMatchedCount: number;
  otxPulseCount: number;
  greyNoiseRiot: boolean;
  greyNoiseScanner: boolean;
}

export function computeIpRiskVerdict(input: IpRiskInput): {
  riskScore: number;
  verdict: IpVerdict;
  reasons: string[];
} {
  let score = 0;
  const reasons: string[] = [];

  if (input.localIocCount > 0) {
    const boost = Math.max(45, Math.min(65, Math.round(input.maxLocalConfidence * 0.65)));
    score += boost;
    reasons.push(`Matched ${input.localIocCount} active threat feed IOC(s)`);
  }

  if (input.abuseConfidenceScore > 0) {
    score += Math.round((input.abuseConfidenceScore / 100) * 40);
    if (input.abuseConfidenceScore >= 25) {
      reasons.push(
        `AbuseIPDB confidence ${input.abuseConfidenceScore}% (${input.abuseTotalReports} reports)`
      );
    }
  }

  if (input.vtMalicious > 0 || input.vtSuspicious > 0) {
    const vtBoost = Math.min(45, input.vtMalicious * 8 + input.vtSuspicious * 3);
    score += vtBoost;
    reasons.push(`VirusTotal flagged by ${input.vtMalicious} malicious / ${input.vtSuspicious} suspicious engines`);
  }

  if (input.kevMatchedCount > 0) {
    score += 25;
    reasons.push(`Host exposes ${input.kevMatchedCount} CISA KEV exploited CVE(s)`);
  } else if (input.internetDbVulnCount > 0) {
    score += Math.min(15, input.internetDbVulnCount * 3);
    reasons.push(`Shodan InternetDB lists ${input.internetDbVulnCount} known CVE(s)`);
  }

  if (input.otxPulseCount > 0) {
    score += Math.min(15, input.otxPulseCount * 3);
    reasons.push(`Referenced in ${input.otxPulseCount} AlienVault OTX pulse(s)`);
  }

  if (input.greyNoiseRiot && input.localIocCount === 0 && input.vtMalicious === 0) {
    score = Math.max(0, score - 25);
    reasons.push("GreyNoise RIOT: Known benign service provider");
  } else if (input.greyNoiseScanner) {
    reasons.push("GreyNoise: Mass internet background scanner");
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

  return { riskScore: clamped, verdict, reasons };
}
