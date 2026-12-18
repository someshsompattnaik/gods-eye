import test from "node:test";
import assert from "node:assert/strict";
import {
  analyzeHostWithPsl,
  classifyDomainOrHostname,
  extractUniqueIps,
  isValidCidr,
  validateAndClassifyIp,
} from "../security/ip-guard";
import { computeCvePriorityScore, matchesWatchlistRule } from "../scoring/cve-priority";
import { computeIpRiskVerdict } from "../scoring/ip-risk";
import {
  createSignupToken,
  decryptApiKey,
  encryptApiKey,
  generateResetToken,
  hashPassword,
  hashResetToken,
  maskApiKey,
  verifyPassword,
  verifySignupToken,
} from "../security/crypto";
import { buildIocsExcelBuffer, defangIndicator } from "../export/excel";
import { buildCveAdvisoryPdfBuffer } from "../export/pdf";
import { buildCveAdvisoryDocxBuffer } from "../export/word";
import { validateRegistrableEmail } from "../security/email-guard";
import { resolveHashPresentation } from "../utils";
import {
  getSeverityColor,
  getSourceColor,
  getVerdictColor,
  parseDashboardRange,
  SEVERITY_COLORS,
  SOURCE_COLORS,
} from "../analytics/colors";

test("IP guard blocks RFC1918, loopback, metadata, and IPv4-mapped private IPs", () => {
  const priv = validateAndClassifyIp("10.12.4.5");
  assert.equal(priv.valid, true);
  assert.equal(priv.isPrivateOrReserved, true);

  const meta = validateAndClassifyIp("169.254.169.254");
  assert.equal(meta.valid, true);
  assert.equal(meta.isPrivateOrReserved, true);

  const mapped = validateAndClassifyIp("::ffff:192.168.1.10");
  assert.equal(mapped.valid, true);
  assert.equal(mapped.isPrivateOrReserved, true);

  const pubWithPort = validateAndClassifyIp("185.220.101.1:443");
  assert.equal(pubWithPort.valid, true);
  assert.equal(pubWithPort.normalized, "185.220.101.1");
  assert.equal(pubWithPort.isPrivateOrReserved, false);

  assert.equal(validateAndClassifyIp("not-an-ip").valid, false);
  assert.equal(isValidCidr("1.10.16.0/20"), true);
  assert.equal(isValidCidr("1.10.16.0/99"), false);
});

test("extractUniqueIps parses raw firewall logs and deduplicates up to limit", () => {
  const log = `
    SRC=185.220.101.1 DST=10.0.0.5 PROTO=TCP
    SRC=185.220.101.1 DST=10.0.0.5 PROTO=TCP
    allow 8.8.8.8 and 1.1.1.1
  `;
  const ips = extractUniqueIps(log, 25);
  assert.deepEqual(ips, ["185.220.101.1", "10.0.0.5", "8.8.8.8", "1.1.1.1"]);
});

test("CVE priority score combines CVSS, KEV, ransomware, and EPSS", () => {
  const criticalKev = computeCvePriorityScore({
    cvssScore: 9.8,
    isKev: true,
    kevRansomware: true,
    epssScore: 0.9,
  });
  assert.equal(criticalKev, 97.2);

  const mediumNonKev = computeCvePriorityScore({
    cvssScore: 5.0,
    isKev: false,
    kevRansomware: false,
    epssScore: 0.05,
  });
  assert.equal(mediumNonKev, 21);
});

test("Watchlist matcher respects vendor, product, KEV, and CVSS filters", () => {
  const cve = {
    cveId: "CVE-2026-9999",
    description: "Remote code execution in Fortinet FortiOS SSL VPN",
    cvssV3Score: 9.8,
    cvssV4Score: null,
    isKev: true,
    vendors: ["fortinet"],
    products: ["fortios"],
    cpes: [{ criteria: "cpe:2.3:o:fortinet:fortios:7.2.0:*:*:*:*:*:*:*", vendor: "fortinet", product: "fortios" }],
  };

  assert.equal(
    matchesWatchlistRule(cve, {
      matchType: "vendor",
      pattern: "fortinet",
      minCvss: 7.0,
      kevOnly: true,
      enabled: true,
    }),
    true
  );

  assert.equal(
    matchesWatchlistRule(cve, {
      matchType: "product",
      pattern: "nginx",
      minCvss: 7.0,
      kevOnly: false,
      enabled: true,
    }),
    false
  );
});

test("IP risk engine classifies local IOC hits as malicious and GreyNoise RIOT as benign", () => {
  const mal = computeIpRiskVerdict({
    localIocCount: 1,
    maxLocalConfidence: 90,
    abuseConfidenceScore: 80,
    abuseTotalReports: 45,
    vtMalicious: 4,
    vtSuspicious: 1,
    internetDbVulnCount: 2,
    kevMatchedCount: 1,
    otxPulseCount: 2,
    greyNoiseRiot: false,
    greyNoiseScanner: false,
  });
  assert.equal(mal.verdict, "malicious");
  assert.equal(mal.riskScore, 100);

  const malBreakdownTest = computeIpRiskVerdict({
    localIocCount: 1,
    maxLocalConfidence: 100,
    localIocSources: ["threatfox"],
    abuseConfidenceScore: 0,
    abuseTotalReports: 0,
    abuseAvailable: true,
    vtMalicious: 0,
    vtSuspicious: 0,
    internetDbVulnCount: 0,
    kevMatchedCount: 0,
    otxPulseCount: 0,
    greyNoiseRiot: false,
    greyNoiseScanner: false,
  });
  assert.equal(malBreakdownTest.riskScore, 65);
  assert.equal(malBreakdownTest.verdict, "malicious");
  assert.equal(
    malBreakdownTest.scoreBreakdown.find((b) => b.source === "local_feeds")?.points,
    65
  );
  assert.equal(
    malBreakdownTest.scoreBreakdown.find((b) => b.source === "abuseipdb")?.points,
    0
  );

  const riot = computeIpRiskVerdict({
    localIocCount: 0,
    maxLocalConfidence: 0,
    abuseConfidenceScore: 0,
    abuseTotalReports: 0,
    vtMalicious: 0,
    vtSuspicious: 0,
    internetDbVulnCount: 0,
    kevMatchedCount: 0,
    otxPulseCount: 0,
    greyNoiseRiot: true,
    greyNoiseScanner: false,
  });
  assert.equal(riot.verdict, "benign");
  assert.equal(riot.riskScore, 0);
});

test("Password scrypt hashing and AES-256-GCM API key vault round-trip cleanly", () => {
  const hash = hashPassword("QuantumPass#2026");
  assert.equal(verifyPassword("QuantumPass#2026", hash), true);
  assert.equal(verifyPassword("wrong-password", hash), false);

  const secret = "vt-live-9876543210abcd";
  const encrypted = encryptApiKey(secret);
  assert.notEqual(encrypted, secret);
  assert.equal(decryptApiKey(encrypted), secret);
  assert.equal(maskApiKey(secret), "••••abcd");

  const { rawToken, tokenHash } = generateResetToken();
  assert.equal(tokenHash, hashResetToken(rawToken));
  assert.notEqual(rawToken, tokenHash);
});

test("Domain vs Hostname PSL classification, export safety, defanging, and Excel export work cleanly", async () => {
  assert.equal(classifyDomainOrHostname("ndzeywcp.info"), "domain");
  assert.equal(classifyDomainOrHostname("evil.co.uk"), "domain");
  assert.equal(classifyDomainOrHostname("giris.xn--trbnanc-pya4b.ml"), "hostname");
  assert.equal(classifyDomainOrHostname("test.duckdns.org"), "hostname");

  // xfinityecure.weebly.com must classify as hostname (not root domain) and blocklist export must not block weebly.com
  const weeblySub = analyzeHostWithPsl("xfinityecure[.]weebly[.]com");
  assert.equal(weeblySub.classification, "hostname");
  assert.equal(weeblySub.rootDomain, "weebly.com");
  assert.equal(weeblySub.isSharedHostingSubdomain, true);
  assert.equal(weeblySub.safeForDomainBlocklist, false);

  const weeblyRoot = analyzeHostWithPsl("weebly.com");
  assert.equal(weeblyRoot.isSharedHostingRoot, true);
  assert.equal(weeblyRoot.safeForDomainBlocklist, false);

  const cleanDomain = analyzeHostWithPsl("ndzeywcp.info");
  assert.equal(cleanDomain.safeForDomainBlocklist, true);

  assert.equal(defangIndicator("195.178.110.218"), "195[.]178[.]110[.]218");
  assert.equal(
    defangIndicator("https://xfinityecure.weebly.com/login"),
    "hxxps://xfinityecure[.]weebly[.]com/login"
  );

  const buf = await buildIocsExcelBuffer({
    section: "all",
    defang: true,
    ipv4Rows: [
      {
        iocType: "ip",
        value: "195.178.110.218",
        source: "blocklist_de",
        threatType: "ssh_bruteforce",
        malwareFamily: null,
        referenceUrl: null,
        metadata: { description: "SSH honeypot" },
      },
    ],
    domainRows: [
      {
        iocType: "domain",
        value: "ndzeywcp.info",
        source: "threatfox",
        threatType: "botnet_cc",
        malwareFamily: null,
        referenceUrl: null,
        metadata: { description: "Malicious domain" },
      },
    ],
    hostnameRows: [
      {
        iocType: "hostname",
        value: "login.evil.com",
        source: "openphish",
        threatType: "phishing",
        malwareFamily: null,
        referenceUrl: null,
        metadata: { description: "Phishing host" },
      },
    ],
    hashRows: [
      {
        iocType: "sha256",
        value: "a".repeat(64),
        source: "malwarebazaar",
        threatType: "malware_sample",
        malwareFamily: "Lumma",
        referenceUrl: "https://bazaar.abuse.ch/sample/" + "a".repeat(64),
        metadata: {
          md5: "b".repeat(32),
          sha1: "c".repeat(40),
          sha256: "a".repeat(64),
          fileName: "dropper.exe",
          description: "Lumma Stealer",
        },
      },
    ],
  });
  assert.ok(buf.byteLength > 2000);
  assert.equal(buf.subarray(0, 2).toString("utf8"), "PK");

  // Bare extension descriptions like "exe" / "zip" must be separated into fileType
  const bareExt = resolveHashPresentation({
    malwareFamily: null,
    threatType: "malware_sample",
    metadata: { description: "exe", fileName: "dropper.exe" },
  });
  assert.equal(bareExt.malwareLabel, "Unclassified Malware");
  assert.equal(bareExt.fileType, "exe");

  const withFamily = resolveHashPresentation({
    malwareFamily: "Mirai",
    threatType: "malware_sample",
    metadata: { description: "Mirai (elf)", fileType: "elf", fileName: "bot.elf" },
  });
  assert.equal(withFamily.malwareLabel, "Mirai");
  assert.equal(withFamily.fileType, "elf");

  const advisorySample = {
    cveId: "CVE-2026-142748",
    title: ".NET Framework Remote Code Execution Vulnerability",
    severity: "CRITICAL",
    cvssScore: 9.8,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    epssScore: 0.998,
    epssPercentile: 0.999,
    priorityScore: 99.2,
    isKev: true,
    kevDateAdded: "2026-12-09",
    kevDueDate: "2026-12-12",
    kevRansomware: true,
    publishedAt: "2026-12-08T00:00:00.000Z",
    lastModifiedAt: "2026-12-17T00:00:00.000Z",
    overview: "Active exploitation of .NET / IIS vulnerability.",
    targetAudience: "Administrators running Windows Server and IIS.",
    vulnerabilityInfo: {
      cve: "CVE-2026-142748",
      name: "NemesIIS",
      component: "Microsoft .NET Framework / IIS",
      cweSummary: "CWE-94 (Code Injection)",
      attackSurface: "Network / Remote · Unauthenticated (PR:N)",
      notes: "CISA KEV Actively Exploited",
    },
    impactedAreas: ["Internet-facing IIS deployments"],
    risksInvolved: ["Unauthenticated remote code execution"],
    affectedVersions: [
      {
        productName: "Microsoft .NET Framework 3.5 AND 4.8",
        affectedVersion: "Prior to fixed build",
        securityUpdate: "KB5137287 — Fixed build 2.0.50727.9192",
      },
    ],
    patchedSummary: "Apply KB5137287 and reboot affected servers.",
    threatDescription: {
      summary: "Code injection flaw in .NET Framework.",
      reconAndHarvesting: "Inspect w3wp.exe spawning cmd.exe or powershell.exe.",
      payloadAndPersistence: "Watch for ASP.NET web shells and unauthorized accounts.",
    },
    remediationSteps: [
      { title: "Apply security updates", detail: "Install KB5137287 immediately." },
    ],
    references: [{ url: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748" }],
    enrichmentSources: ["NVD 2.0", "CISA KEV", "Microsoft MSRC"],
  };

  const docxBuf = await buildCveAdvisoryDocxBuffer(advisorySample);
  assert.ok(docxBuf.byteLength > 4000);
  assert.equal(docxBuf.subarray(0, 2).toString("utf8"), "PK");

  const pdfBuf = await buildCveAdvisoryPdfBuffer(advisorySample);
  assert.ok(pdfBuf.byteLength > 3000);
  assert.equal(pdfBuf.subarray(0, 5).toString("utf8"), "%PDF-");
});

test("Email guard blocks fake, reserved, disposable, and typo domains while allowing valid MX domains", async () => {
  const adminFake = await validateRegistrableEmail("Admin@admin.com", { checkDns: false });
  assert.equal(adminFake.valid, false);

  const exampleFake = await validateRegistrableEmail("user@example.com", { checkDns: false });
  assert.equal(exampleFake.valid, false);

  const disposable = await validateRegistrableEmail("bot@mailinator.com", { checkDns: false });
  assert.equal(disposable.valid, false);

  const typo = await validateRegistrableEmail("user@gmial.com", { checkDns: false });
  assert.equal(typo.valid, false);
  assert.match(typo.reason || "", /gmail\.com/);

  const nonExistent = await validateRegistrableEmail("user@nonexistent-godseye-domain-99999.com");
  assert.equal(nonExistent.valid, false);

  const validGmail = await validateRegistrableEmail("Analyst@Gmail.com");
  assert.equal(validGmail.valid, true);
  assert.equal(validGmail.normalized, "analyst@gmail.com");
});

test("Dashboard analytics range parser and fixed palette consistency", () => {
  assert.equal(parseDashboardRange("24h"), "24h");
  assert.equal(parseDashboardRange("7d"), "7d");
  assert.equal(parseDashboardRange("30d"), "30d");
  assert.equal(parseDashboardRange("90d"), "90d");
  assert.equal(parseDashboardRange("invalid"), "30d");
  assert.equal(parseDashboardRange(null), "30d");

  assert.equal(getSeverityColor("critical"), SEVERITY_COLORS.CRITICAL);
  assert.equal(getSeverityColor("LOW"), SEVERITY_COLORS.LOW);
  assert.equal(getSourceColor("threatfox"), SOURCE_COLORS.threatfox);
  assert.equal(getVerdictColor("MALICIOUS"), "#f43f5e");
});

test("Encrypted signup verification tokens round-trip, reject tampering, and reject expiry", () => {
  const tok = createSignupToken("New.Analyst@Gmail.com", 30);
  const ok = verifySignupToken(tok);
  assert.equal(ok.valid, true);
  if (ok.valid) {
    assert.equal(ok.email, "new.analyst@gmail.com");
  }

  const flipChar = tok[24] === "A" ? "B" : "A";
  const tampered = verifySignupToken(`${tok.slice(0, 24)}${flipChar}${tok.slice(25)}`);
  assert.equal(tampered.valid, false);

  const expired = verifySignupToken(createSignupToken("late@gmail.com", -1));
  assert.equal(expired.valid, false);
});
