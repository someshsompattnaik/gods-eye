import test from "node:test";
import assert from "node:assert/strict";
import {
  classifyDomainOrHostname,
  extractUniqueIps,
  isValidCidr,
  validateAndClassifyIp,
} from "../security/ip-guard";
import { computeCvePriorityScore, matchesWatchlistRule } from "../scoring/cve-priority";
import { computeIpRiskVerdict } from "../scoring/ip-risk";
import {
  decryptApiKey,
  encryptApiKey,
  generateResetToken,
  hashPassword,
  hashResetToken,
  maskApiKey,
  verifyPassword,
} from "../security/crypto";
import { buildIocsExcelBuffer, defangIndicator } from "../export/excel";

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

test("Domain vs Hostname classification, defanging, and multi-sheet Excel export work cleanly", async () => {
  assert.equal(classifyDomainOrHostname("ndzeywcp.info"), "domain");
  assert.equal(classifyDomainOrHostname("giris.xn--trbnanc-pya4b.ml"), "hostname");
  assert.equal(classifyDomainOrHostname("test.duckdns.org"), "hostname");
  assert.equal(defangIndicator("195.178.110.218"), "195[.]178[.]110[.]218");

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
});
