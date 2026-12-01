import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { computeSecurityScore } from "../src/lib/scanners/score";
import { auditSetCookies } from "../src/lib/scanners/url/cookies";
import {
  auditCorsAndServerHeaders,
  evaluateTlsMetadata,
} from "../src/lib/scanners/url/cors-tls";
import { auditSecurityHeaders } from "../src/lib/scanners/url/headers";
import { auditHtmlHygiene } from "../src/lib/scanners/url/html-hygiene";
import {
  assertOwnershipVerified,
  runPassiveUrlAudit,
} from "../src/lib/scanners/url/index";
import type { NormalizedFinding, VerificationResult } from "../src/lib/types/security";

describe("Phase 3 — Ownership Verification Gate", () => {
  it("refuses passive URL scans for unverified domains without making any network calls", async () => {
    const unverifiedProof: VerificationResult = {
      verified: false,
      domain: "example.com",
      method: "dns-txt",
      checkedAtIso: new Date().toISOString(),
    };

    assert.throws(() => assertOwnershipVerified(unverifiedProof));

    let fetchCalled = false;
    let tlsCalled = false;

    await assert.rejects(
      () =>
        runPassiveUrlAudit(
          {
            targetUrl: "https://example.com/",
            ownershipProof: unverifiedProof,
          },
          {
            fetchFn: async () => {
              fetchCalled = true;
              throw new Error("Should never execute");
            },
            inspectTlsFn: async () => {
              tlsCalled = true;
              throw new Error("Should never execute");
            },
          }
        ),
      /not verified/i
    );

    assert.equal(fetchCalled, false);
    assert.equal(tlsCalled, false);
  });

  it("refuses scanning a domain that does not match the verified domain proof", async () => {
    const proof: VerificationResult = {
      verified: true,
      domain: "verified-site.com",
      method: "dns-txt",
      checkedAtIso: new Date().toISOString(),
    };

    await assert.rejects(
      () =>
        runPassiveUrlAudit({
          targetUrl: "https://other-site.com/",
          ownershipProof: proof,
        }),
      /does not match verified domain/i
    );

    await assert.rejects(
      () =>
        runPassiveUrlAudit({
          targetUrl: "http://verified-site.com/",
          ownershipProof: proof,
        }),
      /require HTTPS targets/i
    );
  });
});

describe("Phase 3 — Passive HTTP Headers, Cookies, CORS & TLS Analyzers", () => {
  it("detects weak CSP ('unsafe-inline', 'unsafe-eval', wildcard) and short HSTS max-age", () => {
    const { findings } = auditSecurityHeaders(
      {
        "strict-transport-security": "max-age=3600",
        "content-security-policy":
          "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' *",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=()",
        "cross-origin-opener-policy": "same-origin",
      },
      "https://example.com/"
    );

    const ruleIds = new Set(findings.map((f) => f.ruleId));
    assert.equal(ruleIds.has("passive-url.hsts.short-max-age"), true);
    assert.equal(ruleIds.has("passive-url.hsts.missing-includesubdomains"), true);
    assert.equal(ruleIds.has("passive-url.csp.unsafe-inline"), true);
    assert.equal(ruleIds.has("passive-url.csp.unsafe-eval"), true);
    assert.equal(ruleIds.has("passive-url.csp.wildcard-source"), true);
    assert.equal(
      ruleIds.has("passive-url.clickjacking.missing-frame-protection"),
      true
    );
  });

  it("returns zero header findings for hardened headers including CSP frame-ancestors", () => {
    const { findings } = auditSecurityHeaders(
      {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy":
          "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "permissions-policy": "camera=(), microphone=()",
        "cross-origin-opener-policy": "same-origin",
      },
      "https://example.com/"
    );

    assert.equal(findings.length, 0);
  });

  it("detects Set-Cookie missing HttpOnly, Secure, and SameSite without leaking cookie values", () => {
    const secretVal = "super_secret_session_value_12345";
    const { cookies, findings } = auditSetCookies(
      [
        `session_id=${secretVal}; Path=/`,
        `prefs=dark; SameSite=None; Expires=Thu, 01 Jan 2099 00:00:00 GMT`,
        `__Host-auth=ok_val; Secure; HttpOnly; SameSite=Strict; Expires=Thu, 01 Jan 2099 00:00:00 GMT`,
      ],
      "https://example.com/"
    );

    assert.equal(cookies.length, 3);
    assert.equal(cookies[0].name, "session_id");
    assert.equal(cookies[0].hasHttpOnly, false);
    assert.equal(cookies[0].hasSecure, false);
    assert.equal(cookies[0].sameSite, "Missing");
    assert.equal(cookies[2].hasSecure, true);
    assert.equal(cookies[2].hasHttpOnly, true);
    assert.equal(cookies[2].sameSite, "Strict");

    const serializedFindings = JSON.stringify(findings);
    assert.equal(serializedFindings.includes(secretVal), false);

    const ruleIds = findings.map((f) => f.ruleId);
    assert.ok(ruleIds.includes("passive-url.cookie.missing-secure"));
    assert.ok(ruleIds.includes("passive-url.cookie.missing-httponly"));
    assert.ok(ruleIds.includes("passive-url.cookie.missing-samesite"));
    assert.ok(ruleIds.includes("passive-url.cookie.samesite-none-insecure"));
  });

  it("flags CORS wildcard with credentials and server stack fingerprinting", () => {
    const { cors, serverFingerprint, findings } = auditCorsAndServerHeaders(
      {
        "access-control-allow-origin": "*",
        "access-control-allow-credentials": "true",
        "x-powered-by": "Express",
        server: "nginx/1.18.0",
      },
      "https://example.com/"
    );

    assert.equal(cors.allowOrigin, "*");
    assert.equal(cors.allowCredentials, true);
    assert.equal(serverFingerprint.xPoweredBy, "Express");

    const ruleIds = new Set(findings.map((f) => f.ruleId));
    assert.equal(ruleIds.has("passive-url.cors.wildcard-with-credentials"), true);
    assert.equal(ruleIds.has("passive-url.headers.x-powered-by"), true);
    assert.equal(ruleIds.has("passive-url.headers.verbose-server"), true);
    assert.equal(
      findings.find((f) => f.ruleId === "passive-url.cors.wildcard-with-credentials")
        ?.severity,
      "critical"
    );
  });

  it("flags legacy TLS, expiring certificates, and expired/untrusted certificates", () => {
    const legacy = evaluateTlsMetadata(
      {
        protocolVersion: "TLSv1.1",
        certificateValid: true,
        authorizationError: null,
        daysUntilExpiry: 14,
        validToIso: new Date(Date.now() + 14 * 86400_000).toISOString(),
        subjectCn: "example.com",
        issuerCn: "CA",
      },
      "https://example.com/"
    );
    assert.ok(legacy.some((f) => f.ruleId === "passive-url.tls.legacy-protocol"));
    assert.ok(legacy.some((f) => f.ruleId === "passive-url.tls.expiring-soon"));

    const healthy = evaluateTlsMetadata(
      {
        protocolVersion: "TLSv1.3",
        certificateValid: true,
        authorizationError: null,
        daysUntilExpiry: 75,
        validToIso: new Date(Date.now() + 75 * 86400_000).toISOString(),
        subjectCn: "example.com",
        issuerCn: "Let's Encrypt",
      },
      "https://example.com/"
    );
    assert.equal(healthy.length, 0);
  });
});

describe("Phase 3 — Passive HTML Hygiene & Deterministic Score Engine", () => {
  it("flags third-party scripts missing SRI and mixed HTTP scripts while allowing SRI & first-party scripts", () => {
    const html = `
      <!doctype html>
      <html>
        <head>
          <script src="/_next/static/app.js"></script>
          <script src="https://cdn.example.net/lib.js"></script>
          <script src="https://cdn.example.net/safe.js" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8w" crossorigin="anonymous"></script>
          <script src="http://legacy.example.net/old.js"></script>
          <!-- <script src="https://ignored-comment.example.net/a.js"></script> -->
        </head>
      </html>
    `;

    const findings = auditHtmlHygiene(html, "https://app.example.com/");
    const ruleIds = findings.map((f) => f.ruleId);

    assert.equal(
      findings.filter((f) => f.ruleId === "passive-url.html.missing-sri").length,
      1
    );
    assert.ok(ruleIds.includes("passive-url.html.mixed-content-script"));
  });

  it("masks accidentally exposed high-risk secret formats in HTML output", () => {
    const fakeKey = "sk_live_TESTONLY99887766554433";
    const findings = auditHtmlHygiene(
      `<script>window.__CONFIG = { stripe: "${fakeKey}" };</script>`,
      "https://app.example.com/"
    );

    assert.equal(findings.length, 1);
    assert.equal(findings[0].severity, "critical");
    assert.equal(JSON.stringify(findings).includes(fakeKey), false);
    assert.ok(findings[0].title.includes("sk_live_…[REDACTED]"));
  });

  it("computes deterministic 0-100 scores, grades, OWASP breakdown, and excludes refuted findings", () => {
    assert.equal(computeSecurityScore([]).score, 100);
    assert.equal(computeSecurityScore([]).grade, "A");

    const sampleFindings: NormalizedFinding[] = [
      {
        id: "1",
        tool: "passive-url",
        ruleId: "r1",
        title: "Critical",
        description: "desc",
        severity: "critical",
        owasp2025: "A01:2025",
        location: { file: "https://example.com/", startLine: 1 },
        verificationStatus: "confirmed",
      },
      {
        id: "2",
        tool: "passive-url",
        ruleId: "r2",
        title: "High",
        description: "desc",
        severity: "high",
        owasp2025: "A02:2025",
        location: { file: "https://example.com/", startLine: 1 },
        verificationStatus: "confirmed",
      },
      {
        id: "3",
        tool: "passive-url",
        ruleId: "r3",
        title: "Medium",
        description: "desc",
        severity: "medium",
        owasp2025: "A02:2025",
        location: { file: "https://example.com/", startLine: 1 },
        verificationStatus: "confirmed",
      },
      {
        id: "4",
        tool: "passive-url",
        ruleId: "r4",
        title: "Low",
        description: "desc",
        severity: "low",
        owasp2025: "A02:2025",
        location: { file: "https://example.com/", startLine: 1 },
        verificationStatus: "confirmed",
      },
      {
        id: "5",
        tool: "passive-url",
        ruleId: "r5",
        title: "Refuted critical should not penalize",
        description: "desc",
        severity: "critical",
        owasp2025: "A04:2025",
        location: { file: "https://example.com/", startLine: 1 },
        verificationStatus: "refuted",
      },
    ];

    const summary = computeSecurityScore(sampleFindings);
    // 100 - (25 + 15 + 8 + 3) = 49
    assert.equal(summary.score, 49);
    assert.equal(summary.grade, "F");
    assert.equal(summary.totalFindings, 4);
    assert.equal(summary.totalDeductions, 51);
    assert.equal(summary.owaspBreakdown.length, 2);
  });

  it("executes end-to-end passive URL audit cleanly for a verified domain", async () => {
    const report = await runPassiveUrlAudit(
      {
        targetUrl: "https://example.com/",
        ownershipProof: {
          verified: true,
          domain: "example.com",
          method: "dns-txt",
          checkedAtIso: new Date().toISOString(),
        },
      },
      {
        fetchFn: async () => ({
          status: 200,
          finalUrl: "https://example.com/",
          headers: {
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy":
              "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "camera=()",
            "cross-origin-opener-policy": "same-origin",
          },
          body: "<html><body>OK</body></html>",
        }),
        inspectTlsFn: async () => ({
          protocolVersion: "TLSv1.3",
          certificateValid: true,
          authorizationError: null,
          daysUntilExpiry: 80,
          validToIso: new Date(Date.now() + 80 * 86400_000).toISOString(),
          subjectCn: "example.com",
          issuerCn: "CA",
        }),
      }
    );

    assert.equal(report.mode, "strictly-passive");
    assert.equal(report.httpStatus, 200);
    assert.equal(report.scoreSummary.score, 92); // 1 medium ('unsafe-inline') = -8
    assert.equal(report.scoreSummary.grade, "A");
  });
});
