import type { NormalizedFinding } from "../../types/security";

const MIN_HSTS_MAX_AGE_SECONDS = 15_552_000; // 180 days

export const TRACKED_SECURITY_HEADERS = [
  "strict-transport-security",
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
  "cross-origin-opener-policy",
] as const;

export function normalizeResponseHeaders(
  rawHeaders: Record<string, string | string[] | undefined>
): Record<string, string> {
  const normalized: Record<string, string> = {};
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (value === undefined) continue;
    const lowerKey = key.toLowerCase();
    normalized[lowerKey] = Array.isArray(value) ? value.join(", ") : value;
  }
  return normalized;
}

export function extractTrackedHeadersSnapshot(
  headers: Record<string, string>
): Record<string, string | null> {
  const snapshot: Record<string, string | null> = {};
  for (const name of TRACKED_SECURITY_HEADERS) {
    snapshot[name] = headers[name] ?? null;
  }
  return snapshot;
}

export function parseCspDirectives(cspHeader: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  const parts = cspHeader
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean);

  for (const part of parts) {
    const tokens = part.split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const directiveName = tokens[0].toLowerCase();
    const sources = tokens.slice(1).map((t) => t.toLowerCase());
    if (!directives.has(directiveName)) {
      directives.set(directiveName, sources);
    }
  }

  return directives;
}

/**
 * Passively audits HTTP security headers on a verified domain's root response.
 */
export function auditSecurityHeaders(
  rawHeaders: Record<string, string | string[] | undefined>,
  targetUrl: string
): {
  headersPresent: Record<string, string | null>;
  findings: NormalizedFinding[];
} {
  const headers = normalizeResponseHeaders(rawHeaders);
  const headersPresent = extractTrackedHeadersSnapshot(headers);
  const findings: NormalizedFinding[] = [];

  // 1. Strict-Transport-Security (HSTS)
  const hsts = headers["strict-transport-security"];
  if (!hsts) {
    findings.push({
      id: "passive-url:hsts-missing",
      tool: "passive-url",
      ruleId: "passive-url.hsts.missing",
      title: "Missing Strict-Transport-Security (HSTS) header",
      description:
        "The HTTPS response omits Strict-Transport-Security, allowing downgrade or first-visit plaintext HTTP connections.",
      severity: "high",
      owasp2025: "A02:2025",
      cweId: "CWE-319",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Set `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all HTTPS responses.",
    });
  } else {
    const maxAgeMatch = /max-age\s*=\s*(\d+)/i.exec(hsts);
    const maxAge = maxAgeMatch ? Number.parseInt(maxAgeMatch[1], 10) : 0;
    if (!maxAgeMatch || maxAge < MIN_HSTS_MAX_AGE_SECONDS) {
      findings.push({
        id: "passive-url:hsts-short-max-age",
        tool: "passive-url",
        ruleId: "passive-url.hsts.short-max-age",
        title: "HSTS max-age is shorter than 180 days",
        description: `Observed Strict-Transport-Security "${hsts}" uses max-age=${maxAge}s, below the recommended 15552000s (180 days) minimum.`,
        severity: "medium",
        owasp2025: "A02:2025",
        cweId: "CWE-319",
        location: { file: targetUrl, startLine: 1 },
        verificationStatus: "confirmed",
        remediationSummary:
          "Increase HSTS `max-age` to at least `31536000` (1 year).",
      });
    }

    if (!/\bincludeSubDomains\b/i.test(hsts)) {
      findings.push({
        id: "passive-url:hsts-no-subdomains",
        tool: "passive-url",
        ruleId: "passive-url.hsts.missing-includesubdomains",
        title: "HSTS omits includeSubDomains directive",
        description: `Observed Strict-Transport-Security "${hsts}" does not cover subdomains with HSTS.`,
        severity: "low",
        owasp2025: "A02:2025",
        cweId: "CWE-319",
        location: { file: targetUrl, startLine: 1 },
        verificationStatus: "confirmed",
        remediationSummary:
          "Append `; includeSubDomains` once all subdomains support HTTPS.",
      });
    }
  }

  // 2. Content-Security-Policy (CSP)
  const csp = headers["content-security-policy"];
  const cspDirectives = csp ? parseCspDirectives(csp) : null;

  if (!csp || !cspDirectives) {
    findings.push({
      id: "passive-url:csp-missing",
      tool: "passive-url",
      ruleId: "passive-url.csp.missing",
      title: "Missing Content-Security-Policy (CSP) header",
      description:
        "No Content-Security-Policy header was returned, removing browser defense-in-depth against XSS and unauthorized script execution.",
      severity: "high",
      owasp2025: "A02:2025",
      cweId: "CWE-693",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Configure a strict CSP with `default-src 'self'`, nonce- or hash-based `script-src`, and `frame-ancestors 'none'`.",
    });
  } else {
    const scriptDirectiveName = cspDirectives.has("script-src")
      ? "script-src"
      : "default-src";
    const scriptSources = cspDirectives.get(scriptDirectiveName) ?? [];

    if (scriptSources.includes("'unsafe-inline'")) {
      findings.push({
        id: "passive-url:csp-unsafe-inline",
        tool: "passive-url",
        ruleId: "passive-url.csp.unsafe-inline",
        title: `CSP ${scriptDirectiveName} permits 'unsafe-inline'`,
        description: `Content-Security-Policy allows 'unsafe-inline' in ${scriptDirectiveName}, weakening XSS mitigation.`,
        severity: "medium",
        owasp2025: "A05:2025",
        cweId: "CWE-79",
        location: { file: targetUrl, startLine: 1 },
        verificationStatus: "confirmed",
        remediationSummary:
          "Replace `'unsafe-inline'` in `script-src` with cryptographic nonces or SHA-256 script hashes.",
      });
    }

    if (scriptSources.includes("'unsafe-eval'")) {
      findings.push({
        id: "passive-url:csp-unsafe-eval",
        tool: "passive-url",
        ruleId: "passive-url.csp.unsafe-eval",
        title: `CSP ${scriptDirectiveName} permits 'unsafe-eval'`,
        description: `Content-Security-Policy allows 'unsafe-eval' in ${scriptDirectiveName}, enabling dynamic string-to-code execution.`,
        severity: "medium",
        owasp2025: "A05:2025",
        cweId: "CWE-95",
        location: { file: targetUrl, startLine: 1 },
        verificationStatus: "confirmed",
        remediationSummary:
          // koshik-ignore-next-line koshik.sast.eval-usage koshik.sast.new-function
          "Remove `'unsafe-eval'` from `script-src` and eliminate `eval()` / `new Function()` usage.",
      });
    }

    if (
      scriptSources.includes("*") ||
      scriptSources.includes("https:") ||
      scriptSources.includes("http:")
    ) {
      findings.push({
        id: "passive-url:csp-wildcard",
        tool: "passive-url",
        ruleId: "passive-url.csp.wildcard-source",
        title: `CSP ${scriptDirectiveName} uses wildcard source`,
        description: `Content-Security-Policy ${scriptDirectiveName} allows overly broad wildcard/scheme sources (${scriptSources.join(" ")}).`,
        severity: "high",
        owasp2025: "A02:2025",
        cweId: "CWE-693",
        location: { file: targetUrl, startLine: 1 },
        verificationStatus: "confirmed",
        remediationSummary:
          "Restrict `script-src` to `'self'` and explicit trusted script origins.",
      });
    }
  }

  // 3. Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
  const xfo = headers["x-frame-options"]?.trim().toUpperCase();
  const frameAncestors = cspDirectives?.get("frame-ancestors");
  const hasSafeFrameAncestors =
    Boolean(frameAncestors && frameAncestors.length > 0) &&
    !frameAncestors!.includes("*");

  if (!hasSafeFrameAncestors && !xfo) {
    findings.push({
      id: "passive-url:clickjacking-missing",
      tool: "passive-url",
      ruleId: "passive-url.clickjacking.missing-frame-protection",
      title: "Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
      description:
        "Neither X-Frame-Options nor a restrictive CSP frame-ancestors directive is set.",
      severity: "medium",
      owasp2025: "A02:2025",
      cweId: "CWE-1021",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Set `X-Frame-Options: DENY` (or `SAMEORIGIN`) and CSP `frame-ancestors 'none'`.",
    });
  } else if (xfo && xfo !== "DENY" && xfo !== "SAMEORIGIN") {
    findings.push({
      id: "passive-url:xfo-weak",
      tool: "passive-url",
      ruleId: "passive-url.clickjacking.weak-xfo",
      title: "Weak or non-standard X-Frame-Options value",
      description: `Observed X-Frame-Options "${xfo}" is not DENY or SAMEORIGIN.`,
      severity: "low",
      owasp2025: "A02:2025",
      cweId: "CWE-1021",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Use `X-Frame-Options: DENY` and enforce framing via CSP `frame-ancestors`.",
    });
  }

  // 4. X-Content-Type-Options
  const xcto = headers["x-content-type-options"]?.trim().toLowerCase();
  if (xcto !== "nosniff") {
    findings.push({
      id: "passive-url:xcto-missing",
      tool: "passive-url",
      ruleId: "passive-url.xcto.missing-nosniff",
      title: "Missing X-Content-Type-Options: nosniff header",
      description:
        "Without X-Content-Type-Options: nosniff, browsers may MIME-sniff responses into executable content.",
      severity: "medium",
      owasp2025: "A02:2025",
      cweId: "CWE-16",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary: "Set `X-Content-Type-Options: nosniff`.",
    });
  }

  // 5. Referrer-Policy
  const referrerPolicy = headers["referrer-policy"]?.trim().toLowerCase();
  if (!referrerPolicy) {
    findings.push({
      id: "passive-url:referrer-policy-missing",
      tool: "passive-url",
      ruleId: "passive-url.referrer-policy.missing",
      title: "Missing Referrer-Policy header",
      description:
        "No Referrer-Policy header is present to constrain URL query/path leakage to third-party origins.",
      severity: "low",
      owasp2025: "A02:2025",
      cweId: "CWE-200",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
    });
  } else if (referrerPolicy.includes("unsafe-url")) {
    findings.push({
      id: "passive-url:referrer-policy-unsafe",
      tool: "passive-url",
      ruleId: "passive-url.referrer-policy.unsafe",
      title: "Unsafe Referrer-Policy (unsafe-url)",
      description:
        "Referrer-Policy is set to unsafe-url, sending full URLs including query parameters to third parties.",
      severity: "medium",
      owasp2025: "A02:2025",
      cweId: "CWE-200",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Change `Referrer-Policy` to `strict-origin-when-cross-origin`.",
    });
  }

  // 6. Permissions-Policy
  if (!headers["permissions-policy"]) {
    findings.push({
      id: "passive-url:permissions-policy-missing",
      tool: "passive-url",
      ruleId: "passive-url.permissions-policy.missing",
      title: "Missing Permissions-Policy header",
      description:
        "Permissions-Policy is absent; browser features such as camera, microphone, and geolocation are not explicitly restricted.",
      severity: "low",
      owasp2025: "A02:2025",
      cweId: "CWE-693",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Add `Permissions-Policy: camera=(), microphone=(), geolocation=()`.",
    });
  }

  // 7. Cross-Origin-Opener-Policy (COOP)
  const coop = headers["cross-origin-opener-policy"]?.trim().toLowerCase();
  if (coop !== "same-origin" && coop !== "same-origin-allow-popups") {
    findings.push({
      id: "passive-url:coop-missing",
      tool: "passive-url",
      ruleId: "passive-url.coop.missing",
      title: "Missing Cross-Origin-Opener-Policy (COOP) isolation header",
      description:
        "Cross-Origin-Opener-Policy is not set to same-origin (or same-origin-allow-popups), leaving browsing context isolation unconfigured.",
      severity: "low",
      owasp2025: "A02:2025",
      cweId: "CWE-346",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Set `Cross-Origin-Opener-Policy: same-origin` when cross-origin window popups are not needed.",
    });
  }

  return { headersPresent, findings };
}
