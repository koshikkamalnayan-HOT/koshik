import type { NormalizedFinding } from "../../types/security";

export interface CookieAuditSummary {
  name: string;
  hasSecure: boolean;
  hasHttpOnly: boolean;
  sameSite: "Strict" | "Lax" | "None" | "Missing";
  isSessionSensitive: boolean;
}

const SENSITIVE_COOKIE_NAME_RE =
  /(session|sess|sid|auth|token|jwt|access|refresh|csrf|__host-|__secure-|next-auth|connect\.sid|sb-)/i;

/**
 * Splits Set-Cookie header input into individual cookie header lines without
 * breaking on commas inside `Expires=Thu, 01 Jan 1970 ...` attributes.
 */
export function splitSetCookieHeaders(
  rawSetCookie: string | string[] | undefined
): string[] {
  if (!rawSetCookie) return [];
  if (Array.isArray(rawSetCookie)) {
    return rawSetCookie.map((item) => item.trim()).filter(Boolean);
  }
  return rawSetCookie
    .split(/,\s*(?=[A-Za-z0-9_!#$%&'*+.^`|~-]+=)/)
    .map((item) => item.trim())
    .filter(Boolean);
}

/**
 * Parses Set-Cookie headers and flags missing Secure, HttpOnly, or SameSite
 * protections. Never stores or exposes cookie values in output or findings.
 */
export function auditSetCookies(
  rawSetCookie: string | string[] | undefined,
  targetUrl: string
): {
  cookies: CookieAuditSummary[];
  findings: NormalizedFinding[];
} {
  const headerLines = splitSetCookieHeaders(rawSetCookie);
  const cookies: CookieAuditSummary[] = [];
  const findings: NormalizedFinding[] = [];

  for (const [index, line] of headerLines.entries()) {
    const segments = line
      .split(";")
      .map((s) => s.trim())
      .filter(Boolean);
    if (segments.length === 0) continue;

    const eqIdx = segments[0].indexOf("=");
    if (eqIdx <= 0) continue;

    const cookieName = segments[0].slice(0, eqIdx).trim();
    const isSessionSensitive = SENSITIVE_COOKIE_NAME_RE.test(cookieName);

    let hasSecure = false;
    let hasHttpOnly = false;
    let sameSite: CookieAuditSummary["sameSite"] = "Missing";

    for (const attr of segments.slice(1)) {
      const lower = attr.toLowerCase();
      if (lower === "secure") {
        hasSecure = true;
      } else if (lower === "httponly") {
        hasHttpOnly = true;
      } else if (lower.startsWith("samesite=")) {
        const val = lower.slice("samesite=".length).trim();
        if (val === "strict") sameSite = "Strict";
        else if (val === "lax") sameSite = "Lax";
        else if (val === "none") sameSite = "None";
      }
    }

    cookies.push({
      name: cookieName,
      hasSecure,
      hasHttpOnly,
      sameSite,
      isSessionSensitive,
    });

    if (sameSite === "None" && !hasSecure) {
      findings.push({
        id: `passive-url:cookie-samesite-none-insecure:${cookieName}:${index}`,
        tool: "passive-url",
        ruleId: "passive-url.cookie.samesite-none-insecure",
        title: `Cookie "${cookieName}" sets SameSite=None without Secure`,
        description: `Set-Cookie "${cookieName}" specifies SameSite=None without the Secure attribute, which violates browser transport rules.`,
        severity: "high",
        owasp2025: "A02:2025",
        cweId: "CWE-614",
        location: { file: targetUrl, startLine: 1 },
        verificationStatus: "confirmed",
        remediationSummary:
          "Always pair `SameSite=None` with `Secure`, or prefer `SameSite=Lax` / `SameSite=Strict`.",
      });
    } else if (!hasSecure) {
      findings.push({
        id: `passive-url:cookie-missing-secure:${cookieName}:${index}`,
        tool: "passive-url",
        ruleId: "passive-url.cookie.missing-secure",
        title: `Cookie "${cookieName}" missing Secure attribute`,
        description: `Cookie "${cookieName}" can be transmitted over unencrypted HTTP because the Secure flag is absent.`,
        severity: isSessionSensitive ? "high" : "medium",
        owasp2025: "A04:2025",
        cweId: "CWE-614",
        location: { file: targetUrl, startLine: 1 },
        verificationStatus: "confirmed",
        remediationSummary: "Add the `Secure` attribute to `Set-Cookie`.",
      });
    }

    if (!hasHttpOnly) {
      findings.push({
        id: `passive-url:cookie-missing-httponly:${cookieName}:${index}`,
        tool: "passive-url",
        ruleId: "passive-url.cookie.missing-httponly",
        title: `Cookie "${cookieName}" missing HttpOnly attribute`,
        description: `Cookie "${cookieName}" is readable via document.cookie JavaScript, increasing session theft impact if XSS occurs.`,
        severity: isSessionSensitive ? "high" : "low",
        owasp2025: "A07:2025",
        cweId: "CWE-1004",
        location: { file: targetUrl, startLine: 1 },
        verificationStatus: "confirmed",
        remediationSummary:
          "Add the `HttpOnly` flag unless the cookie must be explicitly read by client scripts.",
      });
    }

    if (sameSite === "Missing") {
      findings.push({
        id: `passive-url:cookie-missing-samesite:${cookieName}:${index}`,
        tool: "passive-url",
        ruleId: "passive-url.cookie.missing-samesite",
        title: `Cookie "${cookieName}" missing SameSite attribute`,
        description: `Cookie "${cookieName}" omits an explicit SameSite policy (Lax or Strict) for CSRF defense-in-depth.`,
        severity: isSessionSensitive ? "medium" : "low",
        owasp2025: "A02:2025",
        cweId: "CWE-1275",
        location: { file: targetUrl, startLine: 1 },
        verificationStatus: "confirmed",
        remediationSummary:
          "Explicitly set `SameSite=Lax` (or `SameSite=Strict` for sensitive cookies).",
      });
    }
  }

  return { cookies, findings };
}
