import type {
  NormalizedFinding,
  VerificationResult,
} from "../../types/security";
import {
  SsrfBlockedError,
  safeFetchPublicHttps,
  type SafeFetchOptions,
} from "../../verify/ssrf-guard";
import { computeSecurityScore, type SecurityScoreSummary } from "../score";
import {
  auditCorsAndServerHeaders,
  evaluateTlsMetadata,
  inspectTlsPosture,
  type ServerFingerprintSnapshot,
  type TlsInspectionSnapshot,
} from "./cors-tls";
import { auditSetCookies } from "./cookies";
import { auditSecurityHeaders } from "./headers";
import { auditHtmlHygiene } from "./html-hygiene";

/**
 * Strictly passive HTTP security headers evaluated in Phase 3.
 * Koshik never performs active exploitation, fuzzing, brute-forcing, or
 * mutating DAST requests against target URLs.
 */
export const PASSIVE_SECURITY_HEADERS = [
  "content-security-policy",
  "strict-transport-security",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
] as const;

export interface PassiveUrlScanRequest {
  targetUrl: string;
  ownershipProof: VerificationResult;
}

export interface CookieFlagAudit {
  name: string;
  hasSecure: boolean;
  hasHttpOnly: boolean;
  sameSite: "Strict" | "Lax" | "None" | "Missing";
}

export interface CorsPolicyAudit {
  allowOrigin: string | null;
  allowCredentials: boolean;
  reflectsArbitraryOrigin: boolean;
}

export interface TlsMetadataAudit {
  protocolVersion: string | null;
  certificateValid: boolean;
  daysUntilExpiry: number | null;
}

export interface PassiveUrlScanReport {
  targetUrl: string;
  scannedAtIso: string;
  mode: "strictly-passive";
  headersPresent: Record<string, string | null>;
  cookies: CookieFlagAudit[];
  cors: CorsPolicyAudit;
  tls: TlsMetadataAudit;
  findings: NormalizedFinding[];
}

export interface PassiveUrlAuditReport extends PassiveUrlScanReport {
  httpStatus: number;
  finalUrl: string;
  scoreSummary: SecurityScoreSummary;
  tlsDetails: TlsInspectionSnapshot;
  serverFingerprint: ServerFingerprintSnapshot;
}

export interface PassiveUrlAuditDependencies {
  fetchFn?: (
    url: string,
    options?: SafeFetchOptions
  ) => ReturnType<typeof safeFetchPublicHttps>;
  inspectTlsFn?: (hostname: string) => Promise<TlsInspectionSnapshot>;
  nowFn?: () => Date;
}

/**
 * Hard defensive guardrail: blocks passive URL inspection unless domain
 * ownership was explicitly verified by `src/lib/verify`.
 */
export function assertOwnershipVerified(
  ownershipProof: VerificationResult
): void {
  if (!ownershipProof.verified) {
    throw new Error(
      ownershipProof.reason ||
        `Refusing passive URL scan for "${ownershipProof.domain}": domain ownership is not verified.`
    );
  }
}

/**
 * Validates passive URL scan requests against verified domain ownership.
 */
export function buildPassiveScanPlan(request: PassiveUrlScanRequest): {
  targetUrl: string;
  checks: readonly string[];
} {
  assertOwnershipVerified(request.ownershipProof);

  const parsed = new URL(request.targetUrl);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Unsupported URL scheme: ${parsed.protocol}`);
  }

  return {
    targetUrl: parsed.toString(),
    checks: [
      "http-security-headers",
      "tls-certificate-and-protocol",
      "set-cookie-flags",
      "cors-origin-policy",
      "html-passive-hygiene",
    ],
  };
}

/**
 * Executes Koshik's strictly passive HTTPS URL posture audit on an explicitly
 * verified domain:
 * 1) Re-asserts ownership verification via `assertOwnershipVerified`
 * 2) Enforces exact hostname match against the verified domain
 * 3) Performs a single SSRF-guarded HTTPS GET (`safeFetchPublicHttps`)
 * 4) Performs a single read-only TLS metadata handshake (`inspectTlsPosture`)
 * 5) Evaluates headers, cookies, CORS/fingerprinting, TLS, and HTML hygiene
 * 6) Computes deterministic 0–100 security score & OWASP Top 10:2025 breakdown
 */
export async function runPassiveUrlAudit(
  request: PassiveUrlScanRequest,
  deps: PassiveUrlAuditDependencies = {}
): Promise<PassiveUrlAuditReport> {
  assertOwnershipVerified(request.ownershipProof);

  const parsed = new URL(request.targetUrl);
  if (parsed.protocol !== "https:") {
    throw new Error(
      `Strictly passive URL posture audits require HTTPS targets (received ${parsed.protocol}).`
    );
  }

  const targetHost = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  const verifiedHost = request.ownershipProof.domain
    .trim()
    .toLowerCase()
    .replace(/\.+$/, "");
  if (targetHost !== verifiedHost) {
    throw new Error(
      `Target hostname "${targetHost}" does not match verified domain "${verifiedHost}".`
    );
  }

  const fetchFn = deps.fetchFn ?? safeFetchPublicHttps;
  const inspectTlsFn = deps.inspectTlsFn ?? inspectTlsPosture;
  const scannedAtIso = (deps.nowFn ?? (() => new Date()))().toISOString();

  // Single passive HTTP GET guarded by DNS-pinning & private IP blocking
  const httpResponse = await fetchFn(parsed.toString());
  const finalParsed = new URL(httpResponse.finalUrl);
  const finalHost = finalParsed.hostname.toLowerCase().replace(/\.+$/, "");

  let tlsDetails: TlsInspectionSnapshot;
  const extraTlsFindings: NormalizedFinding[] = [];

  try {
    tlsDetails = await inspectTlsFn(finalHost);
  } catch (error) {
    if (error instanceof SsrfBlockedError) {
      throw error;
    }
    tlsDetails = {
      protocolVersion: null,
      certificateValid: false,
      authorizationError: (error as Error).message,
      daysUntilExpiry: null,
      validToIso: null,
      subjectCn: null,
      issuerCn: null,
    };
    extraTlsFindings.push({
      id: "passive-url:tls-handshake-error",
      tool: "passive-url",
      ruleId: "passive-url.tls.handshake-error",
      title: "Passive TLS metadata inspection failed",
      description: `Unable to complete passive TLS handshake for ${finalHost}: ${(error as Error).message}`,
      severity: "high",
      owasp2025: "A04:2025",
      cweId: "CWE-295",
      location: { file: httpResponse.finalUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Ensure port 443 serves valid TLS 1.2/1.3 with a complete certificate chain.",
    });
  }

  const headerAudit = auditSecurityHeaders(
    httpResponse.headers,
    httpResponse.finalUrl
  );
  const cookieAudit = auditSetCookies(
    httpResponse.headers["set-cookie"],
    httpResponse.finalUrl
  );
  const corsAudit = auditCorsAndServerHeaders(
    httpResponse.headers,
    httpResponse.finalUrl
  );
  const tlsFindings = evaluateTlsMetadata(tlsDetails, httpResponse.finalUrl);
  const htmlFindings = auditHtmlHygiene(
    httpResponse.body,
    httpResponse.finalUrl
  );

  const findings: NormalizedFinding[] = [
    ...headerAudit.findings,
    ...cookieAudit.findings,
    ...corsAudit.findings,
    ...extraTlsFindings,
    ...tlsFindings,
    ...htmlFindings,
  ];

  const scoreSummary = computeSecurityScore(findings);

  return {
    targetUrl: parsed.toString(),
    finalUrl: httpResponse.finalUrl,
    httpStatus: httpResponse.status,
    scannedAtIso,
    mode: "strictly-passive",
    headersPresent: headerAudit.headersPresent,
    cookies: cookieAudit.cookies.map((c) => ({
      name: c.name,
      hasSecure: c.hasSecure,
      hasHttpOnly: c.hasHttpOnly,
      sameSite: c.sameSite,
    })),
    cors: corsAudit.cors,
    tls: {
      protocolVersion: tlsDetails.protocolVersion,
      certificateValid: tlsDetails.certificateValid,
      daysUntilExpiry: tlsDetails.daysUntilExpiry,
    },
    tlsDetails,
    serverFingerprint: corsAudit.serverFingerprint,
    findings,
    scoreSummary,
  };
}
