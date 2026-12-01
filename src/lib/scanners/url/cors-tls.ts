import tls from "node:tls";
import type { NormalizedFinding } from "../../types/security";
import {
  SsrfBlockedError,
  resolveAndValidatePublicHost,
  type DnsLookupAllFn,
} from "../../verify/ssrf-guard";
import { normalizeResponseHeaders } from "./headers";

export interface CorsAuditSnapshot {
  allowOrigin: string | null;
  allowCredentials: boolean;
  reflectsArbitraryOrigin: boolean;
}

export interface ServerFingerprintSnapshot {
  xPoweredBy: string | null;
  server: string | null;
}

export interface TlsInspectionSnapshot {
  protocolVersion: string | null;
  certificateValid: boolean;
  authorizationError: string | null;
  daysUntilExpiry: number | null;
  validToIso: string | null;
  subjectCn: string | null;
  issuerCn: string | null;
}

const LEGACY_TLS_PROTOCOLS = new Set(["SSLv3", "TLSv1", "TLSv1.1"]);

/**
 * Passively audits CORS headers and server stack fingerprinting headers
 * from the verified root HTTPS response.
 */
export function auditCorsAndServerHeaders(
  rawHeaders: Record<string, string | string[] | undefined>,
  targetUrl: string,
  simulatedOrigin?: string
): {
  cors: CorsAuditSnapshot;
  serverFingerprint: ServerFingerprintSnapshot;
  findings: NormalizedFinding[];
} {
  const headers = normalizeResponseHeaders(rawHeaders);
  const findings: NormalizedFinding[] = [];

  const allowOrigin = headers["access-control-allow-origin"]?.trim() ?? null;
  const allowCredentials =
    headers["access-control-allow-credentials"]?.trim().toLowerCase() === "true";

  const reflectsArbitraryOrigin = Boolean(
    simulatedOrigin &&
      allowOrigin &&
      allowOrigin.toLowerCase() === simulatedOrigin.toLowerCase()
  );

  if (allowOrigin === "*" && allowCredentials) {
    findings.push({
      id: "passive-url:cors-wildcard-credentials",
      tool: "passive-url",
      ruleId: "passive-url.cors.wildcard-with-credentials",
      title:
        "CORS wildcard (*) combined with Access-Control-Allow-Credentials: true",
      description:
        "The response advertises Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true, indicating an unsafe CORS misconfiguration.",
      severity: "critical",
      owasp2025: "A01:2025",
      cweId: "CWE-942",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Replace `*` with an explicit origin allowlist and return `Access-Control-Allow-Credentials: true` only for trusted origins.",
    });
  } else if (reflectsArbitraryOrigin && allowCredentials) {
    findings.push({
      id: "passive-url:cors-reflected-origin-credentials",
      tool: "passive-url",
      ruleId: "passive-url.cors.reflected-origin-with-credentials",
      title: "CORS reflects untrusted origin with Allow-Credentials: true",
      description: `The server reflected "${allowOrigin}" in Access-Control-Allow-Origin while setting Access-Control-Allow-Credentials: true.`,
      severity: "critical",
      owasp2025: "A01:2025",
      cweId: "CWE-942",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Validate the request `Origin` against an exact allowlist instead of echoing it back.",
    });
  } else if (allowOrigin === "null" && allowCredentials) {
    findings.push({
      id: "passive-url:cors-null-credentials",
      tool: "passive-url",
      ruleId: "passive-url.cors.null-origin-with-credentials",
      title: "CORS allows 'null' origin with credentials enabled",
      description:
        "Sandboxed iframes and local contexts send Origin: null; allowing it with credentials enables cross-origin data exposure.",
      severity: "high",
      owasp2025: "A01:2025",
      cweId: "CWE-942",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Reject `Origin: null` and enforce an explicit trusted-origin allowlist.",
    });
  } else if (allowOrigin === "*") {
    findings.push({
      id: "passive-url:cors-wildcard",
      tool: "passive-url",
      ruleId: "passive-url.cors.wildcard-origin",
      title: "Broad Access-Control-Allow-Origin: * on root response",
      description:
        "The root response sets Access-Control-Allow-Origin: *. Verify this endpoint serves strictly public non-authenticated content.",
      severity: "low",
      owasp2025: "A02:2025",
      cweId: "CWE-942",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Restrict CORS to explicit application origins unless the resource is intentionally public.",
    });
  }

  const xPoweredBy = headers["x-powered-by"]?.trim() ?? null;
  if (xPoweredBy) {
    findings.push({
      id: "passive-url:x-powered-by",
      tool: "passive-url",
      ruleId: "passive-url.headers.x-powered-by",
      title: `Server exposes technology stack via X-Powered-By (${xPoweredBy})`,
      description: `The X-Powered-By header discloses framework metadata ("${xPoweredBy}").`,
      severity: "low",
      owasp2025: "A02:2025",
      cweId: "CWE-200",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Disable `X-Powered-By` (e.g., `poweredByHeader: false` in `next.config.ts` or `app.disable('x-powered-by')` in Express).",
    });
  }

  const server = headers["server"]?.trim() ?? null;
  if (server && /[\/ ]\d+\.\d+/.test(server)) {
    findings.push({
      id: "passive-url:verbose-server",
      tool: "passive-url",
      ruleId: "passive-url.headers.verbose-server",
      title: `Verbose Server version header (${server})`,
      description: `The Server header advertises exact software version details ("${server}"), aiding passive reconnaissance.`,
      severity: "low",
      owasp2025: "A02:2025",
      cweId: "CWE-200",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Configure the web server or reverse proxy (`server_tokens off;` in nginx) to omit version numbers.",
    });
  }

  return {
    cors: {
      allowOrigin,
      allowCredentials,
      reflectsArbitraryOrigin,
    },
    serverFingerprint: {
      xPoweredBy,
      server,
    },
    findings,
  };
}

/**
 * Evaluates passive TLS handshake & certificate metadata into normalized findings.
 */
export function evaluateTlsMetadata(
  tlsSnapshot: TlsInspectionSnapshot,
  targetUrl: string
): NormalizedFinding[] {
  const findings: NormalizedFinding[] = [];

  if (
    tlsSnapshot.protocolVersion &&
    LEGACY_TLS_PROTOCOLS.has(tlsSnapshot.protocolVersion)
  ) {
    findings.push({
      id: "passive-url:tls-legacy-protocol",
      tool: "passive-url",
      ruleId: "passive-url.tls.legacy-protocol",
      title: `Deprecated TLS protocol negotiated (${tlsSnapshot.protocolVersion})`,
      description: `The server negotiated legacy protocol ${tlsSnapshot.protocolVersion}, which is deprecated due to known cryptographic weaknesses.`,
      severity: "high",
      owasp2025: "A04:2025",
      cweId: "CWE-326",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Disable TLS 1.0/1.1 and SSLv3; require TLS 1.2 or TLS 1.3 only.",
    });
  }

  if (
    tlsSnapshot.daysUntilExpiry !== null &&
    tlsSnapshot.daysUntilExpiry <= 0
  ) {
    findings.push({
      id: "passive-url:tls-expired",
      tool: "passive-url",
      ruleId: "passive-url.tls.expired-certificate",
      title: "TLS certificate is expired",
      description: `The server TLS certificate expired (${tlsSnapshot.validToIso ?? "unknown date"}).`,
      severity: "critical",
      owasp2025: "A04:2025",
      cweId: "CWE-298",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Renew and deploy a valid TLS certificate immediately (e.g., via ACME/Let's Encrypt).",
    });
  } else if (
    tlsSnapshot.daysUntilExpiry !== null &&
    tlsSnapshot.daysUntilExpiry <= 30
  ) {
    findings.push({
      id: "passive-url:tls-expiring-soon",
      tool: "passive-url",
      ruleId: "passive-url.tls.expiring-soon",
      title: `TLS certificate expires in ${tlsSnapshot.daysUntilExpiry} day(s)`,
      description: `Certificate validity ends at ${tlsSnapshot.validToIso ?? "upcoming date"}, within the 30-day renewal threshold.`,
      severity: "medium",
      owasp2025: "A04:2025",
      cweId: "CWE-298",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Renew the TLS certificate and verify automated renewal before expiry.",
    });
  }

  if (
    !tlsSnapshot.certificateValid &&
    !(tlsSnapshot.daysUntilExpiry !== null && tlsSnapshot.daysUntilExpiry <= 0)
  ) {
    findings.push({
      id: "passive-url:tls-untrusted",
      tool: "passive-url",
      ruleId: "passive-url.tls.invalid-certificate",
      title: "TLS certificate failed chain/hostname verification",
      description: `Passive TLS handshake reported authorization failure: ${tlsSnapshot.authorizationError ?? "untrusted certificate"}.`,
      severity: "high",
      owasp2025: "A04:2025",
      cweId: "CWE-295",
      location: { file: targetUrl, startLine: 1 },
      verificationStatus: "confirmed",
      remediationSummary:
        "Install a publicly trusted certificate matching the domain SAN with complete intermediate chain.",
    });
  }

  return findings;
}

/**
 * Performs a read-only TLS handshake against an SSRF-validated public IP with
 * SNI to read certificate expiry and negotiated TLS protocol metadata.
 */
export async function inspectTlsPosture(
  hostname: string,
  options: { timeoutMs?: number; lookupFn?: DnsLookupAllFn } = {}
): Promise<TlsInspectionSnapshot> {
  const resolved = await resolveAndValidatePublicHost(
    hostname,
    options.lookupFn
  );
  const timeoutMs = options.timeoutMs ?? 5_000;

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err: Error | null, snapshot?: TlsInspectionSnapshot) => {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else if (snapshot) resolve(snapshot);
    };

    // Passive metadata inspection reads `socket.authorized` & `getPeerCertificate()`;
    // no credentials or HTTP requests are sent on this diagnostic socket.
    const socket = tls.connect(
      {
        host: resolved.address,
        port: 443,
        servername: hostname,
        // koshik-ignore-next-line koshik.sast.tls-reject-unauthorized-false
        rejectUnauthorized: false,
      },
      () => {
        const cert = socket.getPeerCertificate(false);
        const protocolVersion = socket.getProtocol() ?? null;
        const validToStr = cert?.valid_to;
        const validToMs = validToStr ? Date.parse(validToStr) : Number.NaN;
        const daysUntilExpiry = Number.isNaN(validToMs)
          ? null
          : Math.ceil((validToMs - Date.now()) / (24 * 60 * 60 * 1000));

        const snapshot: TlsInspectionSnapshot = {
          protocolVersion,
          certificateValid: socket.authorized,
          authorizationError: socket.authorizationError
            ? String(socket.authorizationError)
            : null,
          daysUntilExpiry,
          validToIso: Number.isNaN(validToMs)
            ? null
            : new Date(validToMs).toISOString(),
          subjectCn:
            typeof cert?.subject?.CN === "string" ? cert.subject.CN : null,
          issuerCn:
            typeof cert?.issuer?.CN === "string" ? cert.issuer.CN : null,
        };

        socket.end();
        finish(null, snapshot);
      }
    );

    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      finish(
        new SsrfBlockedError(
          `Passive TLS handshake timed out after ${timeoutMs}ms.`,
          "TLS_TIMEOUT"
        )
      );
    });

    socket.on("error", (err) => finish(err));
  });
}
