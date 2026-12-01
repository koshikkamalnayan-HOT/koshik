import type { NormalizedFinding } from "../../types/security";

interface SecretSignatureRule {
  id: string;
  label: string;
  pattern: RegExp;
  owasp2025: "A01:2025" | "A02:2025" | "A04:2025";
}

const PUBLIC_HTML_SECRET_RULES: readonly SecretSignatureRule[] = [
  {
    id: "passive-url.html.exposed-aws-key",
    label: "AWS Access Key ID",
    pattern: /\b(AKIA[0-9A-Z]{16})\b/g,
    owasp2025: "A02:2025",
  },
  {
    id: "passive-url.html.exposed-stripe-live-key",
    label: "Stripe Live Secret Key",
    pattern: /\b(sk_live_[0-9A-Za-z]{16,})\b/g,
    owasp2025: "A02:2025",
  },
  {
    id: "passive-url.html.exposed-github-pat",
    label: "GitHub Personal Access Token",
    pattern: /\b(ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{40,})\b/g,
    owasp2025: "A02:2025",
  },
  {
    id: "passive-url.html.exposed-supabase-secret",
    label: "Supabase Secret Key",
    pattern: /\b(sb_secret_[0-9A-Za-z_-]{20,})\b/g,
    owasp2025: "A01:2025",
  },
  {
    id: "passive-url.html.exposed-private-key",
    label: "Private Key Block",
    pattern: /(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)/g,
    owasp2025: "A04:2025",
  },
];

function computeLineNumber(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function maskSecretPreview(rawValue: string): string {
  const prefix = rawValue.slice(0, Math.min(8, rawValue.length));
  return `${prefix}…[REDACTED]`;
}

function parseAttributes(rawAttrs: string): Map<string, string> {
  const attrs = new Map<string, string>();
  const attrRegex =
    /([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;
  let match: RegExpExecArray | null;
  while ((match = attrRegex.exec(rawAttrs)) !== null) {
    const key = match[1].toLowerCase();
    const value = (match[2] ?? match[3] ?? match[4] ?? "").trim();
    attrs.set(key, value);
  }
  return attrs;
}

/**
 * Passively inspects the fetched root HTML document for:
 * 1) External third-party `<script src="...">` tags missing Subresource Integrity (`integrity`)
 * 2) Mixed-content HTTP script loads
 * 3) High-risk server secret formats accidentally rendered in public HTML/inline JS
 *    (strictly masked before storage—never records raw secret values).
 */
export function auditHtmlHygiene(
  html: string,
  targetUrl: string
): NormalizedFinding[] {
  const findings: NormalizedFinding[] = [];
  const baseUrl = new URL(targetUrl);
  const withoutComments = html.replace(/<!--[\s\S]*?-->/g, "");

  // 1. Inspect <script src="..."> tags
  const scriptTagRegex = /<script\b([^>]*)>/gi;
  let scriptMatch: RegExpExecArray | null;
  let scriptIndex = 0;

  while ((scriptMatch = scriptTagRegex.exec(withoutComments)) !== null) {
    const attrs = parseAttributes(scriptMatch[1]);
    const src = attrs.get("src");
    if (!src) continue;

    let resolvedSrc: URL;
    try {
      resolvedSrc = new URL(src, baseUrl);
    } catch {
      continue;
    }

    const line = computeLineNumber(withoutComments, scriptMatch.index);

    if (baseUrl.protocol === "https:" && resolvedSrc.protocol === "http:") {
      findings.push({
        id: `passive-url:html-mixed-script:${scriptIndex}`,
        tool: "passive-url",
        ruleId: "passive-url.html.mixed-content-script",
        title: `Insecure HTTP script loaded on HTTPS page (${resolvedSrc.hostname})`,
        description: `Script "${resolvedSrc.origin}${resolvedSrc.pathname}" is loaded over plaintext HTTP, allowing active MitM script tampering.`,
        severity: "high",
        owasp2025: "A04:2025",
        cweId: "CWE-319",
        location: { file: targetUrl, startLine: line },
        verificationStatus: "confirmed",
        remediationSummary:
          "Serve the script over HTTPS and add a Subresource Integrity (`integrity`) hash.",
      });
      scriptIndex += 1;
      continue;
    }

    const isThirdParty =
      (resolvedSrc.protocol === "https:" || resolvedSrc.protocol === "http:") &&
      resolvedSrc.hostname.toLowerCase() !== baseUrl.hostname.toLowerCase();

    if (isThirdParty) {
      const integrity = attrs.get("integrity") ?? "";
      const hasValidSri = /^(sha256|sha384|sha512)-[A-Za-z0-9+/=]+/.test(
        integrity
      );
      if (!hasValidSri) {
        findings.push({
          id: `passive-url:html-missing-sri:${resolvedSrc.hostname}:${scriptIndex}`,
          tool: "passive-url",
          ruleId: "passive-url.html.missing-sri",
          title: `Third-party script missing Subresource Integrity (${resolvedSrc.hostname})`,
          description: `External script "${resolvedSrc.origin}${resolvedSrc.pathname}" is loaded without an integrity="sha384-..." SRI attribute.`,
          severity: "medium",
          owasp2025: "A03:2025",
          cweId: "CWE-353",
          location: { file: targetUrl, startLine: line },
          verificationStatus: "confirmed",
          remediationSummary:
            "Add `integrity=\"sha384-...\"` and `crossorigin=\"anonymous\"` or self-host the script.",
        });
      }
    }

    scriptIndex += 1;
  }

  // 2. Scan public HTML for accidentally exposed server-side secret formats
  for (const rule of PUBLIC_HTML_SECRET_RULES) {
    rule.pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    let hitCount = 0;
    while ((match = rule.pattern.exec(html)) !== null) {
      const line = computeLineNumber(html, match.index);
      const masked = maskSecretPreview(match[1]);
      findings.push({
        id: `${rule.id}:${line}:${hitCount}`,
        tool: "passive-url",
        ruleId: rule.id,
        title: `Exposed ${rule.label} detected in public HTML (${masked})`,
        description: `A credential matching ${rule.label} (${masked}) appeared in the public HTML response.`,
        severity: "critical",
        owasp2025: rule.owasp2025,
        cweId: "CWE-798",
        location: { file: targetUrl, startLine: line },
        verificationStatus: "confirmed",
        remediationSummary:
          "Rotate the exposed credential immediately at the provider console and move it to server-only environment variables.",
      });
      hitCount += 1;
    }
  }

  return findings;
}
