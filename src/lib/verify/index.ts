import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import type {
  OwnershipChallenge,
  VerificationMethod,
  VerificationResult,
} from "../types/security";
import {
  SsrfBlockedError,
  safeFetchPublicHttps,
  type SafeFetchOptions,
} from "./ssrf-guard";

const KOSHIK_TXT_PREFIX = "koshik-verify=";
const LEGACY_TXT_PREFIX = "koshik-site-verification=";
const DNS_SUBDOMAIN = "_koshik-verify";
const WELL_KNOWN_PATH = "/.well-known/koshik-verify.txt";
const CHALLENGE_TTL_MINUTES = 24 * 60; // 24 hours

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
const RESERVED_LOCAL_TLDS = [".local", ".internal", ".localhost", ".arpa"];

export interface MethodInstructions {
  method: VerificationMethod;
  title: string;
  target: string;
  value: string;
  snippet: string;
}

export interface VerificationChallengeBundle {
  domain: string;
  token: string;
  expiresAtIso: string;
  methods: Record<VerificationMethod, MethodInstructions>;
}

export interface VerifierDependencies {
  resolveTxtFn?: (hostname: string) => Promise<string[][]>;
  fetchFn?: (url: string, opts?: SafeFetchOptions) => ReturnType<typeof safeFetchPublicHttps>;
  nowFn?: () => number;
}

/**
 * Generates a 192-bit cryptographically secure challenge token (`48` hex chars).
 */
export function generateVerificationToken(): string {
  return crypto.randomBytes(24).toString("hex");
}

/**
 * Normalizes a domain or URL input down to a lowercase hostname without port
 * or trailing dot.
 */
export function normalizeDomain(rawInput: string): string {
  const trimmed = rawInput.trim().toLowerCase();
  if (!trimmed) {
    throw new Error("Domain input cannot be empty.");
  }

  if (/[\s\u0000-\u001f]/.test(trimmed)) {
    throw new Error("Domain input contains invalid whitespace or control characters.");
  }

  const withScheme = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error(`Invalid domain input: ${rawInput}`);
  }

  if (parsed.username || parsed.password) {
    throw new Error("Domain input must not contain credentials.");
  }

  const hostname = parsed.hostname.replace(/\.+$/, "");
  if (!hostname) {
    throw new Error(`Invalid domain input: ${rawInput}`);
  }

  return hostname;
}

/**
 * Returns true only for explicit loopback hostnames.
 * Non-loopback hosts always require cryptographic ownership verification.
 */
export function isLoopbackHost(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname.toLowerCase());
}

/**
 * Validates that a normalized domain is a public, multi-label DNS name eligible
 * for DNS TXT / `.well-known` / HTML `<meta>` ownership verification.
 */
export function assertVerifiableDomain(rawInput: string): string {
  const domain = normalizeDomain(rawInput);

  if (isLoopbackHost(domain) || net.isIP(domain.replace(/^\[|\]$/g, "")) !== 0) {
    throw new Error(
      `Domain verification requires a public DNS domain name, not an IP or loopback address (${domain}).`
    );
  }

  if (domain.length > 253 || !domain.includes(".")) {
    throw new Error(`Invalid public domain name: ${domain}`);
  }

  if (RESERVED_LOCAL_TLDS.some((suffix) => domain.endsWith(suffix))) {
    throw new Error(`Reserved internal domain suffix is not verifiable: ${domain}`);
  }

  const labels = domain.split(".");
  const labelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  if (labels.some((label) => !labelPattern.test(label))) {
    throw new Error(`Domain contains invalid DNS label characters: ${domain}`);
  }

  return domain;
}

/**
 * Builds deterministic DNS TXT, HTML meta tag, or `.well-known` challenge
 * instructions for a target domain (default 24-hour expiry).
 */
export function buildOwnershipChallenge(
  rawDomain: string,
  method: VerificationMethod,
  token: string,
  ttlMinutes = CHALLENGE_TTL_MINUTES
): OwnershipChallenge {
  const domain = normalizeDomain(rawDomain);
  const cleanToken = token.trim();
  if (!cleanToken) {
    throw new Error("Verification token cannot be empty.");
  }

  const expiresAtIso = new Date(Date.now() + ttlMinutes * 60_000).toISOString();

  if (method === "dns-txt") {
    const expectedValue = `${KOSHIK_TXT_PREFIX}${cleanToken}`;
    return {
      domain,
      method,
      token: cleanToken,
      recordName: `${DNS_SUBDOMAIN}.${domain}`,
      expectedValue,
      expiresAtIso,
    };
  }

  if (method === "html-meta") {
    return {
      domain,
      method,
      token: cleanToken,
      recordName: `<meta name="koshik-verify" content="${cleanToken}" />`,
      expectedValue: cleanToken,
      expiresAtIso,
    };
  }

  return {
    domain,
    method,
    token: cleanToken,
    recordName: `https://${domain}${WELL_KNOWN_PATH}`,
    expectedValue: cleanToken,
    expiresAtIso,
  };
}

/**
 * Builds copy-paste verification instructions across all three supported methods
 * sharing one 24-hour cryptographic challenge token.
 */
export function buildAllMethodInstructions(
  rawDomain: string,
  token: string,
  expiresAtIso?: string
): VerificationChallengeBundle {
  const domain = assertVerifiableDomain(rawDomain);
  const expiry =
    expiresAtIso ??
    new Date(Date.now() + CHALLENGE_TTL_MINUTES * 60_000).toISOString();

  const dnsTxtValue = `${KOSHIK_TXT_PREFIX}${token}`;
  const metaTag = `<meta name="koshik-verify" content="${token}" />`;
  const wellKnownUrl = `https://${domain}${WELL_KNOWN_PATH}`;

  return {
    domain,
    token,
    expiresAtIso: expiry,
    methods: {
      "dns-txt": {
        method: "dns-txt",
        title: "DNS TXT Record",
        target: `${DNS_SUBDOMAIN}.${domain} (or ${domain})`,
        value: dnsTxtValue,
        snippet: `Host: ${DNS_SUBDOMAIN}.${domain}\nType: TXT\nValue: ${dnsTxtValue}`,
      },
      "well-known": {
        method: "well-known",
        title: ".well-known File",
        target: wellKnownUrl,
        value: token,
        snippet: `# Host at ${wellKnownUrl}\n${token}`,
      },
      "html-meta": {
        method: "html-meta",
        title: "HTML <meta> Tag",
        target: `https://${domain}/`,
        value: token,
        snippet: metaTag,
      },
    },
  };
}

function constantTimeEquals(candidate: string, expected: string): boolean {
  const a = Buffer.from(candidate, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

/**
 * Extracts all `<meta name="..." content="...">` attribute pairs regardless of
 * attribute order or single/double quotes, ignoring HTML comments.
 */
export function extractHtmlMetaContents(
  html: string,
  targetNames: readonly string[]
): string[] {
  const withoutComments = html.replace(/<!--[\s\S]*?-->/g, "");
  const matches: string[] = [];
  const allowedNames = new Set(targetNames.map((n) => n.toLowerCase()));

  const metaTagRegex = /<meta\b([^>]*?)>/gi;
  const attrRegex = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;

  let tagMatch: RegExpExecArray | null;
  while ((tagMatch = metaTagRegex.exec(withoutComments)) !== null) {
    const attrsRaw = tagMatch[1];
    let nameValue: string | null = null;
    let contentValue: string | null = null;

    let attrMatch: RegExpExecArray | null;
    attrRegex.lastIndex = 0;
    while ((attrMatch = attrRegex.exec(attrsRaw)) !== null) {
      const attrName = attrMatch[1].toLowerCase();
      const attrVal = (attrMatch[2] ?? attrMatch[3] ?? attrMatch[4] ?? "").trim();
      if (attrName === "name") {
        nameValue = attrVal.toLowerCase();
      } else if (attrName === "content") {
        contentValue = attrVal;
      }
    }

    if (nameValue && allowedNames.has(nameValue) && contentValue !== null) {
      matches.push(contentValue);
    }
  }

  return matches;
}

export interface OwnershipVerifier {
  verify(challenge: OwnershipChallenge): Promise<VerificationResult>;
}

/**
 * Executes real cryptographic domain ownership verification via DNS TXT,
 * HTTPS `.well-known/koshik-verify.txt`, or HTTPS HTML `<meta name="koshik-verify">`,
 * protected by strict SSRF guards (`src/lib/verify/ssrf-guard.ts`).
 */
export async function verifyDomainOwnership(
  challenge: Pick<
    OwnershipChallenge,
    "domain" | "method" | "token" | "expiresAtIso"
  >,
  deps: VerifierDependencies = {}
): Promise<VerificationResult> {
  const nowMs = (deps.nowFn ?? Date.now)();
  const checkedAtIso = new Date(nowMs).toISOString();

  let domain: string;
  try {
    domain = assertVerifiableDomain(challenge.domain);
  } catch (error) {
    return {
      verified: false,
      domain: challenge.domain,
      method: challenge.method,
      checkedAtIso,
      reason: (error as Error).message,
    };
  }

  const expiryMs = Date.parse(challenge.expiresAtIso);
  if (Number.isNaN(expiryMs) || nowMs > expiryMs) {
    return {
      verified: false,
      domain,
      method: challenge.method,
      checkedAtIso,
      reason: "Verification challenge has expired. Generate a fresh challenge token.",
    };
  }

  const token = challenge.token.trim();
  if (!token) {
    return {
      verified: false,
      domain,
      method: challenge.method,
      checkedAtIso,
      reason: "Challenge token is empty.",
    };
  }

  if (challenge.method === "dns-txt") {
    const resolveTxtFn = deps.resolveTxtFn ?? dns.resolveTxt;
    const candidates = [`${DNS_SUBDOMAIN}.${domain}`, domain];
    const expectedValues = [
      `${KOSHIK_TXT_PREFIX}${token}`,
      `${LEGACY_TXT_PREFIX}${token}`,
    ];
    const lookupErrors: string[] = [];

    for (const host of candidates) {
      try {
        const records = await resolveTxtFn(host);
        for (const chunks of records) {
          const txt = chunks.join("").trim();
          if (expectedValues.some((expected) => constantTimeEquals(txt, expected))) {
            return {
              verified: true,
              domain,
              method: "dns-txt",
              checkedAtIso,
            };
          }
        }
      } catch (error) {
        const err = error as NodeJS.ErrnoException;
        lookupErrors.push(`${host}: ${err.code ?? err.message}`);
      }
    }

    return {
      verified: false,
      domain,
      method: "dns-txt",
      checkedAtIso,
      reason:
        lookupErrors.length === candidates.length
          ? `No matching DNS TXT record found (${lookupErrors.join("; ")}).`
          : `DNS TXT records checked on ${candidates.join(" and ")}, but "${KOSHIK_TXT_PREFIX}${token.slice(0, 8)}..." was not found.`,
    };
  }

  const fetchFn = deps.fetchFn ?? safeFetchPublicHttps;

  if (challenge.method === "well-known") {
    const targetUrl = `https://${domain}${WELL_KNOWN_PATH}`;
    try {
      const response = await fetchFn(targetUrl);
      if (response.status !== 200) {
        return {
          verified: false,
          domain,
          method: "well-known",
          checkedAtIso,
          reason: `Expected HTTP 200 from ${targetUrl}, received ${response.status}.`,
        };
      }

      const trimmedBody = response.body.replace(/^\uFEFF/, "").trim();
      if (constantTimeEquals(trimmedBody, token)) {
        return {
          verified: true,
          domain,
          method: "well-known",
          checkedAtIso,
        };
      }

      return {
        verified: false,
        domain,
        method: "well-known",
        checkedAtIso,
        reason: `Token mismatch at ${targetUrl}. Ensure the file contains only the exact verification token.`,
      };
    } catch (error) {
      const err = error as Error;
      return {
        verified: false,
        domain,
        method: "well-known",
        checkedAtIso,
        reason:
          error instanceof SsrfBlockedError
            ? err.message
            : `Failed to fetch ${targetUrl}: ${err.message}`,
      };
    }
  }

  // html-meta
  const homeUrl = `https://${domain}/`;
  try {
    const response = await fetchFn(homeUrl);
    if (response.status < 200 || response.status >= 300) {
      return {
        verified: false,
        domain,
        method: "html-meta",
        checkedAtIso,
        reason: `Expected HTTP 2xx from ${homeUrl}, received ${response.status}.`,
      };
    }

    const metaValues = extractHtmlMetaContents(response.body, [
      "koshik-verify",
      "koshik-verification",
    ]);
    const matched = metaValues.some(
      (value) =>
        constantTimeEquals(value, token) ||
        constantTimeEquals(value, `${LEGACY_TXT_PREFIX}${token}`)
    );

    if (matched) {
      return {
        verified: true,
        domain,
        method: "html-meta",
        checkedAtIso,
      };
    }

    return {
      verified: false,
      domain,
      method: "html-meta",
      checkedAtIso,
      reason: `No matching <meta name="koshik-verify" content="..."> tag found at ${homeUrl}.`,
    };
  } catch (error) {
    const err = error as Error;
    return {
      verified: false,
      domain,
      method: "html-meta",
      checkedAtIso,
      reason:
        error instanceof SsrfBlockedError
          ? err.message
          : `Failed to inspect ${homeUrl}: ${err.message}`,
    };
  }
}

/**
 * @deprecated Use `verifyDomainOwnership` directly. Preserved for Phase 1 export compatibility.
 */
export async function verifyOwnershipPlaceholder(
  challenge: OwnershipChallenge
): Promise<VerificationResult> {
  return verifyDomainOwnership(challenge);
}
