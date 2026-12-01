import dns from "node:dns/promises";
import https from "node:https";
import net from "node:net";
import type { LookupAddress } from "node:dns";

export const SSRF_TIMEOUT_MS = 5_000;
export const SSRF_MAX_BODY_BYTES = 512 * 1024; // 512 KB
export const SSRF_MAX_REDIRECTS = 3;

export class SsrfBlockedError extends Error {
  public readonly code: string;

  constructor(message: string, code = "SSRF_BLOCKED") {
    super(message);
    this.name = "SsrfBlockedError";
    this.code = code;
  }
}

export type DnsLookupAllFn = (
  hostname: string,
  options: { all: true; verbatim: true }
) => Promise<LookupAddress[]>;

export interface SafeFetchResponse {
  status: number;
  finalUrl: string;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

export interface SafeFetchOptions {
  timeoutMs?: number;
  maxBodyBytes?: number;
  maxRedirects?: number;
  lookupFn?: DnsLookupAllFn;
  transportFn?: (params: {
    url: URL;
    resolvedAddress: LookupAddress;
    timeoutMs: number;
    maxBodyBytes: number;
  }) => Promise<{
    status: number;
    headers: Record<string, string | string[] | undefined>;
    body: string;
  }>;
}

/**
 * Checks whether a canonical or dotted IPv4 address belongs to any private,
 * loopback, link-local, CGNAT, cloud metadata, multicast, or reserved range.
 */
export function isBlockedIpv4(ip: string): boolean {
  if (!net.isIPv4(ip)) {
    return true;
  }

  const parts = ip.split(".").map((segment) => Number.parseInt(segment, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }

  const [a, b, c] = parts;

  // 0.0.0.0/8 ("this network")
  if (a === 0) return true;
  // 10.0.0.0/8 (RFC 1918)
  if (a === 10) return true;
  // 100.64.0.0/10 (RFC 6598 Carrier-Grade NAT)
  if (a === 100 && b >= 64 && b <= 127) return true;
  // 127.0.0.0/8 (Loopback)
  if (a === 127) return true;
  // 169.254.0.0/16 (Link-local & AWS/GCP/Azure Cloud Metadata 169.254.169.254)
  if (a === 169 && b === 254) return true;
  // 172.16.0.0/12 (RFC 1918)
  if (a === 172 && b >= 16 && b <= 31) return true;
  // 192.0.0.0/24 (IETF Protocol Assignments)
  if (a === 192 && b === 0 && c === 0) return true;
  // 192.168.0.0/16 (RFC 1918)
  if (a === 192 && b === 168) return true;
  // 198.18.0.0/15 (Benchmarking)
  if (a === 198 && (b === 18 || b === 19)) return true;
  // 224.0.0.0/4 (Multicast) & 240.0.0.0/4 (Reserved / Broadcast 255.255.255.255)
  if (a >= 224) return true;

  return false;
}

/**
 * Parses an IPv6 address (including compressed `::` and embedded IPv4 tails)
 * into eight 16-bit hextets. Returns null if malformed.
 */
function parseIpv6Hextets(rawIp: string): number[] | null {
  const ip = rawIp.toLowerCase();
  if (!net.isIPv6(ip)) {
    return null;
  }

  const doubleColonParts = ip.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const expandSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const result: number[] = [];

    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (token.includes(".")) {
        if (i !== tokens.length - 1 || !net.isIPv4(token)) {
          return null;
        }
        const octets = token.split(".").map((n) => Number.parseInt(n, 10));
        result.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) {
          return null;
        }
        result.push(Number.parseInt(token, 16));
      }
    }
    return result;
  };

  const left = expandSide(doubleColonParts[0]);
  if (!left) return null;

  if (doubleColonParts.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = expandSide(doubleColonParts[1]);
  if (!right) return null;

  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function hextetsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

/**
 * Checks whether an IPv6 address is loopback, unspecified, ULA (`fc00::/7`),
 * link-local (`fe80::/10`), multicast, or wraps a blocked IPv4 address.
 */
export function isBlockedIpv6(rawIp: string): boolean {
  // Reject scoped/zone-indexed addresses (e.g., fe80::1%eth0)
  if (rawIp.includes("%")) {
    return true;
  }

  const clean = rawIp.replace(/^\[|\]$/g, "");
  const h = parseIpv6Hextets(clean);
  if (!h) {
    return true;
  }

  // ::/128 (Unspecified)
  if (h.every((v) => v === 0)) {
    return true;
  }

  // ::1/128 (Loopback)
  if (h.slice(0, 7).every((v) => v === 0) && h[7] === 1) {
    return true;
  }

  // ::ffff:0:0/96 (IPv4-mapped IPv6, e.g. ::ffff:127.0.0.1 or ::ffff:169.254.169.254)
  if (h.slice(0, 5).every((v) => v === 0) && h[5] === 0xffff) {
    return isBlockedIpv4(hextetsToIpv4(h[6], h[7]));
  }

  // ::ffff:0:0:0/96 (IPv4-translated)
  if (h.slice(0, 4).every((v) => v === 0) && h[4] === 0xffff && h[5] === 0) {
    return isBlockedIpv4(hextetsToIpv4(h[6], h[7]));
  }

  // ::/96 (Legacy IPv4-compatible IPv6)
  if (h.slice(0, 6).every((v) => v === 0)) {
    return isBlockedIpv4(hextetsToIpv4(h[6], h[7]));
  }

  // 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64)
  if (h[0] === 0x0064 && h[1] === 0xff9b) {
    if (h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
      return isBlockedIpv4(hextetsToIpv4(h[6], h[7]));
    }
    if (h[2] === 1) {
      return true;
    }
  }

  // 2002::/16 (6to4 embedding IPv4 in h[1], h[2])
  if (h[0] === 0x2002) {
    return isBlockedIpv4(hextetsToIpv4(h[1], h[2]));
  }

  // 2001::/32 (Teredo) and 100::/64 (Discard-Only)
  if ((h[0] === 0x2001 && h[1] === 0) || (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0)) {
    return true;
  }

  // fc00::/7 (Unique Local Addresses — includes AWS IPv6 metadata fd00:ec2::254)
  if ((h[0] & 0xfe00) === 0xfc00) {
    return true;
  }

  // fe80::/10 (Link-local) and fec0::/10 (Deprecated site-local)
  if ((h[0] & 0xffc0) === 0xfe80 || (h[0] & 0xffc0) === 0xfec0) {
    return true;
  }

  // ff00::/8 (Multicast)
  if ((h[0] & 0xff00) === 0xff00) {
    return true;
  }

  return false;
}

/**
 * Returns true if an IPv4 or IPv6 literal is non-public or unsafe for outbound fetch.
 */
export function isBlockedIp(rawIp: string): boolean {
  const clean = rawIp.trim().replace(/^\[|\]$/g, "");
  const ipVersion = net.isIP(clean);

  if (ipVersion === 4) {
    return isBlockedIpv4(clean);
  }
  if (ipVersion === 6) {
    return isBlockedIpv6(clean);
  }
  return true;
}

/**
 * Resolves a hostname via DNS and verifies EVERY returned A/AAAA record is a
 * public, non-reserved IP address before allowing any socket connection.
 */
export async function resolveAndValidatePublicHost(
  hostname: string,
  lookupFn: DnsLookupAllFn = dns.lookup
): Promise<LookupAddress> {
  const cleanHost = hostname.trim().replace(/^\[|\]$/g, "").toLowerCase();
  if (!cleanHost) {
    throw new SsrfBlockedError("Empty hostname cannot be resolved.");
  }

  const literalVersion = net.isIP(cleanHost);
  if (literalVersion !== 0) {
    if (isBlockedIp(cleanHost)) {
      throw new SsrfBlockedError(
        `Blocked non-public IP address: ${cleanHost}`,
        "SSRF_PRIVATE_IP"
      );
    }
    return {
      address: cleanHost,
      family: literalVersion as 4 | 6,
    };
  }

  let addresses: LookupAddress[];
  try {
    addresses = await lookupFn(cleanHost, { all: true, verbatim: true });
  } catch (error) {
    const err = error as Error;
    throw new SsrfBlockedError(
      `DNS lookup failed for "${cleanHost}": ${err.message}`,
      "DNS_LOOKUP_FAILED"
    );
  }

  if (!addresses || addresses.length === 0) {
    throw new SsrfBlockedError(
      `DNS returned no records for "${cleanHost}".`,
      "DNS_EMPTY"
    );
  }

  for (const entry of addresses) {
    if (isBlockedIp(entry.address)) {
      throw new SsrfBlockedError(
        `Blocked non-public resolved IP (${entry.address}) for host "${cleanHost}".`,
        "SSRF_PRIVATE_IP"
      );
    }
  }

  return addresses[0];
}

function validateOutboundHttpsUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SsrfBlockedError(`Malformed URL: ${rawUrl}`, "INVALID_URL");
  }

  if (parsed.protocol !== "https:") {
    throw new SsrfBlockedError(
      `Blocked non-HTTPS protocol "${parsed.protocol}" for external verification.`,
      "INVALID_PROTOCOL"
    );
  }

  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError(
      "URLs containing embedded credentials are forbidden.",
      "CREDENTIALS_IN_URL"
    );
  }

  if (parsed.port !== "" && parsed.port !== "443") {
    throw new SsrfBlockedError(
      `Blocked non-standard port "${parsed.port}" (only standard HTTPS port 443 is permitted).`,
      "INVALID_PORT"
    );
  }

  return parsed;
}

export function assertContentLengthWithinLimit(
  headers: Record<string, string | string[] | undefined>,
  maxBodyBytes: number
): void {
  const contentLengthHeader = headers["content-length"];
  const declaredLength =
    typeof contentLengthHeader === "string"
      ? Number.parseInt(contentLengthHeader, 10)
      : Number.NaN;
  if (!Number.isNaN(declaredLength) && declaredLength > maxBodyBytes) {
    throw new SsrfBlockedError(
      `Response Content-Length (${declaredLength} bytes) exceeds ${maxBodyBytes} byte limit.`,
      "RESPONSE_TOO_LARGE"
    );
  }
}

export async function readLimitedResponseStream(
  stream: NodeJS.ReadableStream & { destroy?: () => void },
  maxBodyBytes: number,
  onAbort?: () => void
): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    stream.on("data", (rawChunk: Buffer | string) => {
      const chunk = typeof rawChunk === "string" ? Buffer.from(rawChunk) : rawChunk;
      totalBytes += chunk.length;
      if (totalBytes > maxBodyBytes) {
        stream.destroy?.();
        onAbort?.();
        fail(
          new SsrfBlockedError(
            `Response body exceeded ${maxBodyBytes} bytes limit.`,
            "RESPONSE_TOO_LARGE"
          )
        );
        return;
      }
      chunks.push(chunk);
    });

    stream.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString("utf8"));
    });

    stream.on("error", (err: Error) => fail(err));
  });
}

async function defaultPinnedHttpsTransport(params: {
  url: URL;
  resolvedAddress: LookupAddress;
  timeoutMs: number;
  maxBodyBytes: number;
}): Promise<{
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}> {
  const { url, resolvedAddress, timeoutMs, maxBodyBytes } = params;

  return new Promise((resolve, reject) => {
    let settled = false;
    const finishError = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const req = https.request(
      {
        hostname: url.hostname,
        port: 443,
        path: `${url.pathname}${url.search}`,
        method: "GET",
        servername: url.hostname,
        rejectUnauthorized: true,
        headers: {
          Host: url.host,
          "User-Agent": "Koshik-Domain-Verifier/1.0 (+defensive-only)",
          Accept: "text/plain, text/html;q=0.9, */*;q=0.1",
          Connection: "close",
        },
        // Pin socket connection strictly to the already-validated IP to prevent DNS rebinding.
        lookup: (_hostname, options, callback) => {
          if (typeof options === "object" && options !== null && "all" in options && options.all) {
            callback(null, [resolvedAddress]);
            return;
          }
          callback(null, resolvedAddress.address, resolvedAddress.family);
        },
      },
      (res) => {
        try {
          assertContentLengthWithinLimit(res.headers, maxBodyBytes);
        } catch (err) {
          res.destroy();
          req.destroy();
          finishError(err as Error);
          return;
        }

        readLimitedResponseStream(res, maxBodyBytes, () => req.destroy())
          .then((body) => {
            if (settled) return;
            settled = true;
            resolve({
              status: res.statusCode ?? 0,
              headers: res.headers,
              body,
            });
          })
          .catch((err: Error) => finishError(err));
      }
    );

    req.setTimeout(timeoutMs, () => {
      req.destroy();
      finishError(
        new SsrfBlockedError(
          `Outbound verification request timed out after ${timeoutMs}ms.`,
          "TIMEOUT"
        )
      );
    });

    req.on("error", (err) => finishError(err));
    req.end();
  });
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/**
 * SSRF-hardened HTTPS GET fetcher:
 * - Validates HTTPS scheme, standard port 443, and no embedded credentials
 * - Resolves DNS and blocks all private/loopback/link-local/CGNAT/metadata IPs
 * - Pins the validated IP per hop to defeat DNS rebinding
 * - Enforces 5s total timeout, 512 KB max body size, and manual redirects (max 3 hops)
 */
export async function safeFetchPublicHttps(
  initialUrl: string,
  options: SafeFetchOptions = {}
): Promise<SafeFetchResponse> {
  const timeoutMs = options.timeoutMs ?? SSRF_TIMEOUT_MS;
  const maxBodyBytes = options.maxBodyBytes ?? SSRF_MAX_BODY_BYTES;
  const maxRedirects = options.maxRedirects ?? SSRF_MAX_REDIRECTS;
  const lookupFn = options.lookupFn ?? dns.lookup;
  const transportFn = options.transportFn ?? defaultPinnedHttpsTransport;

  const deadline = Date.now() + timeoutMs;
  let currentUrl = validateOutboundHttpsUrl(initialUrl);

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new SsrfBlockedError(
        `Verification request exceeded ${timeoutMs}ms deadline.`,
        "TIMEOUT"
      );
    }

    const resolvedAddress = await resolveAndValidatePublicHost(
      currentUrl.hostname,
      lookupFn
    );

    const response = await transportFn({
      url: currentUrl,
      resolvedAddress,
      timeoutMs: remainingMs,
      maxBodyBytes,
    });

    if (REDIRECT_STATUSES.has(response.status)) {
      if (hop >= maxRedirects) {
        throw new SsrfBlockedError(
          `Exceeded maximum redirect hops (${maxRedirects}).`,
          "TOO_MANY_REDIRECTS"
        );
      }

      const rawLocation = response.headers.location;
      const locationValue = Array.isArray(rawLocation)
        ? rawLocation[0]
        : rawLocation;
      if (!locationValue) {
        throw new SsrfBlockedError(
          `Redirect status ${response.status} missing Location header.`,
          "INVALID_REDIRECT"
        );
      }

      const resolvedRedirect = new URL(locationValue, currentUrl).toString();
      currentUrl = validateOutboundHttpsUrl(resolvedRedirect);
      continue;
    }

    return {
      status: response.status,
      finalUrl: currentUrl.toString(),
      headers: response.headers,
      body: response.body,
    };
  }

  throw new SsrfBlockedError(
    `Exceeded maximum redirect hops (${maxRedirects}).`,
    "TOO_MANY_REDIRECTS"
  );
}
