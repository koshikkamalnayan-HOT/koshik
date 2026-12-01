import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { describe, it } from "node:test";
import { createKoshikStore, resolveStorageMode } from "../src/lib/db/store";
import {
  RepoAuthorizationError,
  parseGitHubRepoSlug,
  validateLocalWorkspacePath,
} from "../src/lib/github/index";
import {
  sealGitHubSession,
  unsealGitHubSession,
  verifyOAuthState,
  sealOAuthState,
} from "../src/lib/github/session";
import {
  assertVerifiableDomain,
  buildAllMethodInstructions,
  buildOwnershipChallenge,
  extractHtmlMetaContents,
  generateVerificationToken,
  isLoopbackHost,
  normalizeDomain,
  verifyDomainOwnership,
} from "../src/lib/verify/index";
import {
  SSRF_MAX_BODY_BYTES,
  SsrfBlockedError,
  assertContentLengthWithinLimit,
  isBlockedIp,
  isBlockedIpv4,
  isBlockedIpv6,
  readLimitedResponseStream,
  resolveAndValidatePublicHost,
  safeFetchPublicHttps,
} from "../src/lib/verify/ssrf-guard";

describe("SSRF Guard — IPv4 & IPv6 Filtering", () => {
  it("blocks private, loopback, link-local, CGNAT, and metadata IPv4 ranges", () => {
    const blocked = [
      "0.0.0.0",
      "10.0.0.1",
      "10.255.255.254",
      "100.64.0.1",
      "100.127.255.254",
      "127.0.0.1",
      "127.1.2.3",
      "169.254.169.254", // AWS/GCP/Azure IMDS
      "172.16.0.1",
      "172.31.255.254",
      "192.0.0.1",
      "192.168.0.1",
      "192.168.255.254",
      "198.18.0.1",
      "224.0.0.1",
      "255.255.255.255",
    ];
    for (const ip of blocked) {
      assert.equal(isBlockedIpv4(ip), true, `Expected IPv4 ${ip} to be blocked`);
      assert.equal(isBlockedIp(ip), true, `Expected IP ${ip} to be blocked`);
    }
  });

  it("allows genuinely public IPv4 addresses including adjacent boundaries", () => {
    const allowed = [
      "1.1.1.1",
      "8.8.8.8",
      "93.184.216.34",
      "100.63.255.255",
      "100.128.0.1",
      "172.15.255.255",
      "172.32.0.1",
      "192.167.1.1",
      "192.169.1.1",
    ];
    for (const ip of allowed) {
      assert.equal(isBlockedIpv4(ip), false, `Expected IPv4 ${ip} to be allowed`);
      assert.equal(isBlockedIp(ip), false, `Expected IP ${ip} to be allowed`);
    }
  });

  it("blocks loopback, ULA, link-local, metadata, multicast, and IPv4-mapped IPv6 addresses", () => {
    const blocked = [
      "::",
      "::1",
      "fc00::1",
      "fd00:ec2::254", // AWS IPv6 metadata
      "fd12:3456:789a::1",
      "fe80::1",
      "fe80::1%eth0",
      "ff02::1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
      "::ffff:10.0.0.5",
      "::ffff:7f00:1",
      "2002:7f00:0001::", // 6to4 encoding 127.0.0.1
      "64:ff9b::169.254.169.254",
    ];
    for (const ip of blocked) {
      assert.equal(isBlockedIpv6(ip), true, `Expected IPv6 ${ip} to be blocked`);
      assert.equal(isBlockedIp(ip), true, `Expected IP ${ip} to be blocked`);
    }
  });

  it("allows genuinely public IPv6 addresses", () => {
    const allowed = [
      "2606:4700:4700::1111",
      "2001:4860:4860::8888",
      "::ffff:93.184.216.34",
    ];
    for (const ip of allowed) {
      assert.equal(isBlockedIpv6(ip), false, `Expected IPv6 ${ip} to be allowed`);
    }
  });

  it("blocks DNS resolution if ANY returned address is private", async () => {
    await assert.rejects(
      () =>
        resolveAndValidatePublicHost("dual.example.com", async () => [
          { address: "93.184.216.34", family: 4 },
          { address: "169.254.169.254", family: 4 },
        ]),
      (err: unknown) => err instanceof SsrfBlockedError
    );
  });

  it("enforces HTTPS, blocks redirects to private hosts, and enforces hop & body limits", async () => {
    // Non-HTTPS blocked
    await assert.rejects(
      () => safeFetchPublicHttps("http://example.com/.well-known/koshik-verify.txt"),
      (err: unknown) => err instanceof SsrfBlockedError && err.code === "INVALID_PROTOCOL"
    );

    // Credentials blocked
    await assert.rejects(
      () => safeFetchPublicHttps("https://user:pass@example.com/"),
      (err: unknown) => err instanceof SsrfBlockedError && err.code === "CREDENTIALS_IN_URL"
    );

    // Non-443 port blocked
    await assert.rejects(
      () => safeFetchPublicHttps("https://example.com:8443/"),
      (err: unknown) => err instanceof SsrfBlockedError && err.code === "INVALID_PORT"
    );

    // Redirect to private/metadata target blocked
    await assert.rejects(
      () =>
        safeFetchPublicHttps("https://example.com/", {
          lookupFn: async (hostname) => {
            if (hostname === "example.com") {
              return [{ address: "93.184.216.34", family: 4 }];
            }
            return [{ address: "169.254.169.254", family: 4 }];
          },
          transportFn: async () => ({
            status: 302,
            headers: { location: "https://metadata.internal/latest" },
            body: "",
          }),
        }),
      (err: unknown) => err instanceof SsrfBlockedError && err.code === "SSRF_PRIVATE_IP"
    );

    // Exceeding 3 redirects blocked
    await assert.rejects(
      () =>
        safeFetchPublicHttps("https://example.com/", {
          lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
          transportFn: async () => ({
            status: 301,
            headers: { location: "https://example.com/next" },
            body: "",
          }),
        }),
      (err: unknown) => err instanceof SsrfBlockedError && err.code === "TOO_MANY_REDIRECTS"
    );

    // Enforces redirect hop limit cleanly up to 3 hops and rejects oversized response
    let hopCount = 0;
    const redirected = await safeFetchPublicHttps("https://example.com/start", {
      lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
      transportFn: async () => {
        hopCount += 1;
        if (hopCount <= 2) {
          return {
            status: 302,
            headers: { location: `https://example.com/hop-${hopCount}` },
            body: "",
          };
        }
        return {
          status: 200,
          headers: {},
          body: "ok",
        };
      },
    });
    assert.equal(redirected.status, 200);
    assert.equal(redirected.finalUrl, "https://example.com/hop-2");
  });

  it("enforces the 512 KB max response body limit on Content-Length and streaming bodies", async () => {
    assert.throws(
      () =>
        assertContentLengthWithinLimit(
          { "content-length": String(SSRF_MAX_BODY_BYTES + 1) },
          SSRF_MAX_BODY_BYTES
        ),
      (err: unknown) =>
        err instanceof SsrfBlockedError && err.code === "RESPONSE_TOO_LARGE"
    );

    const oversizedStream = Readable.from([
      Buffer.alloc(300 * 1024, 0x61),
      Buffer.alloc(300 * 1024, 0x62),
    ]);
    await assert.rejects(
      () => readLimitedResponseStream(oversizedStream, SSRF_MAX_BODY_BYTES),
      (err: unknown) =>
        err instanceof SsrfBlockedError && err.code === "RESPONSE_TOO_LARGE"
    );
  });
});

describe("Domain Normalization & Ownership Verification", () => {
  it("normalizes domains and rejects invalid or non-public targets", () => {
    assert.equal(
      normalizeDomain("  HTTPS://Sub.Example.COM:443/path?a=1 "),
      "sub.example.com"
    );
    assert.equal(normalizeDomain("example.com."), "example.com");
    assert.equal(isLoopbackHost("localhost"), true);

    assert.throws(() => normalizeDomain("   "));
    assert.throws(() => normalizeDomain("https://user:pass@example.com"));
    assert.throws(() => assertVerifiableDomain("localhost"));
    assert.throws(() => assertVerifiableDomain("127.0.0.1"));
    assert.throws(() => assertVerifiableDomain("169.254.169.254"));
    assert.throws(() => assertVerifiableDomain("printer.local"));
    assert.throws(() => assertVerifiableDomain("intranet"));
  });

  it("generates 48-hex-char tokens and all 3 method instructions", () => {
    const token = generateVerificationToken();
    assert.match(token, /^[0-9a-f]{48}$/);

    const challenge = buildOwnershipChallenge("Example.COM", "dns-txt", token);
    assert.equal(challenge.domain, "example.com");
    assert.equal(challenge.recordName, "_koshik-verify.example.com");
    assert.equal(challenge.expectedValue, `koshik-verify=${token}`);

    const bundle = buildAllMethodInstructions("example.com", token);
    assert.equal(bundle.methods["dns-txt"].value, `koshik-verify=${token}`);
    assert.equal(bundle.methods["well-known"].value, token);
    assert.equal(
      bundle.methods["html-meta"].snippet,
      `<meta name="koshik-verify" content="${token}" />`
    );
  });

  it("verifies DNS TXT records across multi-chunk TXT strings", async () => {
    const token = generateVerificationToken();
    const futureExpiry = new Date(Date.now() + 60_000).toISOString();

    const okResult = await verifyDomainOwnership(
      {
        domain: "example.com",
        method: "dns-txt",
        token,
        expiresAtIso: futureExpiry,
      },
      {
        resolveTxtFn: async (host) => {
          if (host === "_koshik-verify.example.com") {
            return [["koshik-verify=", token]];
          }
          return [];
        },
      }
    );
    assert.equal(okResult.verified, true);

    const failResult = await verifyDomainOwnership(
      {
        domain: "example.com",
        method: "dns-txt",
        token,
        expiresAtIso: futureExpiry,
      },
      {
        resolveTxtFn: async () => [["v=spf1 -all"]],
      }
    );
    assert.equal(failResult.verified, false);
  });

  it("verifies .well-known exact token match and rejects mismatches", async () => {
    const token = generateVerificationToken();
    const futureExpiry = new Date(Date.now() + 60_000).toISOString();

    const okResult = await verifyDomainOwnership(
      {
        domain: "example.com",
        method: "well-known",
        token,
        expiresAtIso: futureExpiry,
      },
      {
        fetchFn: async () => ({
          status: 200,
          finalUrl: "https://example.com/.well-known/koshik-verify.txt",
          headers: {},
          body: `  ${token}\n`,
        }),
      }
    );
    assert.equal(okResult.verified, true);

    const wrongResult = await verifyDomainOwnership(
      {
        domain: "example.com",
        method: "well-known",
        token,
        expiresAtIso: futureExpiry,
      },
      {
        fetchFn: async () => ({
          status: 200,
          finalUrl: "https://example.com/.well-known/koshik-verify.txt",
          headers: {},
          body: "wrong-token",
        }),
      }
    );
    assert.equal(wrongResult.verified, false);
  });

  it("parses HTML meta tags safely regardless of attribute order and ignores comments", async () => {
    const token = generateVerificationToken();
    const futureExpiry = new Date(Date.now() + 60_000).toISOString();

    assert.deepEqual(
      extractHtmlMetaContents(
        `<!-- <meta name="koshik-verify" content="fake" /> -->
         <meta content='${token}' name='koshik-verify'>`,
        ["koshik-verify"]
      ),
      [token]
    );

    const okResult = await verifyDomainOwnership(
      {
        domain: "example.com",
        method: "html-meta",
        token,
        expiresAtIso: futureExpiry,
      },
      {
        fetchFn: async () => ({
          status: 200,
          finalUrl: "https://example.com/",
          headers: {},
          body: `<html><head><meta content="${token}" name="koshik-verify" /></head></html>`,
        }),
      }
    );
    assert.equal(okResult.verified, true);
  });

  it("rejects expired verification challenges", async () => {
    const token = generateVerificationToken();
    const pastExpiry = new Date(Date.now() - 1000).toISOString();

    const result = await verifyDomainOwnership({
      domain: "example.com",
      method: "dns-txt",
      token,
      expiresAtIso: pastExpiry,
    });
    assert.equal(result.verified, false);
    assert.match(result.reason ?? "", /expired/i);
  });
});

describe("Dual Store, Cookie Sealing & Repo Validation", () => {
  it("defaults to local-json storage when Supabase keys are absent and persists domain/repo records", async () => {
    assert.equal(resolveStorageMode({}), "local-json");
    assert.equal(
      resolveStorageMode({
        NEXT_PUBLIC_SUPABASE_URL: "https://demo.supabase.co",
        SUPABASE_SERVICE_ROLE_KEY: "sb_secret_demo",
      }),
      "supabase"
    );

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "koshik-store-"));
    try {
      const store = createKoshikStore({
        localFilePath: path.join(tmpDir, "store.json"),
      });
      const userId = "00000000-0000-4000-8000-000000000001";

      const challenge = await store.upsertDomainChallenge({
        user_id: userId,
        domain: "example.com",
        method: "dns-txt",
        token: "abc123",
        expires_at: new Date(Date.now() + 3600_000).toISOString(),
      });
      assert.equal(challenge.status, "pending");

      const updated = await store.updateDomainVerification(challenge.id, userId, {
        method: "dns-txt",
        status: "verified",
        verified_at: new Date().toISOString(),
      });
      assert.equal(updated?.status, "verified");

      const repo = await store.upsertConnectedRepo({
        user_id: userId,
        provider: "local",
        repo_full_name_or_path: tmpDir,
        default_branch: "main",
        permission_level: "local-owner",
      });
      assert.equal(repo.provider, "local");
      assert.equal((await store.listDomains(userId)).length, 1);
      assert.equal((await store.listConnectedRepos(userId)).length, 1);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("seals and unseals HttpOnly session cookies and detects tampering", () => {
    const sealed = sealGitHubSession({
      accessToken: "gho_test_token_value",
      login: "octocat",
      githubUserId: 42,
    });
    const unsealed = unsealGitHubSession(sealed);
    assert.equal(unsealed?.login, "octocat");
    assert.equal(unsealed?.accessToken, "gho_test_token_value");

    // Tamper payload
    const tampered = `${sealed.slice(0, -2)}xx`;
    assert.equal(unsealGitHubSession(tampered), null);

    const stateCookie = sealOAuthState("nonce123");
    assert.equal(verifyOAuthState(stateCookie, "nonce123"), true);
    assert.equal(verifyOAuthState(stateCookie, "wrong"), false);
  });

  it("validates GitHub slugs and local project directories safely", async () => {
    assert.equal(parseGitHubRepoSlug("org/repo-1").fullName, "org/repo-1");
    assert.throws(() => parseGitHubRepoSlug("../etc"), RepoAuthorizationError);
    assert.throws(() => parseGitHubRepoSlug("a/b/c"), RepoAuthorizationError);

    await assert.rejects(
      () => validateLocalWorkspacePath("relative/path"),
      RepoAuthorizationError
    );

    const currentProject = await validateLocalWorkspacePath(process.cwd());
    assert.ok(currentProject.detectedMarkers.includes("package.json"));
  });
});
