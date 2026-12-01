import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DEFAULT_LOCAL_USER_ID } from "../db/store";

export const GITHUB_SESSION_COOKIE = "koshik_gh_session";
export const GITHUB_OAUTH_STATE_COOKIE = "koshik_gh_oauth_state";
const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours
const STATE_TTL_MS = 10 * 60 * 1000; // 10 minutes

export interface GitHubSessionPayload {
  accessToken: string;
  login: string;
  githubUserId: number;
  issuedAtMs: number;
  expiresAtMs: number;
}

interface OAuthStatePayload {
  state: string;
  expiresAtMs: number;
}

declare global {
  var __koshikEphemeralSessionKey: Buffer | undefined;
}

/**
 * Resolves a 32-byte symmetric key for AES-256-GCM cookie sealing without
 * ever relying on hardcoded secret string literals.
 */
function resolveSessionEncryptionKey(): Buffer {
  const configured =
    process.env.KOSHIK_SESSION_SECRET?.trim() ||
    process.env.KOSHIK_VERIFICATION_SECRET?.trim();
  if (configured) {
    return crypto.createHash("sha256").update(configured, "utf8").digest();
  }

  if (globalThis.__koshikEphemeralSessionKey) {
    return globalThis.__koshikEphemeralSessionKey;
  }

  if (process.env.NODE_ENV !== "production") {
    const keyDir = path.join(process.cwd(), ".koshik-data");
    const keyPath = path.join(keyDir, ".session-key");
    try {
      const existingHex = fs.readFileSync(keyPath, "utf8").trim();
      if (/^[0-9a-f]{64}$/i.test(existingHex)) {
        const key = Buffer.from(existingHex, "hex");
        globalThis.__koshikEphemeralSessionKey = key;
        return key;
      }
    } catch {
      // Generate a fresh random dev key below.
    }

    const generated = crypto.randomBytes(32);
    try {
      fs.mkdirSync(keyDir, { recursive: true });
      fs.writeFileSync(keyPath, generated.toString("hex"), {
        encoding: "utf8",
        mode: 0o600,
      });
    } catch {
      // If filesystem is read-only, keep the random key in memory.
    }
    globalThis.__koshikEphemeralSessionKey = generated;
    return generated;
  }

  // Fail-safe per-boot random key in production when env var is omitted.
  const perBootRandom = crypto.randomBytes(32);
  globalThis.__koshikEphemeralSessionKey = perBootRandom;
  return perBootRandom;
}

function sealJson<T extends object>(payload: T): string {
  const key = resolveSessionEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const plaintext = Buffer.from(JSON.stringify(payload), "utf8");
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${iv.toString("base64url")}.${authTag.toString("base64url")}.${encrypted.toString("base64url")}`;
}

function unsealJson<T>(sealed: string | undefined | null): T | null {
  if (!sealed) return null;
  const parts = sealed.split(".");
  if (parts.length !== 3) return null;

  try {
    const [ivB64, tagB64, dataB64] = parts;
    const iv = Buffer.from(ivB64, "base64url");
    const authTag = Buffer.from(tagB64, "base64url");
    const ciphertext = Buffer.from(dataB64, "base64url");
    if (iv.length !== 12 || authTag.length !== 16) {
      return null;
    }

    const key = resolveSessionEncryptionKey();
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([
      decipher.update(ciphertext),
      decipher.final(),
    ]);
    return JSON.parse(decrypted.toString("utf8")) as T;
  } catch {
    return null;
  }
}

export function sealGitHubSession(input: {
  accessToken: string;
  login: string;
  githubUserId: number;
}): string {
  const now = Date.now();
  return sealJson<GitHubSessionPayload>({
    accessToken: input.accessToken,
    login: input.login,
    githubUserId: input.githubUserId,
    issuedAtMs: now,
    expiresAtMs: now + SESSION_TTL_MS,
  });
}

export function unsealGitHubSession(
  cookieValue: string | undefined | null
): GitHubSessionPayload | null {
  const parsed = unsealJson<GitHubSessionPayload>(cookieValue);
  if (!parsed || typeof parsed.accessToken !== "string") {
    return null;
  }
  if (Date.now() > parsed.expiresAtMs) {
    return null;
  }
  return parsed;
}

export function sealOAuthState(state: string): string {
  return sealJson<OAuthStatePayload>({
    state,
    expiresAtMs: Date.now() + STATE_TTL_MS,
  });
}

export function verifyOAuthState(
  cookieValue: string | undefined | null,
  returnedState: string | null
): boolean {
  if (!returnedState) return false;
  const parsed = unsealJson<OAuthStatePayload>(cookieValue);
  if (!parsed || Date.now() > parsed.expiresAtMs) {
    return false;
  }

  const a = Buffer.from(parsed.state, "utf8");
  const b = Buffer.from(returnedState, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Shared hardened cookie attributes for all session/OAuth cookies.
 */
export function buildSessionCookieOptions(maxAgeSeconds: number) {
  return {
    httpOnly: true,
    sameSite: "lax" as const,
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: maxAgeSeconds,
  };
}

/**
 * Derives a deterministic RFC 4122 UUID from a GitHub user ID, or returns the
 * local single-operator UUID when running without GitHub sign-in.
 */
export function resolveOperatorUserId(
  session: GitHubSessionPayload | null
): string {
  if (!session) {
    return DEFAULT_LOCAL_USER_ID;
  }

  const hash = crypto
    .createHash("sha256")
    .update(`koshik:github-user:${session.githubUserId}`, "utf8")
    .digest();
  // Set UUID v4/v5-compatible version & variant bits
  hash[6] = (hash[6] & 0x0f) | 0x50;
  hash[8] = (hash[8] & 0x3f) | 0x80;
  const hex = hash.subarray(0, 16).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}
