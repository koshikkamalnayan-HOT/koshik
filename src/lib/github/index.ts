import fs from "node:fs/promises";
import path from "node:path";

const GITHUB_SLUG_SEGMENT = /^[a-zA-Z0-9._-]+$/;

const PROJECT_MARKERS = [
  ".git",
  "package.json",
  "pyproject.toml",
  "requirements.txt",
  "go.mod",
  "Cargo.toml",
  "pom.xml",
  "build.gradle",
  "build.gradle.kts",
  "Gemfile",
  "composer.json",
] as const;

const BLOCKED_POSIX_ROOTS = new Set([
  "/",
  "/bin",
  "/boot",
  "/dev",
  "/etc",
  "/lib",
  "/lib64",
  "/proc",
  "/root",
  "/sbin",
  "/sys",
  "/usr",
  "/var",
]);

export interface GitHubOAuthSetupGuide {
  configured: false;
  message: string;
  requiredEnvVars: string[];
  recommendedCallbackUrl: string;
  steps: string[];
}

export interface GitHubOAuthConfig {
  configured: true;
  clientId: string;
  clientSecret: string;
  callbackUrl?: string;
}

export type GitHubOAuthConfigResult = GitHubOAuthConfig | GitHubOAuthSetupGuide;

export interface GitHubRepoSummary {
  id: number;
  fullName: string;
  private: boolean;
  defaultBranch: string;
  permissionLevel: "admin" | "push";
  htmlUrl: string;
}

export interface ValidatedLocalWorkspace {
  resolvedPath: string;
  defaultBranch: string;
  detectedMarkers: string[];
}

export class RepoAuthorizationError extends Error {
  public readonly statusCode: number;

  constructor(message: string, statusCode = 400) {
    super(message);
    this.name = "RepoAuthorizationError";
    this.statusCode = statusCode;
  }
}

export function buildGitHubSetupGuide(origin?: string): GitHubOAuthSetupGuide {
  const baseOrigin = origin?.replace(/\/+$/, "") || "http://localhost:3000";
  const callbackUrl = `${baseOrigin}/api/auth/github/callback`;
  return {
    configured: false,
    message:
      "GitHub OAuth is not configured yet. Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET in .env.local to connect GitHub repositories, or register a Local Workspace path below.",
    requiredEnvVars: ["GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET"],
    recommendedCallbackUrl: callbackUrl,
    steps: [
      "Create a GitHub OAuth App at https://github.com/settings/developers.",
      `Set Authorization callback URL to ${callbackUrl}.`,
      "Add GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET to .env.local (never commit .env.local).",
      "Restart the Next.js server and click Connect GitHub.",
    ],
  };
}

export function getGitHubOAuthConfig(
  origin?: string,
  env: Record<string, string | undefined> = process.env
): GitHubOAuthConfigResult {
  const clientId = env.GITHUB_CLIENT_ID?.trim();
  const clientSecret = env.GITHUB_CLIENT_SECRET?.trim();
  const callbackUrl = env.KOSHIK_GITHUB_CALLBACK_URL?.trim();

  if (!clientId || !clientSecret) {
    return buildGitHubSetupGuide(origin);
  }

  return {
    configured: true,
    clientId,
    clientSecret,
    ...(callbackUrl ? { callbackUrl } : {}),
  };
}

export async function exchangeGitHubOAuthCode(params: {
  code: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
}): Promise<string> {
  const response = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      "User-Agent": "Koshik-Security-Auditor/1.0",
    },
    body: JSON.stringify({
      client_id: params.clientId,
      client_secret: params.clientSecret,
      code: params.code,
      redirect_uri: params.redirectUri,
    }),
    cache: "no-store",
  });

  if (!response.ok) {
    throw new RepoAuthorizationError(
      `GitHub OAuth token exchange failed (${response.status}).`,
      502
    );
  }

  const data = (await response.json()) as {
    access_token?: string;
    error?: string;
    error_description?: string;
  };

  if (!data.access_token) {
    throw new RepoAuthorizationError(
      data.error_description || data.error || "GitHub OAuth did not return an access token.",
      401
    );
  }

  return data.access_token;
}

export async function fetchGitHubViewer(accessToken: string): Promise<{
  id: number;
  login: string;
}> {
  const response = await fetch("https://api.github.com/user", {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "Koshik-Security-Auditor/1.0",
    },
    cache: "no-store",
  });

  if (!response.ok) {
    throw new RepoAuthorizationError(
      `Failed to fetch authenticated GitHub user (${response.status}).`,
      401
    );
  }

  const data = (await response.json()) as { id?: number; login?: string };
  if (typeof data.id !== "number" || typeof data.login !== "string") {
    throw new RepoAuthorizationError("Malformed GitHub user profile response.", 502);
  }

  return { id: data.id, login: data.login };
}

interface GitHubApiRepo {
  id: number;
  full_name: string;
  private: boolean;
  default_branch?: string;
  html_url: string;
  permissions?: {
    admin?: boolean;
    push?: boolean;
    pull?: boolean;
  };
}

/**
 * Lists GitHub repositories accessible to the signed-in user where they hold
 * `push` or `admin` permission (read-only repos are excluded).
 */
export async function listAuthorizedGitHubRepos(
  accessToken: string
): Promise<GitHubRepoSummary[]> {
  const response = await fetch(
    "https://api.github.com/user/repos?per_page=100&sort=updated&affiliation=owner,collaborator,organization_member",
    {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "Koshik-Security-Auditor/1.0",
      },
      cache: "no-store",
    }
  );

  if (!response.ok) {
    throw new RepoAuthorizationError(
      `Failed to query GitHub repositories (${response.status}).`,
      response.status === 401 ? 401 : 502
    );
  }

  const repos = (await response.json()) as GitHubApiRepo[];
  return repos
    .filter((repo) => repo.permissions?.admin === true || repo.permissions?.push === true)
    .map((repo) => ({
      id: repo.id,
      fullName: repo.full_name,
      private: repo.private,
      defaultBranch: repo.default_branch || "main",
      permissionLevel: repo.permissions?.admin ? "admin" : "push",
      htmlUrl: repo.html_url,
    }));
}

/**
 * Parses and strictly validates an `owner/repo` slug against path traversal.
 */
export function parseGitHubRepoSlug(rawFullName: string): {
  owner: string;
  repo: string;
  fullName: string;
} {
  const trimmed = rawFullName.trim();
  const segments = trimmed.split("/");
  if (segments.length !== 2) {
    throw new RepoAuthorizationError(
      "Repository must be in exact 'owner/repo' format.",
      400
    );
  }

  const [owner, repo] = segments;
  if (
    !GITHUB_SLUG_SEGMENT.test(owner) ||
    !GITHUB_SLUG_SEGMENT.test(repo) ||
    owner === "." ||
    owner === ".." ||
    repo === "." ||
    repo === ".."
  ) {
    throw new RepoAuthorizationError(
      "Repository owner/name contains invalid characters.",
      400
    );
  }

  return { owner, repo, fullName: `${owner}/${repo}` };
}

/**
 * Verifies the authenticated GitHub user holds `push` or `admin` access to the
 * specified repository before permitting connection for scans & PR autofix.
 */
export async function verifyGitHubRepoPermission(
  accessToken: string,
  rawFullName: string
): Promise<{
  fullName: string;
  defaultBranch: string;
  permissionLevel: "admin" | "push";
}> {
  const { owner, repo } = parseGitHubRepoSlug(rawFullName);

  const response = await fetch(
    `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
    {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "Koshik-Security-Auditor/1.0",
      },
      cache: "no-store",
    }
  );

  if (response.status === 404 || response.status === 403) {
    throw new RepoAuthorizationError(
      `Repository "${owner}/${repo}" was not found or is not accessible to your GitHub account.`,
      403
    );
  }

  if (!response.ok) {
    throw new RepoAuthorizationError(
      `GitHub repository verification failed (${response.status}).`,
      502
    );
  }

  const data = (await response.json()) as GitHubApiRepo;
  const canWrite =
    data.permissions?.admin === true || data.permissions?.push === true;

  if (!canWrite) {
    throw new RepoAuthorizationError(
      `Insufficient permissions on "${data.full_name}": push or admin access is required to connect a repository.`,
      403
    );
  }

  return {
    fullName: data.full_name,
    defaultBranch: data.default_branch || "main",
    permissionLevel: data.permissions?.admin ? "admin" : "push",
  };
}

function isBlockedSystemDirectory(resolvedPath: string): boolean {
  const normalized = path.resolve(resolvedPath);
  const parsed = path.parse(normalized);

  // Reject filesystem roots such as "/" or "C:\"
  if (normalized === parsed.root) {
    return true;
  }

  const lower = normalized.toLowerCase();
  if (BLOCKED_POSIX_ROOTS.has(lower)) {
    return true;
  }

  // Block sensitive Windows OS directories
  if (
    /^[a-z]:\\(windows|program files|program files \(x86\)|programdata)(\\|$)/i.test(
      normalized
    )
  ) {
    return true;
  }

  return false;
}

async function detectGitHeadBranch(repoPath: string): Promise<string> {
  try {
    const headRaw = await fs.readFile(
      path.join(/*turbopackIgnore: true*/ repoPath, ".git", "HEAD"),
      "utf8"
    );
    const match = /^ref:\s*refs\/heads\/([^\r\n]+)$/m.exec(headRaw.trim());
    if (match?.[1]) {
      return match[1].trim();
    }
  } catch {
    // Worktrees or non-git projects fall back cleanly.
  }
  return "main";
}

/**
 * Normalizes and validates a local workspace path:
 * - Rejects null bytes, relative paths, and OS system directories
 * - Resolves symlinks via `realpath` and verifies the target is a directory
 * - Confirms the directory contains a `.git` repo or recognized project manifest
 */
export async function validateLocalWorkspacePath(
  rawPath: string
): Promise<ValidatedLocalWorkspace> {
  const trimmed = rawPath.trim();
  if (!trimmed || trimmed.includes("\0")) {
    throw new RepoAuthorizationError("Workspace path is invalid.", 400);
  }

  if (!path.isAbsolute(trimmed)) {
    throw new RepoAuthorizationError(
      "Workspace path must be an absolute directory path (e.g., D:\\projects\\my-app or /home/user/my-app).",
      400
    );
  }

  const normalized = path.normalize(trimmed);
  if (isBlockedSystemDirectory(normalized)) {
    throw new RepoAuthorizationError(
      "System directories and filesystem roots cannot be registered as audit workspaces.",
      403
    );
  }

  let realPath: string;
  try {
    realPath = await fs.realpath(normalized);
  } catch {
    throw new RepoAuthorizationError(
      `Directory does not exist or cannot be accessed: ${normalized}`,
      400
    );
  }

  if (isBlockedSystemDirectory(realPath)) {
    throw new RepoAuthorizationError(
      "Resolved path points to a protected system directory.",
      403
    );
  }

  const stat = await fs.stat(realPath);
  if (!stat.isDirectory()) {
    throw new RepoAuthorizationError(
      `Target path is not a directory: ${realPath}`,
      400
    );
  }

  const detectedMarkers: string[] = [];
  for (const marker of PROJECT_MARKERS) {
    try {
      await fs.access(path.join(/*turbopackIgnore: true*/ realPath, marker));
      detectedMarkers.push(marker);
    } catch {
      // Marker absent; continue checking.
    }
  }

  if (detectedMarkers.length === 0) {
    throw new RepoAuthorizationError(
      `Directory "${realPath}" does not appear to be a valid git repository or software project (no .git or project manifest found).`,
      400
    );
  }

  const defaultBranch = detectedMarkers.includes(".git")
    ? await detectGitHeadBranch(realPath)
    : "main";

  return {
    resolvedPath: realPath,
    defaultBranch,
    detectedMarkers,
  };
}
