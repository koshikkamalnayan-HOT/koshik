"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import type {
  ConnectedRepoRecord,
  ScanRunRecord,
  VerifiedDomainRecord,
} from "@/lib/db/types";
import type { VerificationMethod } from "@/lib/types/security";

interface MethodInstruction {
  method: VerificationMethod;
  title: string;
  target: string;
  value: string;
  snippet: string;
}

interface ChallengeBundle {
  domain: string;
  token: string;
  expiresAtIso: string;
  methods: Record<VerificationMethod, MethodInstruction>;
}

interface DomainEntry extends VerifiedDomainRecord {
  instructions: ChallengeBundle;
}

interface GitHubSetupGuide {
  configured: false;
  message: string;
  requiredEnvVars: string[];
  recommendedCallbackUrl: string;
  steps: string[];
}

interface GitHubAuthInfo {
  configured: boolean;
  connected: boolean;
  login: string | null;
  setupGuide: GitHubSetupGuide | null;
}

interface GitHubRepoOption {
  id: number;
  fullName: string;
  private: boolean;
  defaultBranch: string;
  permissionLevel: "admin" | "push";
}

const METHOD_ORDER: VerificationMethod[] = [
  "dns-txt",
  "well-known",
  "html-meta",
];

const STATUS_BADGE_CLASS: Record<string, string> = {
  verified: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  pending: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  failed: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  expired: "border-zinc-600 bg-zinc-800 text-zinc-400",
};

const OAUTH_ERROR_MESSAGES: Record<string, string> = {
  oauth_denied: "GitHub OAuth authorization was cancelled or denied.",
  invalid_state: "OAuth state verification failed. Please retry connecting GitHub.",
  token_exchange_failed:
    "Unable to complete GitHub OAuth token exchange. Check your client secret and callback URL.",
};

interface ScanRunSummary extends ScanRunRecord {
  targetLabel?: string;
}

interface ScannerToolStatus {
  tool: string;
  available: boolean;
  version?: string;
  versionWarning?: string;
  installHint: string;
}

interface ConsoleSnapshot {
  storageMode: string;
  domains: DomainEntry[];
  repos: ConnectedRepoRecord[];
  githubAuth: GitHubAuthInfo | null;
  githubRepos: GitHubRepoOption[];
  scans: ScanRunSummary[];
  tools: ScannerToolStatus[];
}

async function fetchConsoleSnapshot(): Promise<ConsoleSnapshot> {
  const [domainsRes, reposRes, scansRes, toolsRes] = await Promise.all([
    fetch("/api/verify/domains", { cache: "no-store" }),
    fetch("/api/repos", { cache: "no-store" }),
    fetch("/api/scans", { cache: "no-store" }),
    fetch("/api/scans/tools", { cache: "no-store" }),
  ]);

  let storageMode = "local-json";
  let domains: DomainEntry[] = [];
  let repos: ConnectedRepoRecord[] = [];
  let githubAuth: GitHubAuthInfo | null = null;
  let githubRepos: GitHubRepoOption[] = [];
  let scans: ScanRunSummary[] = [];
  let tools: ScannerToolStatus[] = [];

  if (domainsRes.ok) {
    const domainsJson = (await domainsRes.json()) as {
      storageMode: string;
      domains: DomainEntry[];
    };
    storageMode = domainsJson.storageMode;
    domains = domainsJson.domains;
  }

  if (reposRes.ok) {
    const reposJson = (await reposRes.json()) as {
      storageMode: string;
      repos: ConnectedRepoRecord[];
      githubAuth: GitHubAuthInfo;
    };
    storageMode = reposJson.storageMode;
    repos = reposJson.repos;
    githubAuth = reposJson.githubAuth;

    if (reposJson.githubAuth.connected) {
      const ghReposRes = await fetch("/api/repos/github", {
        cache: "no-store",
      });
      if (ghReposRes.ok) {
        const ghReposJson = (await ghReposRes.json()) as {
          repos: GitHubRepoOption[];
        };
        githubRepos = ghReposJson.repos;
      }
    }
  }

  if (scansRes.ok) {
    const scansJson = (await scansRes.json()) as {
      scans: ScanRunSummary[];
    };
    scans = scansJson.scans ?? [];
  }

  if (toolsRes.ok) {
    const toolsJson = (await toolsRes.json()) as {
      tools: ScannerToolStatus[];
    };
    tools = toolsJson.tools ?? [];
  }

  return { storageMode, domains, repos, githubAuth, githubRepos, scans, tools };
}

export function VerifyConsole() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const githubConnectedNotice = searchParams.get("github") === "connected";
  const githubErrorCode = searchParams.get("github_error");

  const [storageMode, setStorageMode] = useState<string>("loading");
  const [domains, setDomains] = useState<DomainEntry[]>([]);
  const [repos, setRepos] = useState<ConnectedRepoRecord[]>([]);
  const [scans, setScans] = useState<ScanRunSummary[]>([]);
  const [scannerTools, setScannerTools] = useState<ScannerToolStatus[]>([]);
  const [githubAuth, setGithubAuth] = useState<GitHubAuthInfo | null>(null);
  const [githubRepos, setGithubRepos] = useState<GitHubRepoOption[]>([]);

  const [domainInput, setDomainInput] = useState("");
  const [selectedDomainId, setSelectedDomainId] = useState<string | null>(null);
  const [activeMethod, setActiveMethod] =
    useState<VerificationMethod>("dns-txt");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [challengeLoading, setChallengeLoading] = useState(false);
  const [verifyLoading, setVerifyLoading] = useState(false);
  const [scanningDomainId, setScanningDomainId] = useState<string | null>(null);
  const [scanningRepoId, setScanningRepoId] = useState<string | null>(null);
  const [domainFeedback, setDomainFeedback] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);

  const [localPathInput, setLocalPathInput] = useState("");
  const [localLoading, setLocalLoading] = useState(false);
  const [selectedGithubRepo, setSelectedGithubRepo] = useState("");
  const [manualGithubRepo, setManualGithubRepo] = useState("");
  const [repoLoading, setRepoLoading] = useState(false);
  const [repoFeedback, setRepoFeedback] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);

  const applySnapshot = useCallback((snapshot: ConsoleSnapshot) => {
    setStorageMode(snapshot.storageMode);
    setDomains(snapshot.domains);
    if (snapshot.domains.length > 0) {
      setSelectedDomainId((prev) => prev ?? snapshot.domains[0].id);
    }
    setRepos(snapshot.repos);
    setScans(snapshot.scans);
    setScannerTools(snapshot.tools);
    setGithubAuth(snapshot.githubAuth);
    setGithubRepos(snapshot.githubRepos);
    if (snapshot.githubRepos.length > 0) {
      setSelectedGithubRepo(
        (prev) => prev || snapshot.githubRepos[0].fullName
      );
    }
  }, []);

  const loadState = useCallback(async () => {
    const snapshot = await fetchConsoleSnapshot();
    applySnapshot(snapshot);
  }, [applySnapshot]);

  useEffect(() => {
    let active = true;
    void fetchConsoleSnapshot().then((snapshot) => {
      if (active) {
        applySnapshot(snapshot);
      }
    });
    return () => {
      active = false;
    };
  }, [applySnapshot]);

  const activeDomain =
    domains.find((entry) => entry.id === selectedDomainId) ?? domains[0] ?? null;

  async function handleGenerateChallenge(e: React.FormEvent) {
    e.preventDefault();
    setChallengeLoading(true);
    setDomainFeedback(null);

    try {
      const res = await fetch("/api/verify/challenge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: domainInput, method: activeMethod }),
      });
      const data = (await res.json()) as {
        error?: string;
        record?: VerifiedDomainRecord;
      };

      if (!res.ok || !data.record) {
        setDomainFeedback({
          ok: false,
          message: data.error || "Unable to create verification challenge.",
        });
        return;
      }

      setDomainInput("");
      setSelectedDomainId(data.record.id);
      setDomainFeedback({
        ok: true,
        message: `Generated 24-hour challenge for ${data.record.domain}. Add one of the records below and click Verify Now.`,
      });
      await loadState();
    } catch {
      setDomainFeedback({
        ok: false,
        message: "Network error while generating verification challenge.",
      });
    } finally {
      setChallengeLoading(false);
    }
  }

  async function handleVerifyNow() {
    if (!activeDomain) return;
    setVerifyLoading(true);
    setDomainFeedback(null);

    try {
      const res = await fetch("/api/verify/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          domainId: activeDomain.id,
          method: activeMethod,
        }),
      });
      const data = (await res.json()) as {
        error?: string;
        result?: { verified: boolean; reason?: string; method: string };
      };

      if (data.result?.verified) {
        setDomainFeedback({
          ok: true,
          message: `Ownership verified for ${activeDomain.domain} via ${data.result.method}. Ready for Phase 3 passive URL scanning.`,
        });
      } else {
        setDomainFeedback({
          ok: false,
          message:
            data.result?.reason ||
            data.error ||
            "Domain verification did not match yet.",
        });
      }
      await loadState();
    } catch {
      setDomainFeedback({
        ok: false,
        message: "Network error while checking domain verification.",
      });
    } finally {
      setVerifyLoading(false);
    }
  }

  async function handleCopy(key: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => {
        setCopiedKey((current) => (current === key ? null : current));
      }, 1800);
    } catch {
      setCopiedKey(null);
    }
  }

  async function handleRegisterLocal(e: React.FormEvent) {
    e.preventDefault();
    setLocalLoading(true);
    setRepoFeedback(null);

    try {
      const res = await fetch("/api/repos/local", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: localPathInput }),
      });
      const data = (await res.json()) as {
        error?: string;
        repo?: ConnectedRepoRecord;
        detectedMarkers?: string[];
      };

      if (!res.ok || !data.repo) {
        setRepoFeedback({
          ok: false,
          message: data.error || "Failed to register local workspace.",
        });
        return;
      }

      setLocalPathInput("");
      setRepoFeedback({
        ok: true,
        message: `Connected local workspace "${data.repo.repo_full_name_or_path}" (markers: ${(data.detectedMarkers ?? []).join(", ")}).`,
      });
      await loadState();
    } catch {
      setRepoFeedback({
        ok: false,
        message: "Network error while registering local workspace.",
      });
    } finally {
      setLocalLoading(false);
    }
  }

  async function handleConnectGitHubRepo(fullName: string) {
    if (!fullName.trim()) return;
    setRepoLoading(true);
    setRepoFeedback(null);

    try {
      const res = await fetch("/api/repos/github", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fullName }),
      });
      const data = (await res.json()) as {
        error?: string;
        repo?: ConnectedRepoRecord;
      };

      if (!res.ok || !data.repo) {
        setRepoFeedback({
          ok: false,
          message: data.error || "Failed to authorize GitHub repository.",
        });
        return;
      }

      setManualGithubRepo("");
      setRepoFeedback({
        ok: true,
        message: `Authorized GitHub repository "${data.repo.repo_full_name_or_path}" (${data.repo.permission_level} permission verified).`,
      });
      await loadState();
    } catch {
      setRepoFeedback({
        ok: false,
        message: "Network error while verifying GitHub repository permissions.",
      });
    } finally {
      setRepoLoading(false);
    }
  }

  async function handleGithubLogout() {
    await fetch("/api/auth/github/logout", { method: "POST" });
    await loadState();
  }

  async function handleRunPassiveUrlScan(domainId: string) {
    setScanningDomainId(domainId);
    setDomainFeedback(null);

    try {
      const res = await fetch("/api/scans/url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domainId }),
      });
      const data = (await res.json()) as {
        error?: string;
        scanRun?: ScanRunRecord;
      };

      if (!res.ok || !data.scanRun) {
        setDomainFeedback({
          ok: false,
          message: data.error || "Passive URL scan could not complete.",
        });
        await loadState();
        return;
      }

      router.push(`/scans/${data.scanRun.id}`);
    } catch {
      setDomainFeedback({
        ok: false,
        message: "Network error while executing passive URL scan.",
      });
    } finally {
      setScanningDomainId(null);
    }
  }

  async function handleRunCodeScan(repoId: string) {
    setScanningRepoId(repoId);
    setRepoFeedback(null);

    try {
      const res = await fetch("/api/scans/code", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repoId }),
      });
      const data = (await res.json()) as {
        error?: string;
        scanRun?: ScanRunRecord;
      };

      if (!res.ok || !data.scanRun) {
        setRepoFeedback({
          ok: false,
          message: data.error || "Static code scan could not complete.",
        });
        await loadState();
        return;
      }

      router.push(`/scans/${data.scanRun.id}`);
    } catch {
      setRepoFeedback({
        ok: false,
        message: "Network error while executing static code scan.",
      });
    } finally {
      setScanningRepoId(null);
    }
  }

  const verifiedDomains = domains.filter((d) => d.status === "verified");

  return (
    <main className="mx-auto flex w-full max-w-6xl flex-1 flex-col gap-8 px-6 py-10 font-sans">
      <header className="flex flex-wrap items-start justify-between gap-4 border-b border-zinc-800 pb-6">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <Link
              href="/"
              className="rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1 font-mono text-xs text-zinc-400 transition-colors hover:border-zinc-700 hover:text-zinc-200"
            >
              ← Home
            </Link>
            <span className="inline-flex items-center rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 font-mono text-xs text-emerald-300">
              Phase 2 · Permission &amp; Verification Gate
            </span>
            <span className="inline-flex items-center rounded-full border border-zinc-700 bg-zinc-900 px-2.5 py-1 font-mono text-xs text-zinc-400">
              Storage: {storageMode}
            </span>
          </div>
          <h1 className="text-3xl font-semibold tracking-tight text-white">
            Domain Ownership &amp; Authorized Repositories
          </h1>
          <p className="max-w-3xl text-sm leading-relaxed text-zinc-400">
            Koshik strictly blocks scanning until domain ownership is proven via
            DNS TXT, HTTPS <code className="text-zinc-200">.well-known</code>, or
            HTML <code className="text-zinc-200">&lt;meta&gt;</code> tags, and
            verifies write authorization on every connected repository.
          </p>
        </div>
      </header>

      {githubConnectedNotice && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
          GitHub OAuth connected cleanly via encrypted HttpOnly session cookie.
        </div>
      )}

      {githubErrorCode && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          {OAUTH_ERROR_MESSAGES[githubErrorCode] ??
            "GitHub OAuth could not be completed."}
        </div>
      )}

      <div className="grid gap-8 lg:grid-cols-2">
        {/* Domain Ownership Verification Panel */}
        <section className="flex flex-col gap-5 rounded-2xl border border-zinc-800 bg-zinc-900/50 p-6">
          <div>
            <h2 className="text-lg font-semibold text-white">
              1. Verify Domain Ownership
            </h2>
            <p className="mt-1 text-xs text-zinc-400">
              Protected by strict SSRF IP filtering (loopback, RFC1918, CGNAT,
              and cloud metadata endpoints blocked).
            </p>
          </div>

          <form onSubmit={handleGenerateChallenge} className="flex gap-2">
            <input
              type="text"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="example.com"
              aria-label="Domain to verify"
              className="flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-sm text-white placeholder-zinc-500 focus:border-emerald-500 focus:outline-none"
              required
            />
            <button
              type="submit"
              disabled={challengeLoading}
              className="rounded-lg bg-emerald-500 px-4 py-2 text-sm font-medium text-zinc-950 transition-colors hover:bg-emerald-400 disabled:opacity-50"
            >
              {challengeLoading ? "Generating..." : "Generate Challenge"}
            </button>
          </form>

          {domainFeedback && (
            <div
              className={`rounded-lg border px-3 py-2 text-xs leading-relaxed ${
                domainFeedback.ok
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
                  : "border-rose-500/30 bg-rose-500/10 text-rose-200"
              }`}
            >
              {domainFeedback.message}
            </div>
          )}

          {activeDomain && (
            <div className="space-y-4 rounded-xl border border-zinc-800 bg-zinc-950/70 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-mono text-sm font-semibold text-white">
                    {activeDomain.domain}
                  </span>
                  <p className="font-mono text-[11px] text-zinc-500">
                    Expires: {new Date(activeDomain.expires_at).toLocaleString()}
                  </p>
                </div>
                <span
                  className={`rounded-full border px-2.5 py-0.5 font-mono text-xs ${
                    STATUS_BADGE_CLASS[activeDomain.status] ??
                    STATUS_BADGE_CLASS.pending
                  }`}
                >
                  {activeDomain.status}
                </span>
              </div>

              <div className="flex flex-wrap gap-2">
                {METHOD_ORDER.map((method) => {
                  const info = activeDomain.instructions.methods[method];
                  const selected = activeMethod === method;
                  return (
                    <button
                      key={method}
                      type="button"
                      onClick={() => setActiveMethod(method)}
                      className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
                        selected
                          ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300"
                          : "border-zinc-800 bg-zinc-900 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
                      }`}
                    >
                      {info.title}
                    </button>
                  );
                })}
              </div>

              {(() => {
                const current = activeDomain.instructions.methods[activeMethod];
                return (
                  <div className="space-y-2 rounded-lg border border-zinc-800 bg-zinc-900/70 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs text-zinc-400">
                        Target: <code className="text-zinc-200">{current.target}</code>
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          handleCopy(`${activeDomain.id}:${activeMethod}`, current.snippet)
                        }
                        className="rounded border border-zinc-700 bg-zinc-800 px-2.5 py-1 font-mono text-[11px] text-zinc-200 hover:border-zinc-600"
                      >
                        {copiedKey === `${activeDomain.id}:${activeMethod}`
                          ? "Copied!"
                          : "Copy Snippet"}
                      </button>
                    </div>
                    <pre className="overflow-x-auto rounded bg-zinc-950 p-2.5 font-mono text-xs text-emerald-300">
                      {current.snippet}
                    </pre>
                  </div>
                );
              })()}

              <div className="flex items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={handleVerifyNow}
                  disabled={verifyLoading}
                  className="rounded-lg border border-emerald-500/40 bg-emerald-500/20 px-4 py-2 text-xs font-semibold text-emerald-200 transition-colors hover:bg-emerald-500/30 disabled:opacity-50"
                >
                  {verifyLoading
                    ? "Verifying..."
                    : `Verify Now (${activeDomain.instructions.methods[activeMethod].title})`}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    handleCopy(`token:${activeDomain.id}`, activeDomain.token)
                  }
                  className="font-mono text-[11px] text-zinc-400 underline-offset-2 hover:text-zinc-200 hover:underline"
                >
                  {copiedKey === `token:${activeDomain.id}`
                    ? "Token Copied!"
                    : "Copy Raw Token"}
                </button>
              </div>
            </div>
          )}

          {domains.length > 0 && (
            <div className="space-y-2">
              <h3 className="font-mono text-xs uppercase tracking-wider text-zinc-500">
                Registered Domains ({domains.length})
              </h3>
              <ul className="space-y-1.5">
                {domains.map((entry) => (
                  <li
                    key={entry.id}
                    className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs transition-colors ${
                      activeDomain?.id === entry.id
                        ? "border-emerald-500/40 bg-zinc-950 text-white"
                        : "border-zinc-800 bg-zinc-950/40 text-zinc-300 hover:border-zinc-700"
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedDomainId(entry.id);
                        setActiveMethod(entry.method);
                      }}
                      className="flex min-w-0 flex-1 items-center justify-between gap-2 text-left"
                    >
                      <span className="truncate font-mono">{entry.domain}</span>
                      <span className="flex shrink-0 items-center gap-2">
                        <span className="font-mono text-[11px] text-zinc-500">
                          {entry.method}
                        </span>
                        <span
                          className={`rounded-full border px-2 py-0.5 font-mono text-[11px] ${
                            STATUS_BADGE_CLASS[entry.status] ??
                            STATUS_BADGE_CLASS.pending
                          }`}
                        >
                          {entry.status}
                        </span>
                      </span>
                    </button>
                    {entry.status === "verified" && (
                      <button
                        type="button"
                        onClick={() => handleRunPassiveUrlScan(entry.id)}
                        disabled={scanningDomainId === entry.id}
                        className="shrink-0 rounded-md bg-emerald-500 px-2.5 py-1 text-[11px] font-semibold text-zinc-950 transition-colors hover:bg-emerald-400 disabled:opacity-50"
                      >
                        {scanningDomainId === entry.id
                          ? "Scanning..."
                          : "Run Passive URL Scan"}
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>

        {/* Authorized Repository Connection Panel */}
        <section className="flex flex-col gap-5 rounded-2xl border border-zinc-800 bg-zinc-900/50 p-6">
          <div>
            <h2 className="text-lg font-semibold text-white">
              2. Connect Authorized Repositories
            </h2>
            <p className="mt-1 text-xs text-zinc-400">
              GitHub repositories require verified{" "}
              <code className="text-zinc-200">push</code> or{" "}
              <code className="text-zinc-200">admin</code> permissions; tokens
              stay strictly in encrypted HttpOnly cookies.
            </p>
          </div>

          {repoFeedback && (
            <div
              className={`rounded-lg border px-3 py-2 text-xs leading-relaxed ${
                repoFeedback.ok
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
                  : "border-rose-500/30 bg-rose-500/10 text-rose-200"
              }`}
            >
              {repoFeedback.message}
            </div>
          )}

          {/* GitHub OAuth Card */}
          <div className="space-y-3 rounded-xl border border-zinc-800 bg-zinc-950/70 p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-medium text-white">
                GitHub OAuth Connection
              </span>
              {githubAuth?.connected ? (
                <div className="flex items-center gap-2">
                  <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-xs text-emerald-300">
                    @{githubAuth.login}
                  </span>
                  <button
                    type="button"
                    onClick={handleGithubLogout}
                    className="rounded border border-zinc-700 px-2 py-0.5 text-xs text-zinc-400 hover:text-white"
                  >
                    Disconnect
                  </button>
                </div>
              ) : githubAuth?.configured ? (
                <a
                  href="/api/auth/github"
                  className="rounded-lg bg-white px-3 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-zinc-200"
                >
                  Connect GitHub
                </a>
              ) : (
                <span className="rounded-full border border-zinc-700 bg-zinc-900 px-2.5 py-0.5 font-mono text-[11px] text-zinc-400">
                  OAuth Not Configured
                </span>
              )}
            </div>

            {githubAuth && !githubAuth.configured && githubAuth.setupGuide && (
              <div className="space-y-2 rounded-lg border border-zinc-800 bg-zinc-900/60 p-3 text-xs text-zinc-400">
                <p>{githubAuth.setupGuide.message}</p>
                <ol className="list-inside list-decimal space-y-1 text-[11px] text-zinc-400">
                  {githubAuth.setupGuide.steps.map((step) => (
                    <li key={step}>{step}</li>
                  ))}
                </ol>
              </div>
            )}

            {githubAuth?.connected && (
              <div className="space-y-3">
                {githubRepos.length > 0 && (
                  <div className="flex gap-2">
                    <select
                      value={selectedGithubRepo}
                      onChange={(e) => setSelectedGithubRepo(e.target.value)}
                      aria-label="Select authorized GitHub repository"
                      className="flex-1 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 font-mono text-xs text-white focus:border-emerald-500 focus:outline-none"
                    >
                      {githubRepos.map((repo) => (
                        <option key={repo.id} value={repo.fullName}>
                          {repo.fullName} ({repo.permissionLevel})
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      disabled={repoLoading || !selectedGithubRepo}
                      onClick={() => handleConnectGitHubRepo(selectedGithubRepo)}
                      className="rounded-lg bg-emerald-500 px-3 py-2 text-xs font-medium text-zinc-950 hover:bg-emerald-400 disabled:opacity-50"
                    >
                      {repoLoading ? "Checking..." : "Connect Repo"}
                    </button>
                  </div>
                )}

                <div className="flex gap-2">
                  <input
                    type="text"
                    value={manualGithubRepo}
                    onChange={(e) => setManualGithubRepo(e.target.value)}
                    placeholder="owner/repository"
                    aria-label="GitHub repository owner/name"
                    className="flex-1 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 font-mono text-xs text-white placeholder-zinc-500 focus:border-emerald-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    disabled={repoLoading || !manualGithubRepo.trim()}
                    onClick={() => handleConnectGitHubRepo(manualGithubRepo)}
                    className="rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-2 text-xs font-medium text-zinc-200 hover:border-zinc-600 disabled:opacity-50"
                  >
                    Verify &amp; Add
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Local Workspace Registration */}
          <form
            onSubmit={handleRegisterLocal}
            className="space-y-3 rounded-xl border border-zinc-800 bg-zinc-950/70 p-4"
          >
            <div>
              <span className="text-sm font-medium text-white">
                Local Workspace Directory
              </span>
              <p className="mt-0.5 text-xs text-zinc-400">
                Register an authorized local project folder (must contain{" "}
                <code className="text-zinc-300">.git</code> or a recognized
                manifest).
              </p>
            </div>
            <div className="flex gap-2">
              <input
                type="text"
                value={localPathInput}
                onChange={(e) => setLocalPathInput(e.target.value)}
                placeholder="D:\koshik"
                aria-label="Absolute local workspace path"
                className="flex-1 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 font-mono text-sm text-white placeholder-zinc-500 focus:border-emerald-500 focus:outline-none"
                required
              />
              <button
                type="submit"
                disabled={localLoading}
                className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-zinc-950 transition-colors hover:bg-emerald-400 disabled:opacity-50"
              >
                {localLoading ? "Validating..." : "Register Local"}
              </button>
            </div>
          </form>

          {/* Scanner Engine Status Strip */}
          <div className="space-y-2 rounded-xl border border-zinc-800 bg-zinc-950/60 p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-[11px] uppercase tracking-wider text-zinc-400">
                Scanner Engine Status
              </span>
              <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                Built-in Engine: Ready
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {scannerTools.map((tool) => (
                <span
                  key={tool.tool}
                  title={
                    tool.available
                      ? `${tool.tool} ${tool.version ?? ""} available`
                      : `Missing — ${tool.installHint}`
                  }
                  className={`rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                    tool.available && !tool.versionWarning
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : "border-zinc-800 bg-zinc-900 text-zinc-400"
                  }`}
                >
                  {tool.tool}:{" "}
                  {tool.available
                    ? tool.versionWarning
                      ? "Upgrade >=0.70"
                      : `Ready${tool.version ? ` v${tool.version}` : ""}`
                    : "Optional (Missing)"}
                </span>
              ))}
            </div>
          </div>

          {repos.length > 0 && (
            <div className="space-y-2">
              <h3 className="font-mono text-xs uppercase tracking-wider text-zinc-500">
                Authorized Repositories ({repos.length})
              </h3>
              <ul className="space-y-1.5">
                {repos.map((repo) => (
                  <li
                    key={repo.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-zinc-800 bg-zinc-950/40 px-3 py-2 text-xs"
                  >
                    <div className="min-w-0 flex-1">
                      <p className="truncate font-mono text-white">
                        {repo.repo_full_name_or_path}
                      </p>
                      <p className="font-mono text-[11px] text-zinc-500">
                        branch: {repo.default_branch}
                      </p>
                    </div>
                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      <span className="rounded border border-zinc-700 bg-zinc-900 px-2 py-0.5 font-mono text-[11px] text-zinc-300">
                        {repo.provider}
                      </span>
                      <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                        {repo.permission_level}
                      </span>
                      {repo.provider === "local" && (
                        <button
                          type="button"
                          onClick={() => handleRunCodeScan(repo.id)}
                          disabled={scanningRepoId === repo.id}
                          className="rounded-md bg-emerald-500 px-2.5 py-1 text-[11px] font-semibold text-zinc-950 transition-colors hover:bg-emerald-400 disabled:opacity-50"
                        >
                          {scanningRepoId === repo.id
                            ? "Scanning..."
                            : "Run Code Scan"}
                        </button>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      </div>

      {/* Verified Assets & Recent Passive Scans */}
      <section className="space-y-4 rounded-2xl border border-zinc-800 bg-zinc-900/40 p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-white">
              Verified Assets &amp; Scan History (Phases 3 &amp; 4)
            </h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              Verified domains run strictly passive HTTPS scans; registered local
              workspaces run deterministic SAST, secrets, RLS, and SCA scans.
            </p>
          </div>
          <div className="flex items-center gap-3 font-mono text-xs">
            <span className="rounded-md border border-zinc-800 bg-zinc-950 px-3 py-1 text-emerald-300">
              {verifiedDomains.length} Verified Domains
            </span>
            <span className="rounded-md border border-zinc-800 bg-zinc-950 px-3 py-1 text-emerald-300">
              {repos.length} Authorized Repos
            </span>
          </div>
        </div>

        {scans.length > 0 && (
          <div className="space-y-2 border-t border-zinc-800 pt-4">
            <h3 className="font-mono text-xs uppercase tracking-wider text-zinc-500">
              Recent Scan Reports ({scans.length})
            </h3>
            <ul className="grid gap-2 sm:grid-cols-2">
              {scans.slice(0, 6).map((scan) => (
                <li key={scan.id}>
                  <Link
                    href={`/scans/${scan.id}`}
                    className="flex items-center justify-between gap-3 rounded-lg border border-zinc-800 bg-zinc-950/60 px-3 py-2.5 text-xs transition-colors hover:border-emerald-500/40"
                  >
                    <div className="min-w-0">
                      <p className="truncate font-mono text-white">
                        {scan.targetLabel ?? scan.target_id}
                      </p>
                      <p className="font-mono text-[11px] text-zinc-500">
                        <span className="uppercase">{scan.target_type}</span> ·{" "}
                        {new Date(scan.created_at).toLocaleString()}
                      </p>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      {scan.score !== null && (
                        <span className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-xs font-semibold text-emerald-300">
                          {scan.score}/100
                        </span>
                      )}
                      <span className="font-mono text-[11px] text-zinc-400">
                        View →
                      </span>
                    </div>
                  </Link>
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>
    </main>
  );
}
