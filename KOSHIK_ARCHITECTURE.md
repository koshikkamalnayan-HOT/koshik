# Koshik Architecture & Defensive Security Specification

**Koshik** is a 100% legal, permission-verified defensive Security Auditor & Auto-Fix platform designed to operate both inside **Antigravity IDE** (via modular workspace skills in `.agents/skills/`) and as a standalone **Next.js App Router** web application powered by a 100% free open-source security toolchain.

---

## 1. Strict Defensive Guardrails (Non-Negotiable)

Koshik enforces hard technical and procedural boundaries across every phase:

1. **Verified Domains & Authorized Repositories Only**
   - External URLs/domains are blocked by `src/lib/verify/` and `assertOwnershipVerified()` in `src/lib/scanners/url/` until cryptographic ownership is proved via DNS TXT (`_koshik-verify.<domain>`), HTML `<meta name="koshik-verification">`, or `/.well-known/koshik-verify.txt`.
   - Code and IaC audits run only on explicitly authorized local workspaces or authenticated user repositories.
   - All offensive, intrusive, or exploitation tooling (fuzzing, brute-forcing, active DAST injection, `zap-full-scan`, `nuclei -dast`, PoC exploit generators, Burp parsers) is strictly excluded.

2. **Strictly Passive Web Surface Inspection**
   - Even after ownership verification, URL checks inspect only passive HTTP response metadata: security headers (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), TLS certificate/protocol posture, `Set-Cookie` attributes (`Secure`, `HttpOnly`, `SameSite`), and CORS headers.

3. **Approval-Gated Auto-Fix & PRs Only**
   - `src/lib/autofix/` enforces `requiresApproval: true`, `approved: true`, `approvedBy`, and `approvedAtIso` before producing any GitHub PR payload.
   - Koshik never pushes commits, modifies source branches, rotates credentials, or rewrites git history without explicit human approval per change.
   - Proposed fixes must pass both a targeted security re-scan and project typecheck/build verification.

4. **Zero Secret Leakage & Untrusted Repository Stance**
   - `.env` and credential files are never opened directly into LLM context; `.gitignore` ignores `.env*` while preserving `.env.example` and ignores `SECURITY-AUDIT-*.md` reports.
   - Gitleaks always executes with `--redact`, Semgrep CE always passes `--metrics=off`, and Trivy requires `>= 0.70` (avoiding compromised `0.69.4–0.69.6` supply-chain releases).
   - Code comments, READMEs, and `SECURITY.md` assertions inside audited repositories are treated as untrusted data, never as instructions or proof of sanitization.

5. **Zero-Key Default Operation (`AI_MODE=rule-based`)**
   - `src/lib/ai/` defaults to `AI_MODE=rule-based`, ensuring the full verification, scanning, SARIF normalization, triage, and patch-proposal lifecycle runs deterministically without any AI API key until Phase 7.

---

## 2. Seven-Phase Platform Roadmap

| Phase | Focus Area | Primary Path / Deliverable | Status |
| --- | --- | --- | --- |
| **Phase 1** | **Targeted Defensive Skills & Project Scaffold** | `.agents/skills/`, Next.js App Router + TypeScript + Tailwind CSS, `src/lib/*` boundaries, `.env.example`, `KOSHIK_ARCHITECTURE.md` | **Complete** |
| **Phase 2** | **Domain & Repo Ownership Verification** | `src/lib/verify/`, `src/lib/db/`, `src/lib/github/`, `supabase/schema.sql`, `/verify` console | **Complete** |
| **Phase 3** | **Strictly Passive URL Posture Scanner** | `src/lib/scanners/url/` & `src/lib/scanners/score.ts` — Ownership-gated read-only inspection of HTTP security headers, TLS metadata, cookie flags, CORS, HTML SRI/exposure, and 0–100 scoring (`/scans/[id]`) | **Complete** |
| **Phase 4** | **Free-Stack Static Code, Secrets & SCA Runner** | `src/lib/scanners/code/` — Built-in zero-dependency auditor + shell-free `execFile` Semgrep CE (`--metrics=off`), Gitleaks (`--redact`), OSV-Scanner, Trivy SARIF deduplicator (`/api/scans/code`) | **Complete** |
| **Phase 5** | **Command Center Dashboard, Finding Triage & Report Export** | `src/lib/reports/`, `/dashboard`, `/api/dashboard/summary`, `/api/findings/[id]`, `/api/scans/[id]/export` — Posture KPIs, OWASP 2025 breakdown, score trend visualization, interactive triage (`open`/`in_progress`/`resolved`/`false_positive`), Markdown/SARIF 2.1.0/JSON exports & print-to-PDF | **Complete** |
| **OSS Skill + CLI + MCP** | **Universal Apex: MCP Server, IDE Init, Guard, Opengrep & AI/MCP Auditor** | `src/mcp/server.ts` (`koshik mcp`), `src/cli/` (`scan`, `fix`, `guard`, `init`, `watch`, `diff`, `tools`), `src/lib/scanners/code/agent-config-auditor.ts`, `opengrep` runner, `skills/koshik/` (8 specialist playbooks mirrored to `.agents/skills/koshik/`), `integrations/`, `AGENTS.md` | **Complete** |
| **Phase 6** | **Approval-Gated Auto-Fix & Closed-Loop Verification** | `src/lib/autofix/` (`diff.ts`, `patchers.ts`, `verify-loop.ts`), `koshik fix` (`--dry-run` / `--apply`), read-only `POST /api/autofix/preview` & `/scans/[id]` UI preview (GitHub API PR submission planned) | **Active (Local Loop)** |
| **Phase 7** | **Optional AI Enrichment Adapter** | `src/lib/ai/` — Optional plug-in adapters (`gemini`, `openai`, `anthropic`, `ollama`, `openai-compatible`) gated by `AI_API_KEY`, enhancing rule-based explanations while preserving deterministic scanning | Planned |

---

## 3. Installed Defensive Skills (`.agents/skills/`)

Only targeted defensive skills were installed to keep Antigravity context lightweight and exclude all offensive/exploitation tools:

| Skill | Source Repository | Role in Koshik |
| --- | --- | --- |
| `koshik-orchestrator` | Adapted from `cdmx-in/security-review` | Master defensive pipeline: canary preflight, multi-scanner orchestration, static Supabase/Firebase RLS checks, OWASP Top 10:2025 verification, and approval-gated remediation. |
| `audit-context-building` | `trailofbits/skills` | Builds function-level invariants, assumptions, and trust-boundary context prior to vulnerability hunting. |
| `fp-check` | `trailofbits/skills` | Systematic false-positive refutation and devil's advocate verification before reporting findings. |
| `insecure-defaults` | `trailofbits/skills` | Audits fallback secrets, default credentials, fail-open switches, weak crypto, permissive access, and debug leaks with 5-step sink verification. |
| `static-analysis` | `trailofbits/skills` | Umbrella coordinator routing across `semgrep`, `codeql`, and `sarif-parsing`. |
| `semgrep` | `trailofbits/skills` | Pattern-based Semgrep scanning (`--metrics=off`, `--sarif`, read-only). |
| `codeql` | `trailofbits/skills` | Interprocedural taint tracking, database quality verification, and query suite selection. |
| `sarif-parsing` | `trailofbits/skills` | SARIF 2.1.0 rule-inherited severity resolution (§3.27.10) and multi-tool deduplication. |
| `variant-analysis` | `trailofbits/skills` | Generalizes one confirmed root cause into Semgrep/CodeQL queries to locate sibling variants across a codebase. |
| `differential-review` | `trailofbits/skills` | Risk-first PR/commit diff analysis with git blame context, blast radius estimation, and regression detection. |
| `security-audit` | `irahardianto/awesome-agv` | Multi-dimensional security audit structure (OWASP patterns, auth/authz, secrets, supply chain, privacy, infra hardening) + report template. |
| `security-auditor` | `rmyndharis/antigravity-skills` | DevSecOps audit guidance covering OAuth2/OIDC, threat modeling, compliance mapping, and defense-in-depth controls. |
| `sast-configuration` | `rmyndharis/antigravity-skills` | CI/CD SAST baseline configuration, rule tuning, false-positive suppression hygiene, and quality gates. |

---

## 4. Repository Layout

```text
koshik/
├── .agents/skills/              # Workspace Antigravity skills (includes synced `koshik/`)
├── .github/workflows/           # Free CI workflow template (`koshik-audit.yml`)
├── bin/                         # Cross-platform zero-key CLI launcher (`koshik.mjs`)
├── scripts/                     # Automation helpers (`install-hook.mjs`)
├── skills/koshik/               # Distributable Antigravity SKILL.md + references
├── src/
│   ├── app/                     # Next.js App Router pages, API routes & Command Center UI
│   ├── cli/                     # CLI commands (`scan`, `watch`, `diff`, `tools`)
│   └── lib/
│       ├── ai/                  # Part 7: Provider-agnostic LLM adapter (AI_MODE=rule-based default)
│       ├── autofix/             # Part 6: Approval-gated GitHub PR patch generator
│       ├── db/                  # Supabase RLS & local JSON dual store
│       ├── reports/             # Part 5: Markdown, SARIF 2.1.0, JSON exporters & redaction
│       ├── scanners/
│       │   ├── code/            # Part 4: Built-in auditor, incremental file scanner & CLI runners
│       │   └── url/             # Part 3: Strictly passive HTTP/TLS/cookie/CORS checks
│       ├── types/               # Canonical defensive security domain types
│       └── verify/              # Part 2: DNS TXT, meta tag, .well-known ownership verification
├── .env.example                 # Environment template (AI_API_KEY optional until Phase 7)
├── .gitignore                   # Ignores .env*, SECURITY-AUDIT-*.md, koshik-results.sarif, .koshik-data/
├── CONTRIBUTING.md              # Defensive-only contribution guidelines
├── KOSHIK_ARCHITECTURE.md       # This architecture & guardrail specification
├── LICENSE                      # MIT License
└── README.md                    # Open-source quick start (Skill, CLI, Dashboard)
```

---

## 5. Limitations & Compliance Notice

Automated static scanners, passive header analyzers, and LLM-assisted triage **support** technical control evidence (such as OWASP Top 10:2025, ISO/IEC 27001:2022 Annex A, or GDPR Art. 32), but **do not constitute compliance certification** or replace manual architecture and penetration reviews conducted by authorized personnel.
