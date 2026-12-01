<div align="center">

# Koshik

**100% Free, Local-First Defensive Security AI Skill Pack, Real-Time CLI, Native MCP Server & Command Center — Zero API Keys, Zero Cloud Uploads.**

Created by **Kamal Nayan**

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](./LICENSE)
[![Zero AI Key](https://img.shields.io/badge/AI_API_Key-Zero_Key_Required-0ea5e9.svg)](#why-koshik)
[![100% Local](https://img.shields.io/badge/Privacy-100%25_Local_First-6366f1.svg)](#why-koshik)
[![MCP Ready](https://img.shields.io/badge/MCP-Stdio_JSON--RPC_2.0-8b5cf6.svg)](#cli--mcp-cheatsheet)
[![OWASP 2025](https://img.shields.io/badge/Standard-OWASP_Top_10%3A2025-f59e0b.svg)](#8-specialist-ai-security-playbooks)
[![Tests](https://img.shields.io/badge/Tests-53%2F53_Passing-10b981.svg)](#why-koshik)

Works natively across **Antigravity · Cursor · Claude Code · Windsurf · VS Code Copilot · Codex (`AGENTS.md`) · Terminal CLI · GitHub Actions**

</div>

---

## Why Koshik?

Most security tools force a false tradeoff: either noisy regex/linter alerts or cloud-hosted AI scanners requiring paid API keys and sending your source code off-machine. **Koshik closes every gap locally, for free, with zero API keys required:**

1. **Real-Time Live Guard (`koshik guard` & `koshik watch`)** — Instant post-edit IDE blocking hooks (`PostToolUse` exit `2`) and recursive `fs.watch` (250ms debounce) catch secrets, unsafe sinks, CORS regressions, and SQL RLS gaps the moment a file is saved.
2. **Zero-Noise 6-Engine Orchestrator** — Combines Koshik's zero-dependency built-in auditor (with `.koshikignore`, `koshik-ignore-next-line` suppressions, and test-fixture calibration) alongside shell-free `execFile` orchestration for **Opengrep**, **Semgrep CE** (`--metrics=off`), **Gitleaks** (`--redact`), **OSV-Scanner**, and **Trivy >= 0.70**, deduplicating overlaps into `corroboratedBy` findings.
3. **Zero-Dependency Native `stdio` MCP Server (`koshik mcp`)** — Standards-compliant JSON-RPC 2.0 MCP server exposing 5 read-only/preview tools (`koshik_scan`, `koshik_scan_file`, `koshik_diff`, `koshik_fix_preview`, `koshik_tools`) directly to Antigravity, Cursor, Claude Code, and VS Code Copilot.
4. **2026 AI Agent & MCP Config Auditor** — Scans `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, `.cursorrules`, `.windsurfrules`, `AGENTS.md`, `CLAUDE.md`, and `skills/**` for invisible BiDi/Unicode Tag smuggling (`U+202A–U+202E`, `U+E0000–U+E007F`), hardcoded MCP `env`/`headers` tokens, remote `curl | sh` pipes, unpinned `npx -y`, plaintext remote `http://` MCP URLs, and covert exfiltration directives.
5. **8 Specialist AI Security Playbooks (`skills/koshik/`)** — Progressive-disclosure skill architecture covering architecture context mapping, OWASP Top 10:2025 checklist, differential PR review, deep business logic (IDOR, privilege escalation, pricing/HMAC integrity, TOCTOU race conditions), repo-wide variant sweeps, AI/MCP security, source-to-sink false-positive gates, and safe remediation patterns.
6. **Closed-Loop Approval-Gated Auto-Fix (`koshik fix`)** — Generates deterministic unified diffs (`--dry-run` preview by default), enforces explicit human approval (`assertPatchApproved`), writes atomically inside workspace boundaries, and immediately re-scans the edited file to verify resolution (`Before -> After` score).
7. **Ownership-Verified Passive Live URL & TLS Auditor** — Requires cryptographic proof (DNS TXT `_koshik-verify`, `/.well-known/koshik-verify.txt`, or HTML meta tag) guarded by DNS IP-pinning SSRF defense before inspecting HTTPS security headers, TLS protocol/cert expiry, `Set-Cookie` flags, CORS, and HTML SRI hygiene.
8. **Local Visual Command Center (`/dashboard`) & Executive Exports** — Built-in Next.js dashboard with score trend charts, OWASP 2025 breakdown, interactive finding triage (`Open`, `In Progress`, `Resolved`, `False Positive`), and 1-click **Markdown**, **SARIF 2.1.0**, **JSON**, and **Print-to-PDF** exports.

---

## Head-to-Head Benchmark Comparison

| Capability | **Koshik** | `trailofbits/skills` | `opengrep` / `semgrep/guardian` | `anthropics/claude-code-security-review` | `basitalisandhu/agent-security-skills` | `The-PR-Agent/pr-agent` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| **100% Free & Zero API Key Required** | ✅ | ✅ | ⚠️ Semgrep Cloud optional | ❌ Needs Anthropic key | ✅ | ❌ Needs LLM API key |
| **100% Local Privacy (Zero Cloud Code Upload)** | ✅ | ✅ | ✅ (CLI) | ❌ | ✅ | ❌ |
| **Native Local `stdio` MCP Server (`koshik mcp`)** | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Real-Time Post-Edit Guard + `fs.watch`** | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Universal 6-IDE 1-Command Installer (`koshik init`)** | ✅ | ⚠️ Skills only | ❌ | ⚠️ Claude/GH only | ⚠️ Partial | ❌ |
| **AI Agent & MCP Config Auditor (BiDi / MCP Secrets)** | ✅ | ⚠️ Audit skills | ❌ | ❌ | ❌ | ❌ |
| **Closed-Loop Approval-Gated Auto-Fix (`koshik fix`)** | ✅ | ❌ | ❌ | ⚠️ Suggestions only | ❌ | ⚠️ PR comments |
| **Ownership-Gated Passive Live URL/TLS Auditor** | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Local Visual Dashboard + SARIF / PDF Export** | ✅ | ❌ | ❌ / ⚠️ | ❌ | ❌ | ❌ |
| **Defensive & Workflow Score (100-pt Rubric)** | **96 / 100** | 68 / 100 | 64 / 100 | 62 / 100 | 55 / 100 | 58 / 100 |

> *Note: Scores reflect Koshik's 100-point defensive capability and local developer-workflow rubric (local zero-key execution, multi-engine determinism, MCP/IDE interoperability, AI config defense, closed-loop remediation, passive posture verification, and reporting).*

---

## 30-Second Quick Start

### Option 1 — Install Directly Inside Antigravity (1-Line Prompt)

Paste this prompt into **Antigravity**:

```text
Install the Koshik defensive security skill from https://github.com/koshikkamalnayan-HOT/koshik/tree/main/skills/koshik into this workspace and enable Mode A parallel live review on every edited file.
```

### Option 2 — Universal 1-Command Setup Across All 6 AI IDEs (`koshik init`)

Clone once (Prerequisites: **Node.js >= 22.18** — recommended **Node 24+**, `git`; **zero AI API keys required**):

```bash
git clone https://github.com/koshikkamalnayan-HOT/koshik.git
cd koshik
npm install

# Preview integrations across Antigravity, Claude Code, Cursor, Windsurf, VS Code Copilot & Codex:
npm run koshik:init -- --target all --dry-run

# Install into any project directory (non-destructive; won't overwrite existing files unless --force):
node ./bin/koshik.mjs init --target all --dir /path/to/your-project
```

What `koshik init --target all` sets up cleanly:
- **Antigravity:** `.agents/skills/koshik/` (SKILL + all 8 playbooks)
- **Claude Code:** `.claude/skills/koshik/`, `.mcp.json` (`koshik mcp`), and `.claude/koshik-hooks.example.json` (`PostToolUse` `koshik guard`)
- **Cursor:** `.cursor/rules/koshik-security.mdc` + `.cursor/mcp.json`
- **Windsurf:** `.windsurf/rules/koshik-security.md`
- **VS Code Copilot:** `.github/copilot-instructions.md` + `.vscode/mcp.json`
- **Codex / OpenCode / Aider:** `AGENTS.md`

---

## CLI & MCP Cheatsheet

```bash
# 1. Inspect available built-in + optional CLI engines (Opengrep, Semgrep, Gitleaks, OSV-Scanner, Trivy)
npm run koshik:tools

# 2. Full project scan (skips test fixtures by default; pass --include-tests to include tests/)
npm run koshik:scan -- . --format table

# 3. Export SARIF 2.1.0, Executive Markdown, or JSON (and fail CI on High/Critical)
npm run koshik:scan -- . --format sarif --out koshik-results.sarif --fail-on high
npm run koshik:scan -- . --format md --out SECURITY-AUDIT-LOCAL.md

# 4. Sync CLI scan results into the local Command Center (/dashboard)
npm run koshik:scan -- . --save

# 5. Preview or apply closed-loop approval-gated auto-fixes
npm run koshik:fix -- . --dry-run
npm run koshik:fix -- . --apply

# 6. Real-time watch mode (250ms debounce) or git diff / IDE guard
npm run koshik:watch -- .
npm run koshik:diff -- . --staged
npm run koshik:guard -- --file src/app/page.tsx --fail-on high

# 7. Start native MCP stdio JSON-RPC 2.0 server & install optional pre-commit hook
npm run koshik:mcp
npm run koshik:hook
```

### Launch the Local Visual Command Center

```bash
npm run dev
```

Open **`http://localhost:3000/dashboard`** for posture KPIs and score trends, **`/verify`** for ownership-verified passive HTTPS/TLS checks & workspace scans, and **`/scans/<id>`** for interactive finding triage, read-only **"Preview Safe Fix"** diffs, SARIF/Markdown/JSON exports, and **Print / Save as PDF**. Works zero-config using local gitignored storage (`.koshik-data/store.json`), or connects to PostgreSQL with strict RLS when Supabase credentials are configured in `.env.local`.

---

## Architecture Overview

```mermaid
flowchart LR
  IDEs["AI IDEs & Agents (Antigravity, Cursor, Claude Code, Windsurf, Copilot, Codex)"] -->|stdio JSON-RPC 2.0| MCP["Zero-Dep MCP Server (src/mcp/server.ts)"]
  IDEs -->|PostToolUse Hook| GUARD["Live Guard (koshik guard / watch / diff)"]
  IDEs -->|Progressive Playbooks| SKILLS["8 Specialist Sub-Playbooks (skills/koshik/)"]

  MCP --> ORCH["Code Orchestrator & Deduplicator"]
  GUARD --> BUILTIN["Built-In Auditor + AI/MCP Auditor + RLS + .koshikignore"]
  CLI["CLI Commands (scan, diff, fix, init)"] --> ORCH

  ORCH --> BUILTIN
  ORCH --> EXT["Optional CLIs (Opengrep, Semgrep CE, Gitleaks, OSV-Scanner, Trivy)"]

  BUILTIN --> AUTOFIX["Approval-Gated Auto-Fix (diff.ts + patchers.ts + verify-loop.ts)"]
  ORCH --> STORE["Dual Store (.koshik-data/store.json or Supabase RLS)"]
  URL["Passive URL/TLS Auditor (SSRF + Ownership Verified)"] --> STORE
  STORE --> UI["Next.js Command Center (/dashboard, /verify, /scans/id)"]
  UI --> EXPORT["Reports (Markdown, SARIF 2.1.0, JSON, Print-to-PDF)"]
```

---

## 8 Specialist AI Security Playbooks

Inside [`skills/koshik/`](./skills/koshik/SKILL.md):
- [`audit-context-building.md`](./skills/koshik/references/audit-context-building.md) — System entrypoints, caller privilege tiers, and trust-boundary invariants.
- [`review-checklist.md`](./skills/koshik/references/review-checklist.md) — OWASP Top 10:2025, Next.js/Node, and Postgres/Supabase RLS checks.
- [`differential-review.md`](./skills/koshik/references/differential-review.md) — PR blast-radius analysis, git history checks, and guard-removal detection.
- [`business-logic-audit.md`](./skills/koshik/references/business-logic-audit.md) — IDOR/BOLA, privilege escalation, payment/HMAC integrity, and TOCTOU race conditions.
- [`variant-analysis.md`](./skills/koshik/references/variant-analysis.md) — Repo-wide sibling-bug sweeping once one confirmed issue is found.
- [`agent-mcp-security.md`](./skills/koshik/references/agent-mcp-security.md) — MCP manifests, BiDi/Unicode smuggling, and indirect prompt injection defense.
- [`false-positive-gates.md`](./skills/koshik/references/false-positive-gates.md) — Source-to-sink reachability verification eliminating scanner noise.
- [`safe-fix-patterns.md`](./skills/koshik/references/safe-fix-patterns.md) — Minimal defensive fix templates (`execFile`, SSRF IP pinning, RLS, security headers, CORS).

---

## Strict Defensive & Ethical Scope

Koshik is built strictly for **defensive auditing and authorized hardening**:
- External URL/TLS checks enforce cryptographic ownership verification (`assertOwnershipVerified`) and SSRF DNS/IP pinning (`src/lib/verify/ssrf-guard.ts`) and inspect passive HTTPS metadata only.
- Static code, secret, and AI/MCP checks run locally using shell-free `execFile` (`--metrics=off`, `--redact`), never open raw `.env` files, mask detected secrets (`sk_live_…[REDACTED]`), and never mutate files or push commits without explicit human approval (`assertPatchApproved`).
- Zero offensive exploitation, fuzzing, brute-forcing, or unauthorized scanning tooling is included. See [`KOSHIK_ARCHITECTURE.md`](./KOSHIK_ARCHITECTURE.md) and [`CONTRIBUTING.md`](./CONTRIBUTING.md).

## License

MIT License — Copyright (c) 2026 **Kamal Nayan**. See [`LICENSE`](./LICENSE).
