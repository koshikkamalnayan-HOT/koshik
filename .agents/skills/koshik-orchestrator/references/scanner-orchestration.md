# Koshik Scanner Orchestration & Canary Preflight

Adapted from defensive static orchestration best practices (`cdmx-in/security-review`). Never treat an exit code of `0` as proof of a clean scan without verifying canary signal and parsed output counts.

## 1. Three-State Canary Preflight

Before trusting any local scanner, run it against a temporary fabricated canary directory outside the repository (`$TMP/koshik-canary/`) and assert the expected signal:

| Tool | Preflight Command | Required Signal | Known Silent-Zero Trap |
| --- | --- | --- | --- |
| `semgrep` | `semgrep scan --config p/security-audit --metrics=off --json <canary>` | `>= 1` result on shell-injection canary | Exits `0` on invalid rules, parse errors, or `--config` syntax issues; CE is single-file scope only. |
| `gitleaks` | `gitleaks dir --redact -v <canary>` | `>= 2` leaks (test AWS prefix + synthetic token format) | Custom `.gitleaks.toml` without `[extend] useDefault = true` silently disables default rules. |
| `osv-scanner` | `osv-scanner scan source -L <canary>/requirements.txt` | Exit `1`, `>= 1` advisory on `requests==2.19.1` | Exit `128` means no packages found (neither pass nor fail). CRLF line endings on Windows can alter C/C++ hashes. |
| `trivy` | `trivy --version` + `trivy fs --scanners vuln <canary>` | Version `>= 0.70` + `>= 1` CVE on canary | Exits `0` by default unless `--exit-code 1` is passed. Enforce `>= 0.70` (avoid compromised `0.69.4–0.69.6` supply-chain versions). |

Classify every scanner in the audit coverage table as:
- **OK**: Present, version-verified, and flagged its canary.
- **BROKEN**: Present, but errored or produced `0` hits on the canary.
- **MISS**: Not installed (offer graceful degraded grep/manifest audit and note the coverage gap).

## 2. Read-Only Scanner Execution Rules

- **Semgrep CE**: Always pass `--metrics=off`, never pass `--autofix`, and emit SARIF 2.1.0 (`--sarif`) for Koshik's `src/lib/scanners/code/` normalizer. Explicitly disclose Semgrep CE's single-function/single-file taint boundary in reports.
- **Gitleaks**: Always pass `--redact` so raw secret strings never land in JSON/SARIF artifacts. Separate git-history leaks (`gitleaks git --redact`) from built client bundle hits (`dist/`, `.next/`). Verify `.gitignore` excludes `.env*` while allowing `.env.example` / `.env.sample`.
- **OSV-Scanner & Trivy**: Check lockfile presence (`package-lock.json`, `pnpm-lock.yaml`, `poetry.lock`, `go.sum`, `Cargo.lock`). Use `--offline-scan` on Java/JAR repositories to avoid Maven Central rate-limit timeouts. Verify unfamiliar AI-suggested dependencies exist in upstream registries (hallucinated/slopsquatting package check).
- **SARIF 2.1.0 Normalization**: Resolve severity per SARIF 2.1.0 §3.27.10 (`kind != "fail"` -> `result.level` -> `rule.defaultConfiguration.level` -> `"warning"`), then deduplicate across tools by normalized `ruleCategory + relativeUri + startLine`.
