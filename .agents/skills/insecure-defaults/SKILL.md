---
name: insecure-defaults
description: >-
  Audits a file, directory, or codebase for fail-open insecure default
  configurations across six categories: fallback secrets, default credentials,
  fail-open security switches, weak cryptography, permissive access controls,
  and debug information leakage. Sweeps collect candidates, then a refuting
  verifier traces each candidate to its security sink before reporting.
---

# Insecure Defaults Detection

Audits source code, configuration files, and deployment manifests for insecure default values that allow an application to run insecurely when configuration is omitted or hardcoded.

## Six Audit Categories & Corpora

Load the category-specific reference pair (`references/<id>.md` for Report/Skip discriminators and `references/<id>.json` for POSIX ERE seed patterns):

| Category | Example | Reference Corpus |
| --- | --- | --- |
| Fallback secrets | `SECRET = env.get('KEY') or 'dev'` | [fallback-secrets.md](./references/fallback-secrets.md) · [JSON](./references/fallback-secrets.json) |
| Default credentials | Seeded `admin` / `admin123` | [default-credentials.md](./references/default-credentials.md) · [JSON](./references/default-credentials.json) |
| Fail-open switches | `getenv('REQUIRE_AUTH', 'false')` | [fail-open-security.md](./references/fail-open-security.md) · [JSON](./references/fail-open-security.json) |
| Weak crypto | `hashlib.md5(password)` | [weak-crypto.md](./references/weak-crypto.md) · [JSON](./references/weak-crypto.json) |
| Permissive access | `ACL='public-read'`, `0o666`, CORS `*` | [permissive-access.md](./references/permissive-access.md) · [JSON](./references/permissive-access.json) |
| Debug leakage | `traceback.format_exc()` in HTTP response | [debug-features.md](./references/debug-features.md) · [JSON](./references/debug-features.json) |

## Candidate Classification

Judge candidates differently based on configuration shape:

1. **Configurable** (`env.get('K', 'fallback')`, `${VAR:-default}`): Vulnerable only if the application runs with the fallback in production. Fail-closed lookups (`env['K']`, throwing on missing env) are safe and must be skipped.
2. **Unconditional** (hardcoded literal or insecure flag with no config override): Insecure as written; absence of an environment variable is not grounds to refute it.

## Workflow

1. **Reconnaissance**: Identify languages, frameworks, custom config wrapper functions (e.g., `get_setting(k, default)`), and deployment manifests (`Dockerfile`, Terraform `.tf`, Helm, Compose, `.env.example`).
2. **Discover Sweeps**: Search using both the POSIX ERE seed patterns in `references/*.json` and stack-derived wrapper patterns. Deduplicate candidates by `category:file:line` (preserve distinct categories on the same line).
3. **Refuting Verification**: Start from `refuted: true` for every candidate and verify all 5 criteria against the actual source code before reporting:
   - Is the file reachable in production (not strictly an isolated test/example fixture)?
   - Does the insecure default actually execute in the control flow?
   - Is the value genuinely insecure for its purpose (consult `references/<id>.md` **Skip when** rules)?
   - Does it reach a security decision or sink (cite exact `file:line`)?
   - For configurable defaults, do all deployment manifests override it? (None = CRITICAL; partial/unknown = reachable; all manifests override = lowered severity).
4. **Report**: List confirmed findings with severity, sink trace, and fail-closed remediation, plus refuted candidates and any coverage gaps.

## When NOT to Use

- Fixed pattern lints without reachability questions -> use `semgrep` / `static-analysis`.
- Committed live secret scanning across git history -> use `gitleaks` via `koshik-orchestrator`.
