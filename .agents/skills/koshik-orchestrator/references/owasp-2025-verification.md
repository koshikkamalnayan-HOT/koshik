# OWASP Top 10:2025 & LLM Verification Pattern

All Koshik findings map explicitly to **OWASP Top 10:2025** (8th edition, November 2025) and, when AI/LLM SDKs are present, **OWASP Top 10 for LLM Applications 2025**. Always cite the year (`:2025`) because categories `A03` and `A10` changed meaning from 2021.

## 1. OWASP Top 10:2025 Mapping

| ID | Category | Primary Verification Target |
| --- | --- | --- |
| `A01:2025` | Broken Access Control (includes SSRF, BOLA/IDOR, BFLA) | Route-by-route ownership checks, RLS enforcement, URL fetch allowlists (no user-controlled internal URLs). |
| `A02:2025` | Security Misconfiguration | Permissive CORS + credentials, debug flags enabled, missing CSP/HSTS/cookie flags, exposed admin/seed routes. |
| `A03:2025` | Software Supply Chain Failures | Vulnerable dependencies (`osv-scanner`/`trivy`), missing lockfiles, unpinned GitHub Actions tags, hallucinated packages. |
| `A04:2025` | Cryptographic Failures | Hardcoded/fallback secrets, weak hashes (`MD5`/`SHA1` for passwords), `sslmode=disable|prefer`, `rejectUnauthorized: false`. |
| `A05:2025` | Injection | Unparameterized SQL/NoSQL, `eval`/`new Function`, shell execution with user input, unsafe template rendering / XSS. |
| `A06:2025` | Insecure Design | Missing rate limiting on auth/OTP/password-reset/AI routes, missing trust-boundary validation, unbounded payloads. |
| `A07:2025` | Authentication Failures | Unverified JWTs, missing `algorithms` allowlist (`alg: none`/RS256-HS256 confusion), `localStorage` session tokens, inverted auth checks. |
| `A08:2025` | Software or Data Integrity Failures | Unverified webhooks/signatures, insecure deserialization (`pickle`, unsafe YAML), unsigned CI artifacts. |
| `A09:2025` | Security Logging and Alerting Failures | PII/secrets logged in plaintext, swallowed auth audit events, verbose stack traces returned to clients. |
| `A10:2025` | Mishandling of Exceptional Conditions | Fail-open `catch` blocks (`return true` / bypass auth on error), unhandled error states leaving privileged access open. |

## 2. Manual Route-by-Route Authorization Audit (Static)

SAST tools miss object-level authorization (`A01:2025` BOLA/IDOR). For every codebase with HTTP routes or Server Actions:

1. **Enumerate every entry point**: Next.js `app/api/**/route.ts`, Server Actions (`'use server'`), Express/Fastify routers, FastAPI/Flask endpoints, or OpenAPI specs.
2. **Verify authentication AND object ownership**: Confirm the handler checks not just `if (!session)` (authentication), but also constrains queries/mutations to the caller's `userId` / `tenantId` (`WHERE id = $1 AND org_id = $2`).
3. **Check inverted guards and missing write checks**: Inspect `POST`/`PUT`/`PATCH`/`DELETE` handlers independently from `GET`, and verify middleware matchers cover every sensitive route.

## 3. OWASP LLM Top 10:2025 Static Checks (If LLM SDK Detected)

- **LLM01 Prompt Injection**: Flag dynamic string interpolation or untrusted retrieval content concatenated directly into `system` role prompts.
- **LLM02 / LLM07 Sensitive Data & Prompt Leakage**: Flag `dangerouslyAllowBrowser: true`, `NEXT_PUBLIC_*` LLM keys, or proprietary system prompts shipped in client bundles.
- **LLM05 Improper Output Handling**: Flag model output passed to `dangerouslySetInnerHTML`, `eval`, `exec`, or raw SQL without strict sanitization/parameterization.
- **LLM06 Excessive Agency**: Flag tool schemas lacking `additionalProperties: false`, free-text `sql`/`command`/`url` parameters, or destructive tools missing an explicit human approval gate.
- **LLM10 Unbounded Consumption**: Flag LLM API calls lacking `max_tokens`/`maxOutputTokens`, iteration bounds, or per-user rate limits.

## 4. Compliance Non-Certification Caveat

Scanner output evidences technical controls (`OWASP 2025`, `ISO/IEC 27001:2022 Annex A`, `GDPR Art. 32`); it never certifies compliance. Always note untested organizational controls and non-deterministic LLM review limitations.
