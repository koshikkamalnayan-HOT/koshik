# Koshik Defensive Review Checklist (OWASP Top 10:2025 + Full-Stack)

Use this checklist during **Mode A (Live Review)** and **Mode B (Deep Audit)**. Always confirm both the missing guard and caller reachability before flagging.

---

## 1. Access Control & Tenant Isolation (`A01:2025`)

- [ ] **Server-Derived Identity**: Handlers derive `userId` / `orgId` strictly from verified session cookies or signed server tokens — never from JSON body fields (`req.body.userId`), query params, or spoofable client headers.
- [ ] **Scoped Queries (IDOR / BOLA)**: Every single-record read/update/delete enforces ownership in the query predicate (`WHERE id = $1 AND user_id = $2`), not merely fetching by `id` and forgetting tenant checks.
- [ ] **Privilege Boundaries (BFLA)**: Admin/billing/moderator actions verify role claims explicitly server-side (`app_metadata` or server role table — never client-editable `user_metadata`).
- [ ] **SSRF Prevention**: Outbound user-influenced URL fetches block loopback/private/link-local/CGNAT/metadata IPs (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `::1`, `fc00::/7`, `::ffff:`), enforce DNS pinning + redirect re-validation + byte/time limits, and reject `http://`.

## 2. Security Misconfiguration & Posture (`A02:2025`)

- [ ] **HTTP Security Headers**: Production web responses configure `Strict-Transport-Security` (`max-age>=15552000; includeSubDomains`), `Content-Security-Policy` (no wildcard `*` or unsafe `unsafe-eval`/`unsafe-inline` scripts where avoidable), `X-Content-Type-Options: nosniff`, `X-Frame-Options` / CSP `frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`, and `Cross-Origin-Opener-Policy`.
- [ ] **Cookie Hardening**: Auth/session cookies use `HttpOnly`, `Secure`, explicit `SameSite` (`Lax` or `Strict`), and HMAC/AEAD signing (`timingSafeEqual`).
- [ ] **CORS Hygiene**: Never pair `Access-Control-Allow-Origin: *` or unvalidated reflected `Origin` with `Access-Control-Allow-Credentials: true`.
- [ ] **Secrets & Env Hygiene**: `.gitignore` excludes `.env*` while preserving `!.env.example`. Privileged keys (`SERVICE_ROLE`, `SECRET_KEY`, `DATABASE_URL`) never carry `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, or `EXPO_PUBLIC_` prefixes.
- [ ] **Framework Defaults**: Next.js `next.config.*` avoids `ignoreBuildErrors: true`; SVG image optimization sets strict `contentSecurityPolicy` + `sandbox`.

## 3. Supply Chain & Integrity (`A03:2025`, `A08:2025`)

- [ ] **Pinned Dependencies**: `package.json` / manifests avoid `*`, `"latest"`, or `http://` tarball specifiers; lockfile (`package-lock.json`, `pnpm-lock.yaml`, etc.) is committed and current.
- [ ] **CI/CD Actions & CLI Hygiene**: External binaries run via `execFile` with fixed argument arrays, `--metrics=off` (Semgrep), `--redact` (Gitleaks), and no `shell: true`.

## 4. Cryptography & Data Protection (`A04:2025`)

- [ ] **TLS Enforcement**: Never set `rejectUnauthorized: false` or downgrade TLS below TLS 1.2.
- [ ] **Token Randomness & Comparison**: Security tokens use `crypto.randomBytes` (`>= 128` bits); HMAC/token comparisons use `crypto.timingSafeEqual` on equal-length buffers.
- [ ] **No Weak Hashes for Secrets**: Passwords/API secrets are never stored in plain text or bare MD5/SHA1.

## 5. Injection & Unsafe Execution Sinks (`A05:2025`)

- [ ] **OS Command Execution**: No `exec()` / `execSync()` with string interpolation or concatenation; use `execFile` / `execFileSync` with array arguments.
- [ ] **Dynamic Code & Templates**: No `eval()`, `new Function()`, or dynamic template evaluation fed by user/DB/network strings.
- [ ] **XSS Sinks**: No raw `dangerouslySetInnerHTML`, `innerHTML`, or `document.write` without strict vetted sanitization (e.g., DOMPurify) or structured JSX rendering.
- [ ] **SQL Safety**: Queries use parameterized placeholders or vetted ORM query builders; no template string SQL assembly from external values.

## 6. Business Logic, Auth & Error Handling (`A06:2025`, `A07:2025`, `A09:2025`, `A10:2025`)

- [ ] **Atomic State & Replay Safety**: Webhook signatures are verified against raw bytes before parsing; single-use tokens/nonces invalidate atomically; payment prices/quantities are computed server-side.
- [ ] **Fail-Closed Defaults**: Missing env secrets or invalid JWT/session cookies reject requests rather than falling back to hardcoded defaults (`"dev-secret"`).
- [ ] **Log & Error Redaction**: Server errors return generic safe messages to clients and redact secrets/tokens/cookies before writing logs or exported reports.

## 7. Postgres / Supabase Row-Level Security (Static RLS)

- [ ] Every user/tenant table executing under Supabase/PostgREST enables **both** `ALTER TABLE <tbl> ENABLE ROW LEVEL SECURITY;` and `ALTER TABLE <tbl> FORCE ROW LEVEL SECURITY;`.
- [ ] Every `CREATE POLICY` strictly restricts `USING` and `WITH CHECK` with identity predicates (e.g., `(SELECT auth.uid()) = user_id`), avoiding literal `USING (true)` / `WITH CHECK (true)` on writes/sensitive tables.
- [ ] Policies never grant privileges based on `user_metadata` / `raw_user_meta_data`.
